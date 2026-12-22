"""CR6 Rule: Hardcoded Cryptographic Keys and Signing Secrets detection."""

import ast
import re
from typing import Any, List, Optional, Tuple

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import (
    contains_token_sequence,
    eval_static_expr,
    is_placeholder_secret,
    resolve_local_or_module_constant,
    tokenize_identifier,
)
from cryptoaudit.rules.base import BaseRule

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)

_SYMMETRIC_KEY_APIS = frozenset(
    {
        "Crypto.Cipher.AES.new",
        "Cryptodome.Cipher.AES.new",
        "Crypto.Cipher.DES.new",
        "Cryptodome.Cipher.DES.new",
        "Crypto.Cipher.DES3.new",
        "Cryptodome.Cipher.DES3.new",
        "Crypto.Cipher.Blowfish.new",
        "Cryptodome.Cipher.Blowfish.new",
        "Crypto.Cipher.ChaCha20.new",
        "Cryptodome.Cipher.ChaCha20.new",
        "Crypto.Cipher.ARC4.new",
        "Cryptodome.Cipher.ARC4.new",
        "cryptography.hazmat.primitives.ciphers.algorithms.AES",
        "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
        "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
        "cryptography.hazmat.primitives.ciphers.algorithms.ChaCha20",
        "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
        "cryptography.hazmat.primitives.ciphers.aead.AESCCM",
        "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305",
        "cryptography.hazmat.primitives.ciphers.aead.AESGCMSIV",
        "cryptography.fernet.Fernet",
        "hmac.new",
        "hmac.digest",
    }
)

_JWT_APIS = frozenset({"jwt.encode", "jwt.decode"})

_SECRET_VAR_SEQUENCES: Tuple[Tuple[str, ...], ...] = (
    ("secret", "key"),
    ("signing", "key"),
    ("encryption", "key"),
    ("master", "key"),
    ("hmac", "key"),
    ("hmac", "secret"),
    ("jwt", "secret"),
    ("private", "key"),
    ("api", "secret"),
    ("aes", "key"),
    ("fernet", "key"),
)


def _is_non_placeholder_key(value: Any) -> bool:
    if not isinstance(value, (bytes, str)):
        return False
    if is_placeholder_secret(value):
        return False
    return len(value) >= 8


def _is_secret_var_name(name: str) -> bool:
    tokens = tokenize_identifier(name)
    return any(contains_token_sequence(tokens, seq) for seq in _SECRET_VAR_SEQUENCES)


class CR6Rule(BaseRule):
    """Detects hardcoded cryptographic keys, signing secrets, HMAC keys, and PEM private keys."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def _finding(
        self,
        parse_result: ASTParseResult,
        lineno: int,
        col: int,
        matched_api: str,
        explanation: str,
        confidence: Confidence = Confidence.HIGH,
    ) -> Finding:
        return Finding(
            rule_id=self.config.rule_id,
            category=self.config.category,
            severity=self.config.severity,
            confidence=confidence,
            file=parse_result.file_path,
            line=lineno,
            column=col,
            matched_api=matched_api,
            evidence=parse_result.get_line_content(lineno).strip(),
            explanation=explanation,
            remediation=self.config.remediation,
            analyzer_version="0.1.0",
            rule_version=self.config.rule_version,
        )

    def evaluate_module(self, parse_result: ASTParseResult) -> List[Finding]:
        """Scan module AST for PEM private-key literals and hardcoded key/secret assignments."""
        findings: List[Finding] = []
        tree = parse_result.tree

        for node in ast.walk(tree):
            # 1. PEM private-key material anywhere as a constant string/bytes literal
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                text = node.value.decode("utf-8", errors="ignore") if isinstance(node.value, bytes) else node.value
                if _PEM_PRIVATE_KEY_RE.search(text):
                    findings.append(
                        self._finding(
                            parse_result,
                            node.lineno,
                            node.col_offset,
                            "PEM_PRIVATE_KEY",
                            "Hardcoded PEM private key material detected in source code.",
                        )
                    )
                    continue

            # 2. Hardcoded key/secret variable assignments (module or local)
            target_name: Optional[str] = None
            val_node: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                val_node = node.value

            if target_name and val_node is not None and _is_secret_var_name(target_name):
                ok, val = eval_static_expr(val_node)
                if ok and _is_non_placeholder_key(val):
                    findings.append(
                        self._finding(
                            parse_result,
                            node.lineno,
                            node.col_offset,
                            f"assign:{target_name}",
                            f"Hardcoded cryptographic key or signing secret assigned to '{target_name}'.",
                            confidence=Confidence.MEDIUM,
                        )
                    )

        return findings

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        findings: List[Finding] = []
        resolved = call_site.resolved_name
        tree = parse_result.tree

        # 1. Symmetric key / HMAC / Fernet / AEAD constructors
        if resolved in _SYMMETRIC_KEY_APIS:
            key_node = call_site.keywords.get("key")
            if key_node is None and call_site.args:
                key_node = call_site.args[0]
            if key_node is not None:
                ok, val = resolve_local_or_module_constant(key_node, call_site, tree)
                if ok and _is_non_placeholder_key(val):
                    findings.append(
                        self._finding(
                            parse_result,
                            call_site.lineno,
                            call_site.col_offset,
                            resolved,
                            f"Hardcoded cryptographic key passed to '{resolved}'.",
                        )
                    )

        # 2. JWT encode/decode signing secret
        elif resolved in _JWT_APIS:
            key_node = call_site.keywords.get("key")
            if key_node is None and len(call_site.args) >= 2:
                key_node = call_site.args[1]
            if key_node is not None:
                ok, val = resolve_local_or_module_constant(key_node, call_site, tree)
                if ok and _is_non_placeholder_key(val):
                    findings.append(
                        self._finding(
                            parse_result,
                            call_site.lineno,
                            call_site.col_offset,
                            resolved,
                            f"Hardcoded JWT signing secret passed to '{resolved}'.",
                        )
                    )

        # 3. Module-level PEM private keys & secret assignments (deduplicated by AnalyzerEngine)
        findings.extend(self.evaluate_module(parse_result))
        return findings
