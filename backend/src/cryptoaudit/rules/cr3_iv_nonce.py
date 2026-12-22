"""CR3 Rule: Static or Reused IV / Nonce detection."""

import ast
from typing import Dict, List, Optional, Set, Tuple

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import (
    build_import_map,
    find_innermost_function,
    resolve_expr_name,
    resolve_local_or_module_constant,
)
from cryptoaudit.rules.base import BaseRule

_CRYPTOGRAPHY_MODES_PREFIX = "cryptography.hazmat.primitives.ciphers.modes."
_IV_MODES = {"CBC", "OFB", "CFB"}
_NONCE_MODES = {"CTR", "GCM"}

_PYCRYPTODOME_NEW_APIS = frozenset(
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
    }
)

_AEAD_CONSTRUCTORS = frozenset(
    {
        "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
        "cryptography.hazmat.primitives.ciphers.aead.AESCCM",
        "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305",
        "cryptography.hazmat.primitives.ciphers.aead.AESGCMSIV",
    }
)


def _is_decrypt_only_mode_call(call_site: CallSite, tree: ast.AST) -> bool:
    """Skip static legacy IV references used exclusively in Cipher(...).decryptor()."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "decryptor":
            cipher_call = node.func.value
            if isinstance(cipher_call, ast.Call) and (
                any(arg is call_site.node for arg in cipher_call.args)
                or any(kw.value is call_site.node for kw in cipher_call.keywords)
            ):
                return True
    return False


class CR3Rule(BaseRule):
    """Detects static/constant or statically reused IVs and nonces in encryption calls."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def _aead_encrypt_findings(
        self, call_site: CallSite, parse_result: ASTParseResult
    ) -> List[Finding]:
        """Inspect AEAD.encrypt(nonce, ...) calls tied to an AEAD constructor call site."""
        if call_site.resolved_name not in _AEAD_CONSTRUCTORS:
            return []

        tree = parse_result.tree
        findings: List[Finding] = []
        encrypt_calls: List[Tuple[ast.Call, ast.AST]] = []

        # Pattern A: inline AESGCM(key).encrypt(nonce, data, aad)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "encrypt"
                and node.func.value is call_site.node
            ):
                nonce_node = next((kw.value for kw in node.keywords if kw.arg == "nonce"), None)
                if nonce_node is None and node.args:
                    nonce_node = node.args[0]
                if nonce_node is not None:
                    encrypt_calls.append((node, nonce_node))

        # Pattern B: cipher = AESGCM(key); cipher.encrypt(nonce, data, aad) within same scope
        if call_site.assigned_variable:
            var_name = call_site.assigned_variable
            scope_root = find_innermost_function(tree, call_site.lineno) or tree
            for node in ast.walk(scope_root):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "encrypt"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == var_name
                ):
                    nonce_node = next((kw.value for kw in node.keywords if kw.arg == "nonce"), None)
                    if nonce_node is None and node.args:
                        nonce_node = node.args[0]
                    if nonce_node is not None:
                        encrypt_calls.append((node, nonce_node))

        seen_var_uses: Dict[str, ast.Call] = {}
        for enc_call, nonce_node in encrypt_calls:
            proxy_call = CallSite(
                node=enc_call,
                resolved_name=f"{call_site.resolved_name}.encrypt",
                lineno=enc_call.lineno,
                col_offset=enc_call.col_offset,
                args=enc_call.args,
                keywords={kw.arg: kw.value for kw in enc_call.keywords if kw.arg},
                enclosing_function=call_site.enclosing_function,
                enclosing_class=call_site.enclosing_class,
            )
            is_static, _ = resolve_local_or_module_constant(nonce_node, proxy_call, tree)
            source_line = parse_result.get_line_content(enc_call.lineno).strip()
            if is_static:
                findings.append(
                    Finding(
                        rule_id=self.config.rule_id,
                        category=self.config.category,
                        severity=self.config.severity,
                        confidence=Confidence.HIGH,
                        file=parse_result.file_path,
                        line=enc_call.lineno,
                        column=enc_call.col_offset,
                        matched_api=f"{call_site.resolved_name}.encrypt",
                        evidence=source_line,
                        explanation=(
                            f"Static/constant nonce detected in encryption call to "
                            f"'{call_site.resolved_name}.encrypt'."
                        ),
                        remediation=self.config.remediation,
                        analyzer_version="0.1.0",
                        rule_version=self.config.rule_version,
                    )
                )
            elif isinstance(nonce_node, ast.Name):
                if nonce_node.id in seen_var_uses:
                    findings.append(
                        Finding(
                            rule_id=self.config.rule_id,
                            category=self.config.category,
                            severity=self.config.severity,
                            confidence=Confidence.MEDIUM,
                            file=parse_result.file_path,
                            line=enc_call.lineno,
                            column=enc_call.col_offset,
                            matched_api=f"{call_site.resolved_name}.encrypt",
                            evidence=source_line,
                            explanation=(
                                f"Potential nonce reuse detected: variable '{nonce_node.id}' "
                                f"passed to multiple '{call_site.resolved_name}.encrypt' calls."
                            ),
                            remediation=self.config.remediation,
                            analyzer_version="0.1.0",
                            rule_version=self.config.rule_version,
                        )
                    )
                else:
                    seen_var_uses[nonce_node.id] = enc_call

        return findings

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        resolved = call_site.resolved_name
        if resolved in _AEAD_CONSTRUCTORS:
            return self._aead_encrypt_findings(call_site, parse_result)

        iv_node: Optional[ast.AST] = None
        param_kind = "IV"

        # 1. cryptography modes: modes.CBC(iv), modes.CTR(nonce), modes.GCM(nonce), modes.OFB(iv), modes.CFB(iv)
        if resolved.startswith(_CRYPTOGRAPHY_MODES_PREFIX):
            mode_name = resolved.split(".")[-1]
            if mode_name in _IV_MODES | _NONCE_MODES:
                if _is_decrypt_only_mode_call(call_site, parse_result.tree):
                    return []
                param_kind = "nonce" if mode_name in _NONCE_MODES else "IV"
                if call_site.args:
                    iv_node = call_site.args[0]
                elif "initialization_vector" in call_site.keywords:
                    iv_node = call_site.keywords["initialization_vector"]
                elif "nonce" in call_site.keywords:
                    iv_node = call_site.keywords["nonce"]

        # 2. PyCryptodome / PyCryptodomex
        elif resolved in _PYCRYPTODOME_NEW_APIS:
            if "iv" in call_site.keywords:
                iv_node = call_site.keywords["iv"]
                param_kind = "IV"
            elif "nonce" in call_site.keywords:
                iv_node = call_site.keywords["nonce"]
                param_kind = "nonce"
            elif len(call_site.args) >= 3:
                iv_node = call_site.args[2]
                param_kind = "IV / nonce"

        if iv_node is None:
            return []

        is_static, _ = resolve_local_or_module_constant(iv_node, call_site, parse_result.tree)
        if not is_static:
            return []

        source_line = parse_result.get_line_content(call_site.lineno)
        return [
            Finding(
                rule_id=self.config.rule_id,
                category=self.config.category,
                severity=self.config.severity,
                confidence=Confidence.HIGH,
                file=parse_result.file_path,
                line=call_site.lineno,
                column=call_site.col_offset,
                matched_api=resolved,
                evidence=source_line.strip(),
                explanation=f"Static/constant {param_kind} detected in encryption call to '{resolved}'.",
                remediation=self.config.remediation,
                analyzer_version="0.1.0",
                rule_version=self.config.rule_version,
            )
        ]
