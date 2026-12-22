"""CR8 Rule: Weak Asymmetric Cryptography and Insecure RSA Padding detection."""

import ast
from typing import List, Optional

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

_MIN_RSA_DSA_DH_BITS = 2048

_CRYPTOGRAPHY_KEYGEN_APIS = frozenset(
    {
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
        "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters",
    }
)

_PYCRYPTODOME_KEYGEN_APIS = frozenset(
    {
        "Crypto.PublicKey.RSA.generate",
        "Cryptodome.PublicKey.RSA.generate",
        "Crypto.PublicKey.DSA.generate",
        "Cryptodome.PublicKey.DSA.generate",
    }
)

_WEAK_EC_CURVES = frozenset(
    {
        "cryptography.hazmat.primitives.asymmetric.ec.SECP192R1",
        "cryptography.hazmat.primitives.asymmetric.ec.SECT163K1",
        "cryptography.hazmat.primitives.asymmetric.ec.SECT163R2",
        "cryptography.hazmat.primitives.asymmetric.ec.SECT233K1",
        "cryptography.hazmat.primitives.asymmetric.ec.SECT233R1",
    }
)

_RSA_PKCS1V15_APIS = frozenset(
    {
        "cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15",
    }
)

_PYCRYPTODOME_PKCS1V15_CIPHER = frozenset(
    {
        "Crypto.Cipher.PKCS1_v1_5.new",
        "Cryptodome.Cipher.PKCS1_v1_5.new",
    }
)


def _is_int_not_bool(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _pkcs1v15_in_encryption_context(call_site: CallSite, tree: ast.AST) -> bool:
    """Return True if padding.PKCS1v15() is passed to encrypt()/decrypt() rather than sign()/verify()."""
    scope = find_innermost_function(tree, call_site.lineno) or tree
    for node in ast.walk(scope):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method in ("encrypt", "decrypt"):
                for arg in node.args:
                    if arg is call_site.node:
                        return True
                    if call_site.assigned_variable and isinstance(arg, ast.Name) and arg.id == call_site.assigned_variable:
                        return True
                for kw in node.keywords:
                    if kw.value is call_site.node:
                        return True
                    if (
                        call_site.assigned_variable
                        and isinstance(kw.value, ast.Name)
                        and kw.value.id == call_site.assigned_variable
                    ):
                        return True
    return False


class CR8Rule(BaseRule):
    """Detects weak RSA/DSA/DH key sizes, weak EC curves, and insecure RSA PKCS1v15 encryption padding."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def _finding(
        self, call_site: CallSite, parse_result: ASTParseResult, matched_api: str, explanation: str
    ) -> Finding:
        return Finding(
            rule_id=self.config.rule_id,
            category=self.config.category,
            severity=self.config.severity,
            confidence=Confidence.HIGH,
            file=parse_result.file_path,
            line=call_site.lineno,
            column=call_site.col_offset,
            matched_api=matched_api,
            evidence=parse_result.get_line_content(call_site.lineno).strip(),
            explanation=explanation,
            remediation=self.config.remediation,
            analyzer_version="0.1.0",
            rule_version=self.config.rule_version,
        )

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        resolved = call_site.resolved_name
        tree = parse_result.tree

        # 1. cryptography RSA/DSA/DH key size < 2048
        if resolved in _CRYPTOGRAPHY_KEYGEN_APIS:
            ks_node: Optional[ast.AST] = call_site.keywords.get("key_size")
            if ks_node is None:
                # rsa.generate_private_key(public_exponent, key_size) -> args[1]
                # dsa.generate_private_key(key_size) -> args[0]
                # dh.generate_parameters(generator, key_size) -> args[1]
                idx = 0 if ".dsa." in resolved else 1
                if len(call_site.args) > idx:
                    ks_node = call_site.args[idx]
            if ks_node is not None:
                ok, val = resolve_local_or_module_constant(ks_node, call_site, tree)
                if ok and _is_int_not_bool(val) and val < _MIN_RSA_DSA_DH_BITS:
                    return [
                        self._finding(
                            call_site,
                            parse_result,
                            resolved,
                            f"Weak asymmetric key size ({val} bits) in '{resolved}' (minimum {_MIN_RSA_DSA_DH_BITS} bits).",
                        )
                    ]

        # 2. PyCryptodome / PyCryptodomex RSA/DSA key size < 2048
        elif resolved in _PYCRYPTODOME_KEYGEN_APIS:
            bits_node = call_site.keywords.get("bits") or (call_site.args[0] if call_site.args else None)
            if bits_node is not None:
                ok, val = resolve_local_or_module_constant(bits_node, call_site, tree)
                if ok and _is_int_not_bool(val) and val < _MIN_RSA_DSA_DH_BITS:
                    return [
                        self._finding(
                            call_site,
                            parse_result,
                            resolved,
                            f"Weak asymmetric key size ({val} bits) in '{resolved}' (minimum {_MIN_RSA_DSA_DH_BITS} bits).",
                        )
                    ]

        # 3. Weak EC curves passed to ec.generate_private_key(...)
        elif resolved == "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key":
            curve_node = call_site.keywords.get("curve") or (call_site.args[0] if call_site.args else None)
            if isinstance(curve_node, ast.Call):
                imports = build_import_map(tree)
                curve_resolved = resolve_expr_name(curve_node.func, imports)
                if curve_resolved in _WEAK_EC_CURVES:
                    return [
                        self._finding(
                            call_site,
                            parse_result,
                            curve_resolved,
                            f"Weak elliptic curve '{curve_resolved}' used in '{resolved}'.",
                        )
                    ]

        # 4. Insecure RSA PKCS1v15 encryption padding (not sign/verify)
        elif resolved in _RSA_PKCS1V15_APIS:
            if _pkcs1v15_in_encryption_context(call_site, tree):
                return [
                    self._finding(
                        call_site,
                        parse_result,
                        resolved,
                        "Insecure RSA PKCS#1 v1.5 encryption padding detected; use OAEP instead.",
                    )
                ]

        # 5. PyCryptodome PKCS1_v1_5 cipher (encryption only — signature API is PKCS1_v1_5 in Signature package)
        elif resolved in _PYCRYPTODOME_PKCS1V15_CIPHER:
            return [
                self._finding(
                    call_site,
                    parse_result,
                    resolved,
                    f"Insecure RSA PKCS#1 v1.5 cipher '{resolved}' detected; use PKCS1_OAEP instead.",
                )
            ]

        return []
