"""CR2 Rule: Weak or Unauthenticated Encryption Mode (ECB mode detection)."""

import ast
from typing import List, Optional

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import build_import_map, find_innermost_function, _iter_scope_assignments
from cryptoaudit.rules.base import BaseRule

_CRYPTOGRAPHY_ECB_APIS = frozenset(
    {
        "cryptography.hazmat.primitives.ciphers.modes.ECB",
    }
)

_PYCRYPTODOME_CIPHER_NEW_APIS = frozenset(
    {
        "Crypto.Cipher.AES.new",
        "Cryptodome.Cipher.AES.new",
        "Crypto.Cipher.DES.new",
        "Cryptodome.Cipher.DES.new",
        "Crypto.Cipher.DES3.new",
        "Cryptodome.Cipher.DES3.new",
        "Crypto.Cipher.Blowfish.new",
        "Cryptodome.Cipher.Blowfish.new",
        "Crypto.Cipher.CAST.new",
        "Cryptodome.Cipher.CAST.new",
    }
)


def _is_ecb_mode_expr(node: ast.AST, call_site: CallSite, tree: ast.AST) -> bool:
    """Return True if node directly or via local/module variable refers to MODE_ECB."""
    if isinstance(node, ast.Attribute) and node.attr == "MODE_ECB":
        return True
    if isinstance(node, ast.Name) and node.id == "MODE_ECB":
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value == 1

    # Check local or module assignment to a mode variable (e.g., mode = AES.MODE_ECB)
    if isinstance(node, ast.Name):
        var_name = node.id
        func_node = find_innermost_function(tree, call_site.lineno)
        if func_node is not None:
            local_val: Optional[ast.AST] = None
            for lineno, _col, name, val_node in _iter_scope_assignments(func_node.body):
                if lineno <= call_site.lineno and name == var_name:
                    local_val = val_node
            if local_val is not None:
                return _is_ecb_mode_expr_direct(local_val)
        if isinstance(tree, ast.Module):
            mod_val: Optional[ast.AST] = None
            for _lineno, _col, name, val_node in _iter_scope_assignments(tree.body):
                if name == var_name:
                    mod_val = val_node
            if mod_val is not None:
                return _is_ecb_mode_expr_direct(mod_val)
    return False


def _is_ecb_mode_expr_direct(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "MODE_ECB":
        return True
    if isinstance(node, ast.Name) and node.id == "MODE_ECB":
        return True
    return False


def _is_decrypt_only_cipher_call(call_site: CallSite, tree: ast.AST) -> bool:
    """Return True if Cipher(..., modes.ECB()) is chained immediately with .decryptor()."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "decryptor":
            cipher_call = node.func.value
            if isinstance(cipher_call, ast.Call) and any(
                arg is call_site.node for arg in cipher_call.args
            ):
                return True
            if isinstance(cipher_call, ast.Call) and any(
                kw.value is call_site.node for kw in cipher_call.keywords
            ):
                return True
    return False


class CR2Rule(BaseRule):
    """Detects explicit Electronic Codebook (ECB) mode encryption misuse."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        resolved = call_site.resolved_name
        is_ecb = False
        matched_api = resolved

        # 1. cryptography library: only genuine cryptography.* ECB (never custom mylib.modes.ECB)
        if resolved in _CRYPTOGRAPHY_ECB_APIS:
            if not _is_decrypt_only_cipher_call(call_site, parse_result.tree):
                is_ecb = True
                matched_api = resolved

        # 2. PyCryptodome / PyCryptodomex: <Cipher>.new(key, <Cipher>.MODE_ECB)
        elif resolved in _PYCRYPTODOME_CIPHER_NEW_APIS:
            mode_arg = call_site.keywords.get("mode")
            if mode_arg is None and len(call_site.args) >= 2:
                mode_arg = call_site.args[1]
            if mode_arg is not None and _is_ecb_mode_expr(mode_arg, call_site, parse_result.tree):
                is_ecb = True
                matched_api = f"{resolved}(..., MODE_ECB)"

        # 3. Handle aliased `from Crypto.Cipher.AES import MODE_ECB as M`
        elif resolved.endswith(".new"):
            imports = build_import_map(parse_result.tree)
            if resolved in _PYCRYPTODOME_CIPHER_NEW_APIS or (
                isinstance(call_site.node.func, ast.Attribute)
                and imports.get(getattr(call_site.node.func.value, "id", ""), "") in _PYCRYPTODOME_CIPHER_NEW_APIS
            ):
                mode_arg = call_site.keywords.get("mode")
                if mode_arg is None and len(call_site.args) >= 2:
                    mode_arg = call_site.args[1]
                if mode_arg is not None and isinstance(mode_arg, ast.Name):
                    if imports.get(mode_arg.id, "").endswith(".MODE_ECB"):
                        is_ecb = True
                        matched_api = f"{resolved}(..., MODE_ECB)"

        if not is_ecb:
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
                matched_api=matched_api,
                evidence=source_line.strip(),
                explanation=(
                    f"Use of insecure Electronic Codebook (ECB) encryption mode "
                    f"detected in call to '{matched_api}'."
                ),
                remediation=self.config.remediation,
                analyzer_version="0.1.0",
                rule_version=self.config.rule_version,
            )
        ]
