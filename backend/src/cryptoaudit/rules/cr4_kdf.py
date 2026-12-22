"""CR4 Rule: Weak KDF Parameters or Static Salt detection."""

import ast
from typing import List, Optional

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import (
    resolve_local_or_module_constant,
    strip_inline_comment,
)
from cryptoaudit.rules.base import BaseRule

_PBKDF2_APIS = frozenset(
    {
        "hashlib.pbkdf2_hmac",
        "cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC",
        "Crypto.Protocol.KDF.PBKDF2",
        "Cryptodome.Protocol.KDF.PBKDF2",
    }
)

_SCRYPT_APIS = frozenset(
    {
        "hashlib.scrypt",
        "cryptography.hazmat.primitives.kdf.scrypt.Scrypt",
    }
)

_FAST_HASH_KEY_APIS = frozenset(
    {
        "hashlib.md5",
        "hashlib.sha1",
        "hashlib.sha256",
        "hashlib.sha512",
    }
)

_WEAK_PRFS = frozenset({"md5", "sha1"})
_MIN_SCRYPT_N = 2**14
_MIN_BCRYPT_ROUNDS = 10
_MIN_ARGON2_TIME_COST = 2
_MIN_ARGON2_MEMORY_COST = 19456  # KiB (OWASP baseline ~19 MiB)


def _is_int_not_bool(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_legacy_verification_call(call_site: CallSite) -> bool:
    """
    Conservative check to avoid flagging clearly named legacy verification paths
    (e.g., verify_legacy_password calling pbkdf2_hmac with _LEGACY_SALT).
    """
    fn = (call_site.enclosing_function or "").lower()
    if "legacy" in fn and ("verify" in fn or "check" in fn or "read" in fn):
        return True
    return False


class CR4Rule(BaseRule):
    """Detects weak KDF parameters, static salts, weak PRFs, and fast-hash key derivation."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)
        self.min_iterations = config.min_iterations if config.min_iterations is not None else 600000

    def _finding(
        self, call_site: CallSite, parse_result: ASTParseResult, explanation: str
    ) -> Finding:
        source_line = parse_result.get_line_content(call_site.lineno)
        return Finding(
            rule_id=self.config.rule_id,
            category=self.config.category,
            severity=self.config.severity,
            confidence=Confidence.HIGH,
            file=parse_result.file_path,
            line=call_site.lineno,
            column=call_site.col_offset,
            matched_api=call_site.resolved_name,
            evidence=source_line.strip(),
            explanation=explanation,
            remediation=self.config.remediation,
            analyzer_version="0.1.0",
            rule_version=self.config.rule_version,
        )

    def _check_pbkdf2(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        if _is_legacy_verification_call(call_site):
            return []

        findings: List[Finding] = []
        resolved = call_site.resolved_name
        tree = parse_result.tree

        # Salt position:
        # hashlib.pbkdf2_hmac(hash_name, password, salt, iterations) -> args[2]
        # PBKDF2HMAC(algorithm, length, salt, iterations)            -> args[2]
        # Crypto.Protocol.KDF.PBKDF2(password, salt, dkLen, count)   -> args[1]
        is_pycrypto = resolved.endswith(".PBKDF2")
        salt_node: Optional[ast.AST] = call_site.keywords.get("salt")
        if salt_node is None:
            salt_idx = 1 if is_pycrypto else 2
            if len(call_site.args) > salt_idx:
                salt_node = call_site.args[salt_idx]

        if salt_node is not None:
            is_static, _ = resolve_local_or_module_constant(salt_node, call_site, tree)
            if is_static:
                findings.append(
                    self._finding(call_site, parse_result, f"Static hardcoded salt detected in call to '{resolved}'.")
                )

        # Iteration count position:
        # hashlib.pbkdf2_hmac / PBKDF2HMAC -> args[3] / keywords['iterations']
        # PyCryptodome PBKDF2              -> args[3] / keywords['count']
        iter_kw = "count" if is_pycrypto else "iterations"
        iterations_node: Optional[ast.AST] = call_site.keywords.get(iter_kw)
        if iterations_node is None and len(call_site.args) >= 4:
            iterations_node = call_site.args[3]

        if iterations_node is not None:
            is_static_iter, iter_val = resolve_local_or_module_constant(iterations_node, call_site, tree)
            if is_static_iter and _is_int_not_bool(iter_val) and iter_val < self.min_iterations:
                findings.append(
                    self._finding(
                        call_site,
                        parse_result,
                        (
                            f"Weak PBKDF2 iteration count ({iter_val:,}) detected in '{resolved}'. "
                            f"Minimum policy threshold is {self.min_iterations:,} iterations."
                        ),
                    )
                )

        # Weak PRF check (md5 / sha1)
        prf_node: Optional[ast.AST] = call_site.keywords.get("hash_name") or call_site.keywords.get("algorithm")
        if prf_node is None and not is_pycrypto and call_site.args:
            prf_node = call_site.args[0]
        if prf_node is not None:
            ok, prf_val = resolve_local_or_module_constant(prf_node, call_site, tree)
            prf_name: Optional[str] = None
            if ok and isinstance(prf_val, str):
                prf_name = prf_val.lower().replace("-", "")
            elif isinstance(prf_node, ast.Call):
                if isinstance(prf_node.func, ast.Attribute):
                    prf_name = prf_node.func.attr.lower()
                elif isinstance(prf_node.func, ast.Name):
                    prf_name = prf_node.func.id.lower()
            if prf_name in _WEAK_PRFS:
                findings.append(
                    self._finding(
                        call_site,
                        parse_result,
                        f"Weak PRF hash algorithm '{prf_name}' used in PBKDF2 call '{resolved}'.",
                    )
                )

        return findings

    def _check_scrypt(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        if _is_legacy_verification_call(call_site):
            return []
        findings: List[Finding] = []
        resolved = call_site.resolved_name
        tree = parse_result.tree

        salt_node = call_site.keywords.get("salt")
        if salt_node is None and resolved.endswith(".Scrypt") and len(call_site.args) >= 1:
            salt_node = call_site.args[0]
        if salt_node is not None:
            is_static, _ = resolve_local_or_module_constant(salt_node, call_site, tree)
            if is_static:
                findings.append(
                    self._finding(call_site, parse_result, f"Static hardcoded salt detected in call to '{resolved}'.")
                )

        n_node = call_site.keywords.get("n")
        if n_node is None and resolved.endswith(".Scrypt") and len(call_site.args) >= 3:
            n_node = call_site.args[2]
        if n_node is not None:
            ok, n_val = resolve_local_or_module_constant(n_node, call_site, tree)
            if ok and _is_int_not_bool(n_val) and n_val < _MIN_SCRYPT_N:
                findings.append(
                    self._finding(
                        call_site,
                        parse_result,
                        f"Weak scrypt cost parameter n={n_val:,} detected in '{resolved}' (minimum {_MIN_SCRYPT_N:,}).",
                    )
                )
        return findings

    def _check_argon2(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        findings: List[Finding] = []
        tree = parse_result.tree
        resolved = call_site.resolved_name

        tc_node = call_site.keywords.get("time_cost")
        if tc_node is not None:
            ok, val = resolve_local_or_module_constant(tc_node, call_site, tree)
            if ok and _is_int_not_bool(val) and val < _MIN_ARGON2_TIME_COST:
                findings.append(
                    self._finding(
                        call_site,
                        parse_result,
                        f"Weak Argon2 time_cost={val} detected in '{resolved}' (minimum {_MIN_ARGON2_TIME_COST}).",
                    )
                )
        mc_node = call_site.keywords.get("memory_cost")
        if mc_node is not None:
            ok, val = resolve_local_or_module_constant(mc_node, call_site, tree)
            if ok and _is_int_not_bool(val) and val < _MIN_ARGON2_MEMORY_COST:
                findings.append(
                    self._finding(
                        call_site,
                        parse_result,
                        (
                            f"Weak Argon2 memory_cost={val} KiB detected in '{resolved}' "
                            f"(minimum {_MIN_ARGON2_MEMORY_COST} KiB)."
                        ),
                    )
                )
        return findings

    def _check_bcrypt(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        rounds_node = call_site.keywords.get("rounds") or (call_site.args[0] if call_site.args else None)
        if rounds_node is None:
            return []
        ok, val = resolve_local_or_module_constant(rounds_node, call_site, parse_result.tree)
        if ok and _is_int_not_bool(val) and val < _MIN_BCRYPT_ROUNDS:
            return [
                self._finding(
                    call_site,
                    parse_result,
                    f"Weak bcrypt cost factor rounds={val} detected in '{call_site.resolved_name}' (minimum {_MIN_BCRYPT_ROUNDS}).",
                )
            ]
        return []

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        resolved = call_site.resolved_name

        if resolved in _PBKDF2_APIS:
            return self._check_pbkdf2(call_site, parse_result)
        if resolved in _SCRYPT_APIS:
            return self._check_scrypt(call_site, parse_result)
        if resolved == "argon2.PasswordHasher":
            return self._check_argon2(call_site, parse_result)
        if resolved == "bcrypt.gensalt":
            return self._check_bcrypt(call_site, parse_result)

        # Direct fast-hash key derivation (e.g. derived_key = hashlib.sha256(password.encode()).digest())
        if resolved in _FAST_HASH_KEY_APIS and call_site.assigned_variable:
            var_lower = call_site.assigned_variable.lower()
            if "key" in var_lower or "derived" in var_lower:
                source_line = parse_result.get_line_content(call_site.lineno)
                code_only = strip_inline_comment(source_line).lower()
                if any(kw in code_only for kw in ("password", "passwd", "pwd", "secret")):
                    return [
                        self._finding(
                            call_site,
                            parse_result,
                            (
                                f"Direct fast hash key derivation detected using '{resolved}' "
                                f"without a key derivation function (KDF)."
                            ),
                        )
                    ]

        return []
