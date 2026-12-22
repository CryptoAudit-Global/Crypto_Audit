"""CR1 Rule: Weak Hashing for Stored Credentials detection."""

import ast
from typing import List, Set, Tuple

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import (
    contains_token_sequence,
    eval_static_expr,
    strip_inline_comment,
    tokenize_identifier,
)
import io
import tokenize
from cryptoaudit.rules.base import BaseRule

WEAK_HASH_ALGS = {"md5", "sha1"}

DEFAULT_DIRECT_APIS = {
    "hashlib.md5",
    "hashlib.sha1",
    "Crypto.Hash.MD5.new",
    "Crypto.Hash.SHA1.new",
    "Crypto.Hash.SHA.new",
    "Cryptodome.Hash.MD5.new",
    "Cryptodome.Hash.SHA1.new",
    "Cryptodome.Hash.SHA.new",
}

DEFAULT_CREDENTIAL_KEYWORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "credential",
    "credentials",
    "cred",
    "creds",
    "user_pass",
    "db_password",
    "hash_password",
    "user_secret",
    "login",
)

# Overly broad words from legacy configs that cause false positives on non-password helpers.
_EXCLUDED_BROAD_KEYWORDS = {"auth"}


def _extract_arg_identifiers(node: ast.AST) -> List[str]:
    names: List[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.append(child.id)
        elif isinstance(child, ast.Attribute):
            names.append(child.attr)
    return names


def _matched_weak_hash_api(call_site: CallSite, targeted_apis: Set[str]) -> str | None:
    resolved = call_site.resolved_name
    if resolved in targeted_apis:
        return resolved

    # hashlib.new("md5", ...) / hashlib.new("sha1", ...)
    if resolved == "hashlib.new":
        alg_node = call_site.keywords.get("name") or (call_site.args[0] if call_site.args else None)
        if alg_node is not None:
            ok, val = eval_static_expr(alg_node)
            if ok and isinstance(val, str) and val.lower().replace("-", "") in WEAK_HASH_ALGS:
                return f"hashlib.new({val.lower()!r})"

    # hmac.new(key, msg, digestmod="md5"|"sha1"|hashlib.md5|hashlib.sha1)
    if resolved == "hmac.new":
        dm_node = call_site.keywords.get("digestmod") or (call_site.args[2] if len(call_site.args) >= 3 else None)
        if dm_node is not None:
            ok, val = eval_static_expr(dm_node)
            if ok and isinstance(val, str) and val.lower().replace("-", "") in WEAK_HASH_ALGS:
                return f"hmac.new(..., digestmod={val.lower()!r})"
            if isinstance(dm_node, ast.Attribute) and dm_node.attr.lower() in WEAK_HASH_ALGS:
                return f"hmac.new(..., digestmod={dm_node.attr.lower()})"
            if isinstance(dm_node, ast.Name) and dm_node.id.lower() in WEAK_HASH_ALGS:
                return f"hmac.new(..., digestmod={dm_node.id.lower()})"

    return None


class CR1Rule(BaseRule):
    """Detects weak hash functions (MD5, SHA1) in credential/password storage contexts."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)
        self.targeted_apis: Set[str] = set(config.targeted_apis or ()) | DEFAULT_DIRECT_APIS
        raw_keywords = config.context_keywords or DEFAULT_CREDENTIAL_KEYWORDS
        self.keyword_sequences: Tuple[Tuple[str, ...], ...] = tuple(
            seq
            for kw in raw_keywords
            if kw.lower() not in _EXCLUDED_BROAD_KEYWORDS and (seq := tokenize_identifier(kw))
        )

    def _is_credential_context(self, call_site: CallSite, source_line: str) -> bool:
        identifiers: List[str] = []
        if call_site.assigned_variable:
            identifiers.append(call_site.assigned_variable)
        if call_site.enclosing_function:
            identifiers.append(call_site.enclosing_function)
        if call_site.enclosing_class:
            identifiers.append(call_site.enclosing_class)
        for arg in call_site.args:
            identifiers.extend(_extract_arg_identifiers(arg))
        for kw_val in call_site.keywords.values():
            identifiers.extend(_extract_arg_identifiers(kw_val))

        try:
            for tok in tokenize.generate_tokens(io.StringIO(strip_inline_comment(source_line)).readline):
                if tok.type == tokenize.NAME:
                    identifiers.append(tok.string)
        except (tokenize.TokenError, IndentationError):
            pass

        for ident in identifiers:
            tokens = tokenize_identifier(ident)
            for kw_seq in self.keyword_sequences:
                if contains_token_sequence(tokens, kw_seq):
                    return True
        return False

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        matched_api = _matched_weak_hash_api(call_site, self.targeted_apis)
        if matched_api is None:
            return []

        source_line = parse_result.get_line_content(call_site.lineno)
        if not self._is_credential_context(call_site, source_line):
            return []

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
                    f"Use of weak hash function '{matched_api}' "
                    f"detected in credential/password storage context."
                ),
                remediation=self.config.remediation,
                analyzer_version="0.1.0",
                rule_version=self.config.rule_version,
            )
        ]
