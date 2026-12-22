"""CR10 Rule: Non-Constant-Time Secret Comparison detection."""

import ast
from typing import List, Tuple

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import contains_token_sequence, tokenize_identifier
from cryptoaudit.rules.base import BaseRule

_SENSITIVE_SEQUENCES: Tuple[Tuple[str, ...], ...] = (
    ("api", "key"),
    ("api", "secret"),
    ("auth", "token"),
    ("session", "token"),
    ("access", "token"),
    ("csrf", "token"),
    ("reset", "token"),
    ("reset", "code"),
    ("verification", "code"),
    ("bearer", "token"),
    ("webhook", "signature"),
    ("expected", "signature"),
    ("expected", "sig"),
    ("provided", "sig"),
    ("signature",),
    ("hmac",),
    ("mac",),
    ("digest",),
    ("token",),
    ("secret",),
    ("password", "hash"),
    ("stored", "hash"),
    ("expected", "hash"),
    ("expected", "token"),
    ("expected", "secret"),
    ("provided", "token"),
    ("provided", "secret"),
)

_DIGEST_METHODS = frozenset({"hexdigest", "digest"})


def _is_trivial_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return node.value in (None, True, False, "", b"", 0)
    return False


def _is_sensitive_operand(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        tokens = tokenize_identifier(node.id)
        return any(contains_token_sequence(tokens, seq) for seq in _SENSITIVE_SEQUENCES)
    if isinstance(node, ast.Attribute):
        tokens = tokenize_identifier(node.attr)
        return any(contains_token_sequence(tokens, seq) for seq in _SENSITIVE_SEQUENCES)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in _DIGEST_METHODS:
            return True
    return False


class CR10Rule(BaseRule):
    """Detects equality/inequality comparisons (==, !=) on sensitive secrets, tokens, and digests."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def evaluate_module(self, parse_result: ASTParseResult) -> List[Finding]:
        """Scan module AST for timing-unsafe `==` / `!=` comparisons involving sensitive values."""
        findings: List[Finding] = []
        tree = parse_result.tree

        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            if len(node.ops) != 1 or len(node.comparators) != 1:
                continue
            op = node.ops[0]
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                continue

            left, right = node.left, node.comparators[0]
            # Ignore trivial emptiness/None/bool checks (e.g., `if token == ""` or `token != None`)
            if _is_trivial_literal(left) or _is_trivial_literal(right):
                continue

            if _is_sensitive_operand(left) or _is_sensitive_operand(right):
                op_sym = "==" if isinstance(op, ast.Eq) else "!="
                findings.append(
                    Finding(
                        rule_id=self.config.rule_id,
                        category=self.config.category,
                        severity=self.config.severity,
                        confidence=Confidence.MEDIUM,
                        file=parse_result.file_path,
                        line=node.lineno,
                        column=node.col_offset,
                        matched_api=f"compare:{op_sym}",
                        evidence=parse_result.get_line_content(node.lineno).strip(),
                        explanation=(
                            f"Non-constant-time '{op_sym}' comparison involving a sensitive secret, "
                            f"token, signature, or digest. Use hmac.compare_digest() instead."
                        ),
                        remediation=self.config.remediation,
                        analyzer_version="0.1.0",
                        rule_version=self.config.rule_version,
                    )
                )

        return findings

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        # Deduplicated by AnalyzerEngine across multiple call sites in the same file.
        return self.evaluate_module(parse_result)
