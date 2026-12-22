"""CR5 Rule: Weak Randomness for Security-Sensitive Tokens detection."""

import io
import re
import tokenize
from typing import List, Optional, Set, Tuple

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules.base import BaseRule

RANDOM_MODULE_APIS = {
    "random.random",
    "random.randint",
    "random.randrange",
    "random.choice",
    "random.choices",
    "random.sample",
    "random.getrandbits",
}

EXCLUDED_RANDOM_APIS = {
    "random.SystemRandom",
    "random.seed",
    "random.shuffle",
}

DEFAULT_TOKEN_KEYWORDS = {
    "token",
    "session",
    "secret",
    "api_key",
    "auth",
    "password_reset",
    "reset_code",
    "security_code",
    "verification_code",
    "auth_token",
    "user_token",
}

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def _strip_inline_comment(source_line: str) -> str:
    """Return source_line with any inline Python comment removed (string-safe)."""
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source_line).readline):
            if tok.type == tokenize.COMMENT:
                return source_line[: tok.start[1]]
        return source_line
    except (tokenize.TokenError, IndentationError):
        in_quote: Optional[str] = None
        escaped = False
        for i, ch in enumerate(source_line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quote is not None:
                escaped = True
                continue
            if in_quote is not None:
                if ch == in_quote:
                    in_quote = None
            elif ch in ("'", '"'):
                in_quote = ch
            elif ch == "#":
                return source_line[:i]
        return source_line


def _tokenize_identifier(identifier: str) -> Tuple[str, ...]:
    """Split snake_case, camelCase, or dotted identifiers into lowercase word tokens."""
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", identifier)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    return tuple(w.lower() for w in re.split(r"[_\.\-\s]+", s2) if w)


def _contains_token_sequence(tokens: Tuple[str, ...], keyword_tokens: Tuple[str, ...]) -> bool:
    """Return True if keyword_tokens appears as a contiguous sequence within tokens."""
    klen = len(keyword_tokens)
    if klen == 0 or klen > len(tokens):
        return False
    return any(tokens[i : i + klen] == keyword_tokens for i in range(len(tokens) - klen + 1))


class CR5Rule(BaseRule):
    """Detects standard pseudo-random number generators (random module) used for security tokens."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)
        self.targeted_apis: Set[str] = set(config.targeted_apis or RANDOM_MODULE_APIS)
        raw_keywords = config.context_keywords or DEFAULT_TOKEN_KEYWORDS
        self.keyword_sequences: Tuple[Tuple[str, ...], ...] = tuple(
            seq for kw in raw_keywords if (seq := _tokenize_identifier(kw))
        )

    def _is_insecure_random_api(self, resolved: str) -> bool:
        """Return True only for ordinary (non-CSPRNG) targeted random APIs."""
        if resolved in EXCLUDED_RANDOM_APIS or resolved.startswith("random.SystemRandom."):
            return False
        return resolved in self.targeted_apis

    def _is_security_context(self, call_site: CallSite, source_line: str) -> bool:
        """Evaluate whether call site occurs within a security token or secret generation context."""
        identifiers: List[str] = []

        if call_site.assigned_variable:
            identifiers.append(call_site.assigned_variable)

        if call_site.enclosing_function:
            identifiers.append(call_site.enclosing_function)

        if call_site.enclosing_class:
            identifiers.append(call_site.enclosing_class)

        code_only_line = _strip_inline_comment(source_line)
        identifiers.extend(_WORD_RE.findall(code_only_line))

        for ident in identifiers:
            tokens = _tokenize_identifier(ident)
            for kw_tokens in self.keyword_sequences:
                if _contains_token_sequence(tokens, kw_tokens):
                    return True

        return False

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        findings: List[Finding] = []
        resolved = call_site.resolved_name

        if self._is_insecure_random_api(resolved):
            source_line = parse_result.get_line_content(call_site.lineno)

            if self._is_security_context(call_site, source_line):
                finding = Finding(
                    rule_id=self.config.rule_id,
                    category=self.config.category,
                    severity=self.config.severity,
                    confidence=Confidence.HIGH,
                    file=parse_result.file_path,
                    line=call_site.lineno,
                    column=call_site.col_offset,
                    matched_api=resolved,
                    evidence=source_line.strip(),
                    explanation=(
                        f"Use of non-cryptographic PRNG '{resolved}' detected for generating "
                        f"security-sensitive token or secret."
                    ),
                    remediation=self.config.remediation,
                    analyzer_version="0.1.0",
                    rule_version=self.config.rule_version,
                )
                findings.append(finding)

        return findings
