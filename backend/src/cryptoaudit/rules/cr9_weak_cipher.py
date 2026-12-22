"""CR9 Rule: Weak or Deprecated Symmetric Ciphers detection (coordinated with CR2)."""

from typing import List

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules.base import BaseRule

_WEAK_CIPHER_APIS = frozenset(
    {
        # cryptography library
        "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
        "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
        "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
        "cryptography.hazmat.primitives.ciphers.algorithms.CAST5",
        "cryptography.hazmat.primitives.ciphers.algorithms.IDEA",
        "cryptography.hazmat.primitives.ciphers.algorithms.SEED",
        # PyCryptodome / PyCryptodomex
        "Crypto.Cipher.DES.new",
        "Cryptodome.Cipher.DES.new",
        "Crypto.Cipher.DES3.new",
        "Cryptodome.Cipher.DES3.new",
        "Crypto.Cipher.Blowfish.new",
        "Cryptodome.Cipher.Blowfish.new",
        "Crypto.Cipher.ARC4.new",
        "Cryptodome.Cipher.ARC4.new",
        "Crypto.Cipher.ARC2.new",
        "Cryptodome.Cipher.ARC2.new",
        "Crypto.Cipher.CAST.new",
        "Cryptodome.Cipher.CAST.new",
    }
)


class CR9Rule(BaseRule):
    """
    Detects weak/deprecated symmetric cipher algorithms (DES, TripleDES, Blowfish, ARC4/RC4,
    CAST/CAST5, RC2/ARC2, IDEA, SEED).

    Coordinated with CR2: ECB mode misuse stays exclusively in CR2 (this rule checks the
    underlying cipher algorithm, never AES-ECB).
    """

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)
        self.targeted_apis = set(config.targeted_apis or ()) | _WEAK_CIPHER_APIS

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        resolved = call_site.resolved_name
        if resolved not in self.targeted_apis:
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
                explanation=f"Use of weak or deprecated symmetric cipher '{resolved}' detected.",
                remediation=self.config.remediation,
                analyzer_version="0.1.0",
                rule_version=self.config.rule_version,
            )
        ]
