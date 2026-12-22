"""Audit rule implementations (CR1-CR10)."""

from cryptoaudit.rules.base import BaseRule
from cryptoaudit.rules.cr1_weak_hash import CR1Rule
from cryptoaudit.rules.cr2_unsafe_cipher import CR2Rule
from cryptoaudit.rules.cr3_iv_nonce import CR3Rule
from cryptoaudit.rules.cr4_kdf import CR4Rule
from cryptoaudit.rules.cr5_insecure_random import CR5Rule
from cryptoaudit.rules.cr6_hardcoded_key import CR6Rule
from cryptoaudit.rules.cr7_insecure_tls import CR7Rule
from cryptoaudit.rules.cr8_weak_asymmetric import CR8Rule
from cryptoaudit.rules.cr9_weak_cipher import CR9Rule
from cryptoaudit.rules.cr10_timing_comparison import CR10Rule

__all__ = [
    "BaseRule",
    "CR1Rule",
    "CR2Rule",
    "CR3Rule",
    "CR4Rule",
    "CR5Rule",
    "CR6Rule",
    "CR7Rule",
    "CR8Rule",
    "CR9Rule",
    "CR10Rule",
]
