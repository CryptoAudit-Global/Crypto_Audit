"""Unit tests for CR9: Weak Symmetric Ciphers (coordinated with CR2)."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine


def _analyze(tmp_path: Path, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return AnalyzerEngine().analyze_file(path).findings


def test_cr9_detects_weak_ciphers_across_libraries(tmp_path: Path):
    code = """
from Crypto.Cipher import ARC4, Blowfish, CAST, DES, DES3
from Cryptodome.Cipher import ARC2
from cryptography.hazmat.primitives.ciphers import algorithms

def build(key: bytes, iv: bytes):
    c1 = DES.new(key[:8], DES.MODE_CBC, iv=iv[:8])
    c2 = DES3.new(key[:16], DES3.MODE_CBC, iv=iv[:8])
    c3 = Blowfish.new(key[:16], Blowfish.MODE_CBC, iv=iv[:8])
    c4 = ARC4.new(key)
    c5 = CAST.new(key[:16], CAST.MODE_CBC, iv=iv[:8])
    c6 = ARC2.new(key[:16], ARC2.MODE_CBC, iv=iv[:8])
    a1 = algorithms.TripleDES(key[:16])
    a2 = algorithms.ARC4(key)
    return c1, c2, c3, c4, c5, c6, a1, a2
"""
    cr9 = [f for f in _analyze(tmp_path, code) if f.rule_id == "CR9"]
    assert len(cr9) == 8


def test_cr9_does_not_duplicate_aes_ecb_from_cr2(tmp_path: Path):
    code = """
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def ecb(key: bytes):
    c1 = AES.new(key, AES.MODE_ECB)
    c2 = Cipher(algorithms.AES(key), modes.ECB())
    return c1, c2
"""
    findings = _analyze(tmp_path, code)
    assert len([f for f in findings if f.rule_id == "CR2"]) == 2
    assert [f for f in findings if f.rule_id == "CR9"] == []


def test_cr9_allows_aes_and_chacha20(tmp_path: Path):
    code = """
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

def secure(key: bytes):
    return AESGCM(key), ChaCha20Poly1305(key)
"""
    assert [f for f in _analyze(tmp_path, code) if f.rule_id == "CR9"] == []
