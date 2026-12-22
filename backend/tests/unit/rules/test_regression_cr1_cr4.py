"""Additional unit and regression tests for CR1-CR4 improvements."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine


def _findings_for(tmp_path: Path, rule_id: str, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(path).findings if f.rule_id == rule_id]


# --- CR1 --------------------------------------------------------------------------------------

def test_cr1_detects_hashlib_new_and_hmac_weak_digest(tmp_path: Path):
    code = """
import hashlib
import hmac

def store_password(password: str, key: bytes) -> str:
    h1 = hashlib.new("md5", password.encode()).hexdigest()
    h2 = hmac.new(key, password.encode(), digestmod="sha1").hexdigest()
    return h1 + h2
"""
    findings = _findings_for(tmp_path, "CR1", code)
    assert len(findings) == 2
    assert {f.matched_api for f in findings} == {"hashlib.new('md5')", "hmac.new(..., digestmod='sha1')"}


def test_cr1_does_not_flag_broad_auth_substring_or_hash_in_string(tmp_path: Path):
    code = """
import hashlib

def compute_author_etag(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def checksum_with_hash_in_string() -> str:
    return hashlib.md5("a#password".encode()).hexdigest()
"""
    assert _findings_for(tmp_path, "CR1", code) == []


# --- CR2 --------------------------------------------------------------------------------------

def test_cr2_detects_cryptodomex_variable_mode_and_ignores_custom_module(tmp_path: Path):
    code = """
from Cryptodome.Cipher import AES
from mylib import modes as fake_modes

def enc(key: bytes, data: bytes) -> bytes:
    mode = AES.MODE_ECB
    c = AES.new(key, mode)
    _ = fake_modes.ECB()
    return c.encrypt(data)
"""
    findings = _findings_for(tmp_path, "CR2", code)
    assert len(findings) == 1
    assert "Cryptodome.Cipher.AES.new" in findings[0].matched_api


def test_cr2_does_not_flag_bool_true_as_ecb_mode(tmp_path: Path):
    code = """
from Crypto.Cipher import AES

def weird(key: bytes) -> object:
    return AES.new(key, True)
"""
    assert _findings_for(tmp_path, "CR2", code) == []


# --- CR3 --------------------------------------------------------------------------------------

def test_cr3_detects_aead_static_nonce_and_reuse_and_skips_legacy_decrypt(tmp_path: Path):
    code = """
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STATIC_IV = b"0123456789abcdef"
STATIC_NONCE: bytes = bytes.fromhex("00112233445566778899aabb")

def enc_aead(key: bytes, pt: bytes) -> bytes:
    aes = AESGCM(key)
    c1 = aes.encrypt(STATIC_NONCE, pt, None)
    nonce = os.urandom(12)
    c2 = aes.encrypt(nonce, pt, None)
    c3 = aes.encrypt(nonce, pt, None)
    return c1 + c2 + c3

def legacy_dec(key: bytes, ct: bytes) -> bytes:
    return Cipher(algorithms.AES(key), modes.CBC(STATIC_IV)).decryptor().update(ct)
"""
    findings = _findings_for(tmp_path, "CR3", code)
    assert len(findings) == 2
    assert any("Static/constant nonce" in f.explanation for f in findings)
    assert any("Potential nonce reuse" in f.explanation for f in findings)


def test_cr3_isolates_same_named_class_methods(tmp_path: Path):
    code = """
from Crypto.Cipher import AES

class A:
    def encrypt(self, key: bytes):
        iv = b"1234567890123456"
        return AES.new(key, AES.MODE_CBC, iv=iv)

class B:
    def encrypt(self, key: bytes, iv: bytes):
        return AES.new(key, AES.MODE_CBC, iv=iv)
"""
    findings = _findings_for(tmp_path, "CR3", code)
    assert len(findings) == 1
    assert findings[0].line == 7


# --- CR4 --------------------------------------------------------------------------------------

def test_cr4_detects_binop_iterations_weak_prf_scrypt_argon2_bcrypt(tmp_path: Path):
    code = """
import hashlib
import os
import bcrypt
from argon2 import PasswordHasher

def bad_kdfs(password: str):
    k1 = hashlib.pbkdf2_hmac("sha1", password.encode(), os.urandom(16), 600000)
    k2 = hashlib.pbkdf2_hmac("sha256", password.encode(), os.urandom(16), 100 * 10)
    k3 = hashlib.scrypt(password.encode(), salt=b"fixed", n=1024, r=8, p=1)
    ph = PasswordHasher(time_cost=1, memory_cost=8192)
    s = bcrypt.gensalt(rounds=4)
    return k1, k2, k3, ph, s
"""
    findings = _findings_for(tmp_path, "CR4", code)
    explanations = "\n".join(f.explanation for f in findings)
    assert "Weak PRF hash algorithm 'sha1'" in explanations
    assert "Weak PBKDF2 iteration count (1,000)" in explanations
    assert "Weak scrypt cost parameter" in explanations
    assert "Weak Argon2 time_cost=1" in explanations
    assert "Weak Argon2 memory_cost=8192" in explanations
    assert "Weak bcrypt cost factor rounds=4" in explanations


def test_cr4_skips_legacy_verification_function_and_bool_iterations(tmp_path: Path):
    code = """
import hashlib
import os

_LEGACY_SALT = b"old"
_LEGACY_ITER = 1000

def verify_legacy_password(password: str, stored: str) -> bool:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), _LEGACY_SALT, _LEGACY_ITER).hex() == stored

def strong(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), os.urandom(16), 600000)
"""
    assert _findings_for(tmp_path, "CR4", code) == []
