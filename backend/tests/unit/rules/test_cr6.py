"""Unit tests for CR6: Hardcoded Cryptographic Keys and Secrets."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine
from cryptoaudit.analysis.ast_parser import parse_source_file
from cryptoaudit.rules.registry import load_default_rules


def _cr6_findings(tmp_path: Path, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(path).findings if f.rule_id == "CR6"]


def test_cr6_detects_hardcoded_keys_hmac_jwt_and_pem(tmp_path: Path):
    code = """
import hmac
import jwt
from Crypto.Cipher import AES
from cryptography.fernet import Fernet

SECRET_KEY = "super-real-signing-secret-123"
PEM = "-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----"

def ops(data: bytes, msg: bytes):
    c = AES.new(b"0123456789abcdef", AES.MODE_GCM)
    f = Fernet(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    m = hmac.new(b"my-hmac-key-value", msg, "sha256")
    t = jwt.encode({"sub": "1"}, "jwt-hardcoded-secret", algorithm="HS256")
    return c, f, m, t
"""
    findings = _cr6_findings(tmp_path, code)
    apis = {f.matched_api for f in findings}
    assert "assign:SECRET_KEY" in apis
    assert "PEM_PRIVATE_KEY" in apis
    assert "Crypto.Cipher.AES.new" in apis
    assert "cryptography.fernet.Fernet" in apis
    assert "hmac.new" in apis
    assert "jwt.encode" in apis


def test_cr6_ignores_env_loaded_keys_and_placeholders(tmp_path: Path):
    code = """
import hmac
import os

SECRET_KEY = "changeme"
JWT_SECRET = "<replace-with-your-key>"

def sign(msg: bytes) -> bytes:
    key = os.environ["SIGNING_KEY"].encode()
    return hmac.new(key, msg, "sha256").digest()
"""
    assert _cr6_findings(tmp_path, code) == []


def test_cr6_direct_module_eval_for_zero_call_file(tmp_path: Path):
    """Documents direct evaluate_module() support when a file has zero imported calls."""
    path = tmp_path / "pem_only.py"
    path.write_text('PRIV = "-----BEGIN EC PRIVATE KEY-----\\nabc\\n-----END EC PRIVATE KEY-----"\n', encoding="utf-8")
    cr6 = next(r for r in load_default_rules() if r.rule_id == "CR6")
    findings = cr6.evaluate_module(parse_source_file(path))
    assert len(findings) == 1
    assert findings[0].matched_api == "PEM_PRIVATE_KEY"
