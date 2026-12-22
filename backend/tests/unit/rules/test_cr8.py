"""Unit tests for CR8: Weak Asymmetric Cryptography and Insecure RSA Padding."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine


def _cr8_findings(tmp_path: Path, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(path).findings if f.rule_id == "CR8"]


def test_cr8_detects_weak_keys_curves_and_pkcs1v15_encryption(tmp_path: Path):
    code = """
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives import hashes
from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

def weak(pub, data: bytes):
    k1 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    k2 = RSA.generate(1024)
    k3 = ec.generate_private_key(ec.SECP192R1())
    ct1 = pub.encrypt(data, padding.PKCS1v15())
    cipher = PKCS1_v1_5.new(k2)
    return k1, k2, k3, ct1, cipher
"""
    findings = _cr8_findings(tmp_path, code)
    assert len(findings) == 5
    apis = {f.matched_api for f in findings}
    assert "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" in apis
    assert "Crypto.PublicKey.RSA.generate" in apis
    assert "cryptography.hazmat.primitives.asymmetric.ec.SECP192R1" in apis
    assert "cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15" in apis
    assert "Crypto.Cipher.PKCS1_v1_5.new" in apis


def test_cr8_allows_secure_keys_oaep_and_pkcs1v15_signing(tmp_path: Path):
    code = """
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

def secure(priv, pub, data: bytes):
    k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    k2 = ec.generate_private_key(ec.SECP256R1())
    ct = pub.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    sig = priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return k1, k2, ct, sig
"""
    assert _cr8_findings(tmp_path, code) == []
