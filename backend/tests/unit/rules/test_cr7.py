"""Unit tests for CR7: Insecure TLS/SSL Configuration."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine
from cryptoaudit.analysis.ast_parser import parse_source_file
from cryptoaudit.rules.registry import load_default_rules


def _cr7_findings(tmp_path: Path, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(path).findings if f.rule_id == "CR7"]


def test_cr7_detects_disabled_verification_and_deprecated_tls(tmp_path: Path):
    code = """
import ssl
import httpx
import requests

def fetch(url: str):
    r1 = requests.get(url, verify=False)
    r2 = httpx.get(url, verify=False)
    c = httpx.Client(verify=False)
    u = ssl._create_unverified_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return r1, r2, c, u, ctx
"""
    findings = _cr7_findings(tmp_path, code)
    apis = {f.matched_api for f in findings}
    assert "requests.get" in apis
    assert "httpx.get" in apis
    assert "httpx.Client" in apis
    assert "ssl._create_unverified_context" in apis
    assert "ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)" in apis
    assert "check_hostname=False" in apis
    assert "ssl.CERT_NONE" in apis


def test_cr7_allows_verified_requests_and_modern_tls(tmp_path: Path):
    code = """
import ssl
import httpx
import requests

def fetch(url: str):
    r1 = requests.get(url, verify=True)
    r2 = httpx.get(url)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return r1, r2, ctx
"""
    assert _cr7_findings(tmp_path, code) == []


def test_cr7_direct_module_eval_for_zero_call_helper(tmp_path: Path):
    path = tmp_path / "disable_tls.py"
    path.write_text("def weaken(ctx):\n    ctx.check_hostname = False\n", encoding="utf-8")
    cr7 = next(r for r in load_default_rules() if r.rule_id == "CR7")
    findings = cr7.evaluate_module(parse_source_file(path))
    assert len(findings) == 1
    assert findings[0].matched_api == "check_hostname=False"
