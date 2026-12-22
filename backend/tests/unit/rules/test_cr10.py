"""Unit tests for CR10: Non-Constant-Time Secret Comparison."""

from pathlib import Path

from cryptoaudit.analysis.analyzer import AnalyzerEngine
from cryptoaudit.analysis.ast_parser import parse_source_file
from cryptoaudit.rules.registry import load_default_rules


def _cr10_findings(tmp_path: Path, code: str):
    path = tmp_path / "sample.py"
    path.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(path).findings if f.rule_id == "CR10"]


def test_cr10_detects_timing_unsafe_secret_and_digest_comparisons(tmp_path: Path):
    code = """
import hashlib
import hmac

def verify(provided_token: str, expected_token: str, data: bytes, expected_sig: str) -> bool:
    bad1 = provided_token == expected_token
    bad2 = hashlib.sha256(data).hexdigest() == expected_sig
    bad3 = expected_sig != "deadbeef"
    return bad1 and bad2 and bad3
"""
    findings = _cr10_findings(tmp_path, code)
    assert len(findings) == 3
    assert {f.matched_api for f in findings} == {"compare:==", "compare:!="}


def test_cr10_allows_compare_digest_and_non_secret_or_trivial_checks(tmp_path: Path):
    code = """
import hmac

def safe(provided_token: str, expected_token: str, user_name: str) -> bool:
    if provided_token == "" or provided_token == None:
        return False
    if user_name == "alice":
        return hmac.compare_digest(provided_token, expected_token)
    return False
"""
    assert _cr10_findings(tmp_path, code) == []


def test_cr10_direct_module_eval_for_zero_call_file(tmp_path: Path):
    """Documents direct evaluate_module() support when a file has zero imported calls."""
    path = tmp_path / "cmp_only.py"
    path.write_text("def check(api_key: str, expected_api_key: str) -> bool:\n    return api_key == expected_api_key\n", encoding="utf-8")
    cr10 = next(r for r in load_default_rules() if r.rule_id == "CR10")
    findings = cr10.evaluate_module(parse_source_file(path))
    assert len(findings) == 1
    assert findings[0].matched_api == "compare:=="
