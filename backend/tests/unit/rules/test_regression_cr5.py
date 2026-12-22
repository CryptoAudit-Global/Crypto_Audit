"""Regression tests for CR5: CSPRNG/non-PRNG exclusions, comment stripping, and token matching."""

from pathlib import Path

import pytest

from cryptoaudit.analysis.analyzer import AnalyzerEngine


def _cr5_findings(tmp_path: Path, code: str):
    source_file = tmp_path / "sample.py"
    source_file.write_text(code, encoding="utf-8")
    return [f for f in AnalyzerEngine().analyze_file(source_file).findings if f.rule_id == "CR5"]


def test_cr5_does_not_flag_system_random(tmp_path: Path):
    code = """
import random
from random import SystemRandom

def generate_session_token() -> str:
    rng = random.SystemRandom()
    token = rng.choice("abcdef0123456789")
    rng2 = SystemRandom()
    api_key = "".join(rng2.choice("abcdef") for _ in range(32))
    return token + api_key
"""
    assert _cr5_findings(tmp_path, code) == []


def test_cr5_does_not_flag_seed_or_shuffle_automatically(tmp_path: Path):
    code = """
import random

def generate_session_token(items: list[str]) -> list[str]:
    random.seed(12345)
    random.shuffle(items)
    return items
"""
    assert _cr5_findings(tmp_path, code) == []


@pytest.mark.parametrize(
    "code",
    [
        """
import random

def pick_number() -> int:
    return random.randint(1, 6)  # not a session token
""",
        """
import random

def pick_item(items: list[str]) -> str:
    value = random.choice(items)  # secret sauce for ordering
    return value
""",
        """
import random

def pick_code(
    items: list[str],
) -> str:
    value = random.choice(  # api_key comment on multiline call
        items
    )
    return value
""",
    ],
)
def test_cr5_ignores_inline_comments(tmp_path: Path, code: str):
    assert _cr5_findings(tmp_path, code) == []


@pytest.mark.parametrize(
    "ident",
    [
        "author",
        "author_name",
        "secretary",
        "secretary_id",
        "tokenizer",
        "tokenize_text",
        "authorization_label",
        "sessionable",
    ],
)
def test_cr5_avoids_substring_false_positives(tmp_path: Path, ident: str):
    code = f"""
import random

def choose_{ident}({ident}_list: list[str]) -> str:
    {ident} = random.choice({ident}_list)
    return {ident}
"""
    assert _cr5_findings(tmp_path, code) == []


def test_cr5_still_detects_security_sensitive_random_usage(tmp_path: Path):
    code = """
import random
from random import randint as ri

def create_auth_token() -> str:
    return str(random.getrandbits(128))

def issue_api_key() -> str:
    apiKey = str(ri(100000, 999999))
    return apiKey

def build_payload(chars: str) -> dict[str, str]:
    return {"session_token": "".join(random.choice(chars) for _ in range(16))}

def make_reset() -> str:
    password_reset_code = "".join(random.choice("ABC#123") for _ in range(8))
    return password_reset_code
"""
    findings = _cr5_findings(tmp_path, code)
    assert len(findings) == 4
    assert [f.line for f in findings] == [6, 9, 13, 16]
    assert {f.matched_api for f in findings} == {
        "random.getrandbits",
        "random.randint",
        "random.choice",
    }


def test_cr5_detects_token_with_hash_in_string_literal(tmp_path: Path):
    code = """
import random

def pick_reset() -> str:
    return "".join(random.choice("a#b") for _ in range(8))  # benign
"""
    # Keyword is in variable on same line after string containing '#'
    code2 = """
import random

def pick_value() -> str:
    val = random.choice("a#b"); reset_code = val  # benign
    return reset_code
"""
    assert _cr5_findings(tmp_path, code) == []
    assert len(_cr5_findings(tmp_path, code2)) == 1
