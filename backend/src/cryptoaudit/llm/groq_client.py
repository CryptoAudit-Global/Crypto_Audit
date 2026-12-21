"""Explicitly selected Groq backend using the shared chat completion format."""

import time
import urllib.error
from typing import Optional

from cryptoaudit.llm.openrouter_client import OpenRouterClient
from cryptoaudit.utils.errors import CryptoAuditError, ErrorCode


class GroqClient(OpenRouterClient):
    name = "groq"
    label = "Groq"

    def __init__(self, api_key: str, timeout: float = 120.0) -> None:
        super().__init__(api_key, base_url="https://api.groq.com/openai/v1", timeout=timeout)

    def _headers(self) -> dict:
        return {**super()._headers(), "User-Agent": "CryptoAudit/0.1.0"}

    def _request(self, method: str, path: str, payload: Optional[dict], timeout: Optional[float] = None) -> dict:
        if payload is not None:
            payload["max_completion_tokens"] = payload.pop("max_tokens")
        # Retry rejected requests only. Never regenerate a completed candidate.
        retries = 0
        while True:
            try:
                return super()._request(method, path, payload, timeout)
            except CryptoAuditError as exc:
                cause = exc.__cause__
                if method == "POST" and isinstance(cause, urllib.error.HTTPError) and cause.code == 429 and retries < 2:
                    try:
                        delay = float((cause.headers or {}).get("Retry-After", "60"))
                    except ValueError:
                        delay = 60
                    if 0 <= delay <= 65:
                        retries += 1
                        time.sleep(delay + 1)
                        continue
                raise
