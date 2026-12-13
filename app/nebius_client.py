"""Nebius Token Factory inference client with measured, non-synthetic telemetry."""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

DEFAULT_BASE_URL = "https://api.tokenfactory.nebius.com/v1"
DEFAULT_MODEL_ID = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
DEFAULT_TIMEOUT_SECONDS = 8.0

SYSTEM_PROMPT = (
    "You are PatchPilot, a dependency security engineer. You receive a deterministic "
    "audit produced by OSV.dev plus npm/PyPI registry metadata. Explain the highest "
    "risk findings and the safest upgrade path. Never invent CVE ids, versions or "
    "metrics. A safe target is the same release line (same minor while the major is "
    "zero); never call a target outside that line safe. Reply in at most 6 short "
    "sentences of plain prose, no markdown headings."
)


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        return default
    return value if value > 0 else default


class NebiusClient:
    """Thin async wrapper around ``openai.AsyncOpenAI`` pointed at Token Factory."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        client: Any | None = None,
    ) -> None:
        self.api_key = (api_key if api_key is not None else os.getenv("NEBIUS_API_KEY", "")) or ""
        self.base_url = (
            base_url or os.getenv("NEBIUS_BASE_URL") or DEFAULT_BASE_URL
        ).rstrip("/")
        self.model = model or os.getenv("NEBIUS_MODEL_ID") or DEFAULT_MODEL_ID
        self.timeout = (
            timeout if timeout is not None else _env_float("LLM_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)
        )
        self._client = client

    @property
    def configured(self) -> bool:
        return bool(self.api_key or self._client is not None)

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        from openai import AsyncOpenAI

        self._client = AsyncOpenAI(
            api_key=self.api_key,
            base_url=self.base_url,
            timeout=self.timeout,
            max_retries=0,
        )
        return self._client

    def _telemetry(self, **overrides: Any) -> dict:
        telemetry = {
            "model": self.model,
            "latencyMs": 0,
            "tokensPerSec": 0.0,
            "promptTokens": 0,
            "completionTokens": 0,
            "simulated": False,
            "fallback": False,
            "reason": None,
        }
        telemetry.update(overrides)
        return telemetry

    @staticmethod
    def _extract_text(completion: Any) -> str:
        choices = getattr(completion, "choices", None) or []
        if not choices:
            return ""
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if isinstance(content, str):
            return content.strip()
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                text = item.get("text") if isinstance(item, dict) else getattr(item, "text", None)
                if isinstance(text, str) and text.strip():
                    parts.append(text.strip())
            return " ".join(parts).strip()
        return ""

    async def complete(
        self,
        *,
        system_prompt: str = SYSTEM_PROMPT,
        user_prompt: str,
        fallback_text: str,
        max_tokens: int = 700,
        temperature: float = 0.2,
    ) -> dict:
        """Run one chat completion.

        Returns ``{"text", "telemetry"}``. Every failure mode degrades to
        ``fallback_text`` with ``fallback=True`` and a machine-readable reason.
        """
        started = time.perf_counter()

        def elapsed_ms() -> int:
            return max(1, int((time.perf_counter() - started) * 1000))

        if not self.configured:
            return {
                "text": fallback_text,
                "telemetry": self._telemetry(
                    latencyMs=0,
                    simulated=True,
                    fallback=True,
                    reason="nebius_api_key_missing",
                ),
            }

        completion: Any
        try:
            client = self._ensure_client()
            completion = await asyncio.wait_for(
                client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=temperature,
                    max_tokens=max_tokens,
                    extra_body={"chat_template_kwargs": {"thinking": False}},
                ),
                timeout=self.timeout,
            )
        except asyncio.TimeoutError:
            return {
                "text": fallback_text,
                "telemetry": self._telemetry(
                    latencyMs=elapsed_ms(),
                    simulated=True,
                    fallback=True,
                    reason="timeout",
                ),
            }
        except Exception as exc:
            return {
                "text": fallback_text,
                "telemetry": self._telemetry(
                    latencyMs=elapsed_ms(),
                    simulated=True,
                    fallback=True,
                    reason=f"request_failed:{type(exc).__name__}",
                ),
            }

        latency_ms = elapsed_ms()
        try:
            text = self._extract_text(completion)
        except Exception:
            text = ""
        if not text:
            return {
                "text": fallback_text,
                "telemetry": self._telemetry(
                    latencyMs=latency_ms,
                    simulated=True,
                    fallback=True,
                    reason="empty_completion",
                ),
            }

        usage = getattr(completion, "usage", None)
        prompt_tokens = getattr(usage, "prompt_tokens", 0) if usage is not None else 0
        completion_tokens = getattr(usage, "completion_tokens", 0) if usage is not None else 0
        try:
            prompt_tokens = int(prompt_tokens or 0)
            completion_tokens = int(completion_tokens or 0)
        except (TypeError, ValueError):
            prompt_tokens, completion_tokens = 0, 0

        tokens_per_sec = (
            round(completion_tokens / max(latency_ms / 1000.0, 0.001), 1)
            if completion_tokens > 0
            else 0.0
        )
        return {
            "text": text,
            "telemetry": self._telemetry(
                latencyMs=latency_ms,
                tokensPerSec=tokens_per_sec,
                promptTokens=prompt_tokens,
                completionTokens=completion_tokens,
                simulated=False,
                fallback=False,
                reason=None,
            ),
        }
