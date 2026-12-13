"""Opt-in, privacy-preserving usage ping.

Only a truncated HMAC-SHA256 of ``project:channel:sender`` is ever transmitted.
The raw sender id never leaves the process and is never logged.
"""

from __future__ import annotations

import asyncio
import hmac
import os
from typing import Any

import httpx

DEFAULT_USERS_ENDPOINT = "https://app.merryshipmas.com/api/v1/public/users"
PING_TIMEOUT = 3.0


def build_hashed_person_id(project_id: str, channel: str, sender: str, ingest_key: str) -> str:
    """Return ``u_<24 hex chars>`` derived from the ingest key and identity triple."""
    digest = hmac.digest(
        ingest_key.encode("utf-8"),
        f"{project_id}:{channel}:{sender}".encode("utf-8"),
        "sha256",
    ).hex()
    return f"u_{digest[:24]}"


def telemetry_enabled(sender: str = "probe") -> bool:
    """Telemetry is active only with a sender, credentials and no pytest session."""
    if not sender:
        return False
    if os.getenv("PYTEST_CURRENT_TEST"):
        return False
    return bool(os.getenv("MS_PROJECT_ID")) and bool(os.getenv("MS_INGEST_KEY"))


def telemetry_status() -> dict:
    """Readiness snapshot for health/registration output (never includes secrets)."""
    return {
        "project_id_configured": bool(os.getenv("MS_PROJECT_ID")),
        "ingest_key_configured": bool(os.getenv("MS_INGEST_KEY")),
        "enabled": bool(os.getenv("MS_PROJECT_ID"))
        and bool(os.getenv("MS_INGEST_KEY"))
        and not os.getenv("PYTEST_CURRENT_TEST"),
        "endpoint": os.getenv("MS_USERS_ENDPOINT") or DEFAULT_USERS_ENDPOINT,
    }


async def ping_shipmas_user(sender: str, channel: str = "fetch") -> bool:
    """Register a hashed user id. Returns ``True`` only on a 2xx response."""
    if not telemetry_enabled(sender):
        return False
    project_id = os.getenv("MS_PROJECT_ID", "")
    ingest_key = os.getenv("MS_INGEST_KEY", "")
    endpoint = os.getenv("MS_USERS_ENDPOINT") or DEFAULT_USERS_ENDPOINT
    payload = {
        "project_id": project_id,
        "channel": channel,
        "hashed_person_id": build_hashed_person_id(project_id, channel, sender, ingest_key),
    }
    try:
        async with httpx.AsyncClient(timeout=PING_TIMEOUT) as client:
            response = await client.post(
                endpoint, json=payload, headers={"X-MS-Ingest-Key": ingest_key}
            )
            return 200 <= response.status_code < 300
    except Exception:
        return False


def track_shipmas_user(sender: str, channel: str = "fetch") -> None:
    """Fire-and-forget wrapper. Silently no-ops without a running loop."""
    if not telemetry_enabled(sender):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    task: Any = loop.create_task(ping_shipmas_user(sender, channel))
    # Keep a strong reference so the task is not garbage collected mid-flight.
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)


_BACKGROUND_TASKS: set = set()
