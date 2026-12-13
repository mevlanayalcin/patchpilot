#!/usr/bin/env python3
"""Print PatchPilot registration details without contacting any network service."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dotenv import load_dotenv

load_dotenv()

from app.agent import agent_seed  # noqa: E402
from app.nebius_client import NebiusClient  # noqa: E402
from app.telemetry import telemetry_status  # noqa: E402


def derive_address(seed: str) -> str:
    try:
        from uagents.crypto import Identity

        return Identity.from_seed(seed, 0).address
    except Exception as exc:  # pragma: no cover - dependency failure path
        return f"unavailable ({type(exc).__name__})"


def main() -> int:
    seed = agent_seed()
    address = derive_address(seed)
    handle = (os.getenv("NEXT_PUBLIC_FETCH_HANDLE") or "").strip().lstrip("@")
    agentverse = (os.getenv("AGENTVERSE_URL") or "").strip() or (
        f"https://agentverse.ai/agents/details/{address}/profile"
    )
    asi1 = (os.getenv("ASI1_URL") or "").strip() or (f"https://asi1.ai/ai/{handle}" if handle else "(set NEXT_PUBLIC_FETCH_HANDLE after claiming handle)")
    nebius = NebiusClient()
    telemetry = telemetry_status()

    print("PatchPilot registration stub")
    print(f"  agent name      : {os.getenv('AGENT_NAME') or 'patchpilot'}")
    print(f"  agent address   : {address}")
    print(f"  mailbox         : {os.getenv('AGENT_MAILBOX') or 'true'}")
    print(f"  agentverse      : {agentverse}")
    print(f"  asi:one handle  : {asi1}")
    print(
        "  nebius          : "
        + (f"{nebius.model} via {nebius.base_url}" if nebius.configured else "not configured (set NEBIUS_API_KEY)")
    )
    print(
        "  shipmas ping    : "
        + ("ready (hashed ids only)" if telemetry["enabled"] else "disabled (missing MS_PROJECT_ID/MS_INGEST_KEY)")
    )
    print("  next step       : python -m app.agent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
