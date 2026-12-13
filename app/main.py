"""FastAPI companion workbench for PatchPilot."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv()

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, ValidationError

from app import __version__
from app.advisory import analyze_packages, detect_conflicts, license_risk, parse_semver
from app.nebius_client import NebiusClient
from app.parsers import is_safe_package_name, is_safe_version, parse_user_input
from app.telemetry import telemetry_status

MAX_BODY_BYTES = 64 * 1024
STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
INDEX_FILE = STATIC_DIR / "index.html"
ALLOWED_ORIGINS = [
    "https://app.shelled.ai",
    "https://patchpilot.188-42-81-83.sslip.io",
]

app = FastAPI(title="PatchPilot", version=__version__)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class AuditRequest(BaseModel):
    input: str = ""
    zero_breaking: bool = False
    block_copyleft: bool = False


class SimulateUpgradeRequest(BaseModel):
    packages: list[dict[str, Any]] = Field(default_factory=list)
    staged: dict[str, str] = Field(default_factory=dict)
    swaps: dict[str, str] = Field(default_factory=dict)
    zero_breaking: bool = False
    block_copyleft: bool = False


def derive_agent_address(seed: str | None = None) -> str | None:
    """Derive the Fetch.ai address without network access.

    ``AGENT_SEED`` wins; otherwise the same persisted private seed the agent uses is
    read so the workbench advertises the identity the agent will actually register.
    """
    value = seed
    if value is None:
        value = os.getenv("AGENT_SEED", "")
        if not (value or "").strip():
            from app.agent import agent_seed

            value = agent_seed()
    value = (value or "").strip()
    if not value:
        return None
    try:
        from uagents.crypto import Identity

        return Identity.from_seed(value, 0).address
    except Exception:
        return None


def _handle_url(address: str | None) -> str:
    configured = (os.getenv("NEXT_PUBLIC_FETCH_HANDLE") or "").strip()
    if configured:
        return configured
    return address or ""


def agentverse_url(address: str | None) -> str:
    configured = (os.getenv("AGENTVERSE_URL") or "").strip()
    if configured:
        return configured
    if not address:
        return ""
    return f"https://agentverse.ai/agents/details/{address}/profile"


def asi1_url(address: str | None) -> str:
    configured = (os.getenv("ASI1_URL") or "").strip()
    if configured:
        return configured
    handle = (os.getenv("NEXT_PUBLIC_FETCH_HANDLE") or "").strip().lstrip("@")
    if handle:
        return f"https://asi1.ai/ai/{handle}"
    return ""


async def read_json_body(request: Request) -> dict[str, Any]:
    """Read a JSON object body while enforcing the 64KB cap.

    The body is consumed incrementally so a missing (or chunked) Content-Length
    cannot push more than the cap into memory.
    """
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="payload exceeds the 64KB limit")
    buffer = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        buffer.extend(chunk)
        if len(buffer) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload exceeds the 64KB limit")
    body = bytes(buffer)
    if not body:
        return {}
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON body must be an object")
    return payload


def _fallback_advisory(report: dict) -> str:
    rows = report.get("packages") or []
    if not rows:
        return "No dependencies were audited."
    riskiest = max(
        rows,
        key=lambda row: (
            len(row.get("vulns") or []),
            row.get("severity") or "CLEAN",
        ),
    )
    unverified = [
        row
        for row in rows
        if row.get("findings_status") not in {None, "clean", "findings"}
    ]
    if report.get("total_cves"):
        target = riskiest.get("minimal_safe_version")
        current = riskiest.get("current_version")
        verified = (
            target
            and target != "*"
            and current
            and current != "*"
            and riskiest.get("findings_status") in {None, "clean", "findings"}
            and parse_semver(str(target)) > parse_semver(str(current))
        )
        if verified:
            return (
                f"{report['total_cves']} known vulnerabilities across {len(rows)} packages "
                f"({report.get('critical_count', 0)} critical). Patch {riskiest['name']} to "
                f"{target} first, then re-run the audit."
            )
        return (
            f"{report['total_cves']} known vulnerabilities across {len(rows)} packages "
            f"({report.get('critical_count', 0)} critical). No verified fix is available "
            f"for {riskiest['name']}; review its open advisories before upgrading."
        )
    if unverified:
        return (
            f"No hydrated CVEs, but {len(unverified)} of {len(rows)} package(s) have "
            "incomplete OSV coverage. Treat this as unverified, not clean, and re-run "
            "the audit."
        )
    return (
        f"No known CVEs across {len(rows)} audited versions. Keep majors pinned and "
        "re-audit after each dependency change."
    )


def _advisory_prompt(report: dict, meta: dict) -> str:
    compact = {
        "detected_format": meta.get("detected_format"),
        "source": meta.get("source"),
        "grade": report.get("grade"),
        "safety_score": report.get("safety_score"),
        "total_cves": report.get("total_cves"),
        "critical_count": report.get("critical_count"),
        "osv_status": report.get("osv_status"),
        "conflicts": [item.get("kind") for item in report.get("conflicts") or []],
        "packages": [
            {
                "name": row.get("name"),
                "ecosystem": row.get("ecosystem"),
                "current": row.get("current_version"),
                "latest": row.get("latest_version"),
                "minimal_safe": row.get("minimal_safe_version"),
                "severity": row.get("severity"),
                "findings_status": row.get("findings_status"),
                "open_advisories": [
                    item.get("id") for item in (row.get("open_advisories") or [])[:3]
                ],
                "license": row.get("license"),
                "deprecated": row.get("deprecated"),
                "vulns": [
                    {
                        "id": vuln.get("cve") or vuln.get("id"),
                        "severity": vuln.get("severity"),
                        "fixed": vuln.get("fixed"),
                    }
                    for vuln in (row.get("vulns") or [])[:3]
                ],
            }
            for row in (report.get("packages") or [])[:8]
        ],
    }
    return (
        "Audit payload (JSON):\n"
        + json.dumps(compact, ensure_ascii=False, sort_keys=True)
        + "\nSummarise the risk and the safest upgrade path."
    )


def _safe_version(value: Any, field: str) -> str:
    text = str(value if value is not None else "").strip()
    if not is_safe_version(text):
        raise HTTPException(status_code=400, detail=f"unsafe {field}")
    return text


def _normalize_analysis_row(raw: dict[str, Any]) -> dict:
    name = str(raw.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="every package needs a name")
    ecosystem = raw.get("ecosystem") if raw.get("ecosystem") in {"npm", "pypi"} else "npm"
    if not is_safe_package_name(name, ecosystem):
        raise HTTPException(status_code=400, detail=f"unsafe package name: {name!r}")
    current = _safe_version(
        raw.get("current_version") or raw.get("version") or "*", "current_version"
    )
    latest = raw.get("latest_version")
    if latest not in (None, ""):
        latest = _safe_version(latest, "latest_version")
    else:
        latest = None
    minimal = _safe_version(raw.get("minimal_safe_version") or current, "minimal_safe_version")
    license_name = raw.get("license") if isinstance(raw.get("license"), str) else None
    return {
        "name": name,
        "ecosystem": ecosystem,
        "current_version": current,
        "latest_version": latest,
        "minimal_safe_version": minimal,
        "major_bump": bool(raw.get("major_bump")),
        "license": license_name,
        "license_risk": raw.get("license_risk") or license_risk(license_name),
        "deprecated": raw.get("deprecated"),
        "vulns": raw.get("vulns") or [],
        "severity": raw.get("severity") or "CLEAN",
        "alternative": _normalize_alternative(raw.get("alternative")),
        "peer_typescript": raw.get("peer_typescript"),
    }


def _normalize_alternative(raw: Any) -> dict | None:
    if not isinstance(raw, dict):
        return None
    name = raw.get("name") or raw.get("replacement")
    if not isinstance(name, str) or not name.strip():
        return None
    return {
        "name": name.strip(),
        "ecosystem": raw.get("ecosystem") or "npm",
        "reason": raw.get("reason") or "",
        "license": raw.get("license"),
    }


def _swap_command(ecosystem: str, old: str, new: str) -> str:
    if ecosystem == "npm":
        return f"npm uninstall {old} && npm install {new}"
    return f"pip uninstall -y {old} && pip install {new}"


def _resolved_commands(rows: list[dict], staged: dict[str, str]) -> dict:
    per_package: list[dict] = []
    npm: list[str] = []
    pypi: list[str] = []
    for row in sorted(rows, key=lambda item: item["name"]):
        target = staged.get(row["name"]) or row.get("minimal_safe_version") or row["current_version"]
        target = str(target).strip()
        if not target or target == "*":
            command = (
                f"npm install {row['name']}"
                if row["ecosystem"] == "npm"
                else f"pip install {row['name']}"
            )
            token = row["name"]
        elif row["ecosystem"] == "npm":
            command = f"npm install {row['name']}@{target}"
            token = f"{row['name']}@{target}"
        else:
            command = f"pip install {row['name']}=={target}"
            token = f"{row['name']}=={target}"
        if row["ecosystem"] == "npm":
            npm.append(token)
        else:
            pypi.append(token)
        per_package.append(
            {"name": row["name"], "target_version": target or "*", "command": command}
        )
    return {
        "npm": f"npm install {' '.join(npm)}" if npm else "",
        "pypi": f"pip install {' '.join(pypi)}" if pypi else "",
        "per_package": per_package,
    }


@app.get("/")
async def index() -> FileResponse:
    if not INDEX_FILE.is_file():
        raise HTTPException(status_code=500, detail="static/index.html is missing")
    return FileResponse(INDEX_FILE, media_type="text/html")


@app.get("/api/health")
async def health() -> dict:
    address = derive_agent_address()
    nebius = NebiusClient()
    return {
        "status": "ok",
        "version": __version__,
        "agent_name": os.getenv("AGENT_NAME") or "patchpilot",
        "agent_address": address,
        "agentverse_url": agentverse_url(address),
        "asi1_url": asi1_url(address),
        "shelled_share_url": (os.getenv("SHELLED_SHARE_URL") or "").strip(),
        "public_base_url": (os.getenv("PUBLIC_BASE_URL") or "").strip(),
        "nebius_configured": nebius.configured,
        "nebius_model": nebius.model,
        "shipmas_telemetry": telemetry_status()["enabled"],
    }


@app.post("/api/audit")
async def audit(request: Request) -> dict:
    payload = await read_json_body(request)
    try:
        body = AuditRequest.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="invalid audit request") from exc
    if not body.input.strip():
        raise HTTPException(status_code=400, detail="input is required")

    async with httpx.AsyncClient(follow_redirects=True) as client:
        packages, meta = await parse_user_input(body.input, client)
        if not packages:
            return {
                "ok": False,
                "meta": meta,
                "packages": [],
                "conflicts": [],
                "upgrade_commands": {},
                "telemetry": None,
                "advisory": "",
            }
        report = await analyze_packages(
            packages,
            client=client,
            zero_breaking=body.zero_breaking,
            block_copyleft=body.block_copyleft,
        )

    fallback = _fallback_advisory(report)
    llm = await NebiusClient().complete(
        user_prompt=_advisory_prompt(report, meta),
        fallback_text=fallback,
    )
    return {
        **report,
        "ok": True,
        "meta": meta,
        "advisory": llm["text"],
        "telemetry": {
            "model": llm["telemetry"]["model"],
            "latencyMs": llm["telemetry"]["latencyMs"],
            "tokensPerSec": llm["telemetry"]["tokensPerSec"],
            "fallback": llm["telemetry"]["fallback"],
            "reason": llm["telemetry"]["reason"],
        },
    }


@app.post("/api/simulate-upgrade")
async def simulate_upgrade(request: Request) -> dict:
    payload = await read_json_body(request)
    try:
        body = SimulateUpgradeRequest.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail="invalid simulate-upgrade request") from exc
    rows = [_normalize_analysis_row(item) for item in body.packages]
    by_name = {row["name"]: row for row in rows}
    for name, target in body.staged.items():
        if not is_safe_version(str(target).strip()):
            raise HTTPException(
                status_code=400, detail=f"unsafe staged version for {name!r}"
            )
    swaps: dict[str, str] = {}
    for name, target in body.swaps.items():
        value = str(target).strip()
        if not value:
            continue
        if name not in by_name:
            continue
        if not is_safe_package_name(value, by_name[name]["ecosystem"]):
            raise HTTPException(status_code=400, detail=f"unsafe swap target for {name!r}")
        swaps[name] = value
    active_rows = [row for row in rows if row["name"] not in swaps]
    conflicts = detect_conflicts(
        active_rows, body.staged, body.zero_breaking, body.block_copyleft
    )
    return {
        "conflicts": conflicts,
        "resolved_commands": _resolved_commands(active_rows, body.staged),
        "swaps": swaps,
        "swaps_applied": [
            {
                "from": name,
                "to": swaps[name],
                "command": _swap_command(by_name[name]["ecosystem"], name, swaps[name]),
            }
            for name in swaps
        ],
        "can_apply": not conflicts,
        "staged": body.staged,
    }


if __name__ == "__main__":  # pragma: no cover - manual run entry point
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT") or 8000),
        reload=False,
    )
