"""PatchPilot Fetch.ai uAgents ACP entry point.

Run the agent:
    python -m app.agent

Run one deterministic audit without touching the mailbox:
    python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1"
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import secrets
import sys
import tempfile
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

if __package__ in (None, ""):  # supports `python app/agent.py`
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from app.advisory import (
    SEVERITY_ORDER,
    analyze_packages,
    parse_semver,
    same_release_line,
)
from app.nebius_client import SYSTEM_PROMPT, NebiusClient
from app.parsers import parse_inline_query, parse_user_input
from app.telemetry import track_shipmas_user

try:  # optional at import time so tests never require a .env file
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover - dotenv is a declared dependency
    pass

REPLY_HEADER = "### PatchPilot — Dependency & CVE Audit"
AGENT_DISPLAY_NAME = "PatchPilot"
DEFAULT_SLA_SECONDS = 15.0
MAX_FINDINGS = 5

LOCAL_TEST_MODE = False

HELP_TEXT = "\n".join(
    [
        REPLY_HEADER,
        "**PatchPilot helps**",
        "- Paste a `package.json`, a `requirements.txt`, a GitHub repo URL, or inline packages.",
        "- Inline example: `npm:lodash@4.17.20, axios@0.21.1` or `pypi:requests==2.25.0`",
        "- Follow-ups: `safe only`, `alternatives`, `commands`, `compare lodash vs axios`, `help`",
        "",
        "Example prompt: `Audit npm:lodash@4.17.20, axios@0.21.1, jsonwebtoken@8.5.1`",
    ]
)


class ConversationMemory:
    """Bounded per-sender memory: 4 turns, 256 senders, 30 minute TTL."""

    def __init__(
        self,
        *,
        max_turns: int = 4,
        max_senders: int = 256,
        ttl: timedelta = timedelta(minutes=30),
    ) -> None:
        self.max_turns = max_turns
        self.max_senders = max_senders
        self.ttl = ttl
        self._sessions: OrderedDict[str, dict] = OrderedDict()

    def _prune(self, now: datetime) -> None:
        expired = [
            sender
            for sender, session in self._sessions.items()
            if now - session["updated"] > self.ttl
        ]
        for sender in expired:
            self._sessions.pop(sender, None)

    def get(self, sender: str) -> dict | None:
        now = datetime.now(timezone.utc)
        self._prune(now)
        session = self._sessions.get(sender)
        if session is None:
            return None
        self._sessions.move_to_end(sender)
        return session

    def remember(
        self,
        sender: str,
        *,
        role: str,
        text: str,
        analysis: dict | None = None,
        source_text: str | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        self._prune(now)
        session = self._sessions.get(sender)
        if session is None:
            session = {"turns": [], "analysis": None, "source_text": None, "updated": now}
            self._sessions[sender] = session
        session["turns"].append({"role": role, "text": text[:2000], "ts": now.isoformat()})
        del session["turns"][:-self.max_turns]
        if analysis is not None:
            session["analysis"] = analysis
        if source_text is not None:
            session["source_text"] = source_text[:2000]
        session["updated"] = now
        self._sessions.move_to_end(sender)
        while len(self._sessions) > self.max_senders:
            self._sessions.popitem(last=False)

    def clear(self) -> None:
        self._sessions.clear()


MEMORY = ConversationMemory()


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        return default
    return value if value > 0 else default


def _sla_seconds() -> float:
    return _env_float("AGENT_SLA_SECONDS", DEFAULT_SLA_SECONDS)


def _public_base_url() -> str:
    return (os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")


def severity_rank(value: str | None) -> int:
    return SEVERITY_ORDER.get(str(value or "").upper(), 0)


def _policy_from_text(text: str) -> tuple[bool, bool]:
    lowered = text.lower()
    zero_breaking = any(
        token in lowered
        for token in ("zero breaking", "zero-breaking", "no major", "no-major", "no breaking")
    )
    block_copyleft = any(
        token in lowered
        for token in ("block copyleft", "block-copyleft", "no copyleft", "no-copyleft")
    )
    return zero_breaking, block_copyleft


def _detect_intent(text: str) -> str:
    lowered = text.strip().lower()
    if lowered in {"help", "?", "/help", "usage", "start"} or lowered.startswith("help "):
        return "help"
    # A message that carries package specs (or an explicit audit verb) is an audit,
    # even when it also mentions a follow-up keyword such as "alternatives".
    if _looks_like_audit_request(lowered):
        return "audit"
    if "safe only" in lowered or lowered in {"safe-only", "safe"}:
        return "safe_only"
    if "alternatives" in lowered or lowered in {"alternative", "alt"}:
        return "alternatives"
    if lowered.startswith("commands") or lowered in {"command", "install", "install commands"}:
        return "commands"
    if lowered.startswith("compare ") or lowered.startswith("compare:"):
        return "compare"
    return "audit"


def _looks_like_audit_request(lowered: str) -> bool:
    if lowered.startswith("audit"):
        return True
    markers = (
        "npm:",
        "pypi:",
        "package.json",
        "requirements.txt",
        "requirements.in",
        "github.com/",
        "http://",
        "https://",
    )
    if any(marker in lowered for marker in markers):
        return True
    # Inline natural language specs such as "lodash@4.17.20" still need an audit.
    return bool(re.search(r"[a-z0-9@/_-]+@\d", lowered) or re.search(r"[a-z0-9_-]+==\d", lowered))


def _telemetry_line(telemetry: dict | None) -> str:
    data = telemetry or {}
    if data.get("fallback"):
        reason = data.get("reason") or "unavailable"
        if reason == "nebius_api_key_missing":
            return (
                "Model: deterministic fallback (nebius_api_key_missing); "
                "no model call was made."
            )
        return (
            f"Model: deterministic fallback ({reason}); "
            "model output was not used."
        )
    model = data.get("model") or "unset"
    latency = int(data.get("latencyMs") or 0)
    tokens_per_sec = float(data.get("tokensPerSec") or 0.0)
    return f"Model: {model} | Latency: {latency}ms | {tokens_per_sec:.1f} tok/s"


def _summary_line(analysis: dict) -> str:
    critical = analysis.get("critical_count", 0)
    unknown = analysis.get("unknown_count", 0)
    critical_text = f"{critical} critical"
    if unknown:
        critical_text += f" ({unknown} unknown)"
    return (
        f"**Grade {analysis.get('grade', 'F')} · Safety {analysis.get('safety_score', 0)}/100 · "
        f"{analysis.get('total_cves', 0)} CVE(s) · {critical_text} · "
        f"{analysis.get('package_count', 0)} packages**"
    )


def _source_line(meta: dict | None) -> str:
    if not meta:
        return ""
    source = meta.get("source") or "inline"
    detected = meta.get("detected_format") or "inline"
    line = f"Source: {source} ({detected})"
    if meta.get("truncated"):
        line += " · manifest truncated at 64KB"
    if meta.get("error"):
        line += f" · note: {meta['error']}"
    return line


def _sorted_rows(analysis: dict) -> list[dict]:
    rows = list(analysis.get("packages") or [])
    return sorted(
        rows,
        key=lambda row: (
            -severity_rank(row.get("severity")),
            -len(row.get("vulns") or []),
            row.get("name") or "",
        ),
    )


def _finding_lines(analysis: dict, limit: int = MAX_FINDINGS) -> list[str]:
    """Severity-ordered findings, spread across packages before repeating one.

    A strict ``SEVERITY_ORDER`` sort is preserved. Within a severity band the package
    with the fewest already-shown findings goes first, so one noisy package cannot
    hide every other package in the reply.
    """
    lines: list[str] = []
    rows = _sorted_rows(analysis)
    remaining: list[tuple[dict, dict]] = [
        (row, vuln) for row in rows for vuln in (row.get("vulns") or [])
    ]
    shown_per_package: dict[str, int] = {}
    while remaining and len(lines) < limit:
        top_severity = max(
            severity_rank(vuln.get("severity")) for _, vuln in remaining
        )
        band = [
            pair
            for pair in remaining
            if severity_rank(pair[1].get("severity")) == top_severity
        ]
        band.sort(
            key=lambda pair: (
                shown_per_package.get(pair[0]["name"], 0),
                pair[0]["name"],
                str(pair[1].get("fixed") or ""),
                str(pair[1].get("cve") or pair[1].get("id") or ""),
            )
        )
        row, vuln = band[0]
        remaining.remove((row, vuln))
        shown_per_package[row["name"]] = shown_per_package.get(row["name"], 0) + 1
        lines.append(_finding_line(row, vuln))
    if not lines:
        unverified = [
            row
            for row in rows
            if row.get("findings_status") not in {None, "clean"}
        ]
        if unverified:
            lines.append(
                f"- No hydrated CVEs, but {len(unverified)} package(s) are unverified — "
                "this is not a clean result (see coverage below)."
            )
        else:
            lines.append("- No known CVEs for the audited versions.")
    for row in rows:
        if len(lines) >= limit:
            break
        if row.get("deprecated"):
            lines.append(f"- `{row['name']}` is deprecated: {row['deprecated']}")
    return lines


def _finding_line(row: dict, vuln: dict) -> str:
    identifier = vuln.get("cve") or vuln.get("id") or "OSV"
    severity = str(vuln.get("severity") or "HIGH").upper()
    fixed = vuln.get("fixed")
    if fixed:
        fix_text = f" · fix `{fixed}`"
    elif vuln.get("unhydrated"):
        fix_text = " · fix unknown (not hydrated)"
    else:
        fix_text = " · no fix published"
    summary = (vuln.get("summary") or "").strip().rstrip(".")
    summary_text = f" — {summary}" if summary else ""
    return (
        f"- `{row['name']}@{row.get('current_version')}` **{severity}** {identifier}"
        f"{summary_text}{fix_text}"
    )


def _command_lines(analysis: dict, *, safe: bool = True) -> list[str]:
    commands = analysis.get("upgrade_commands") or {}
    prefix = "safe_" if safe else "latest_"
    selected = [
        commands.get(f"{prefix}npm"),
        commands.get(f"{prefix}pypi"),
    ]
    selected = [command for command in selected if command]
    if not selected and safe:
        return ["No verified safe upgrade target; review the findings and coverage notes."]
    if not selected:
        return ["No upgrade command needed for these versions."]
    return ["```bash", *selected, "```"]


def _conflict_lines(analysis: dict, limit: int = 4) -> list[str]:
    conflicts = analysis.get("conflicts") or []
    if not conflicts:
        return []
    lines = ["", "**Policy / peer conflicts**"]
    for conflict in conflicts[:limit]:
        lines.append(
            f"- `{conflict['package']}` · {conflict['kind']} · {conflict['message']}"
        )
    if len(conflicts) > limit:
        lines.append(f"- +{len(conflicts) - limit} more")
    return lines


def _coverage_lines(analysis: dict) -> list[str]:
    """Surface OSV coverage gaps and advisories left open by the chosen target."""
    rows = _sorted_rows(analysis)
    status = analysis.get("osv_status") or {}
    notes: list[str] = []
    if status.get("ok") is False:
        notes.append(
            f"- **OSV lookup failed** ({status.get('error') or 'unknown error'}); "
            "affected packages are unverified, not clean."
        )
    if status.get("unhydrated") or status.get("truncated"):
        notes.append(
            f"- **Advisory detail incomplete**: hydrated {status.get('hydrated', 0)} "
            f"of {status.get('hydrated', 0) + status.get('unhydrated', 0)} ids; "
            f"{status.get('unhydrated', 0)} remain UNKNOWN "
            "(fix unknown, not hydrated)."
        )
    if status.get("pagination"):
        notes.append(
            f"- **OSV paginated**: {status.get('pagination')} package(s) returned more "
            "advisories than the first page; coverage is partial."
        )
    if status.get("skipped"):
        notes.append(
            f"- {status.get('skipped')} unpinned package(s) were not queried by OSV."
        )
    for row in rows:
        finding_status = row.get("findings_status")
        if finding_status == "lookup_failed":
            notes.append(f"- `{row['name']}`: OSV lookup failed; findings unverified.")
        elif finding_status == "skipped_unpinned":
            notes.append(f"- `{row['name']}`: unpinned version; OSV not queried.")
        elif finding_status == "partial":
            if row["name"] in (status.get("pagination_packages") or []):
                notes.append(
                    f"- `{row['name']}`: OSV returned additional pages; coverage is partial."
                )
            else:
                notes.append(
                    f"- `{row['name']}`: some advisory details are unhydrated (UNKNOWN)."
                )
        open_items = row.get("open_advisories") or []
        if not open_items:
            continue
        selected = open_items[:3]
        identifiers = ", ".join(
            str(item.get("cve") or item.get("id") or "OSV") for item in selected
        )
        extra = f" +{len(open_items) - 3}" if len(open_items) > 3 else ""
        installed = parse_semver(str(row.get("current_version") or "0"))
        fixed_candidates = [
            (parse_semver(str(item.get("fixed"))), str(item.get("fixed")))
            for item in open_items
            if item.get("fixed")
        ]
        above = [pair for pair in fixed_candidates if pair[0] > installed]
        fixed = min(above)[1] if above else (min(fixed_candidates)[1] if fixed_candidates else None)
        has_unhydrated = any(item.get("unhydrated") for item in open_items)
        if fixed and has_unhydrated:
            fix_note = f"; nearest known fix `{fixed}` (hydrated advisories only)"
        elif fixed:
            fix_note = f"; nearest fix `{fixed}`"
        elif all(item.get("unhydrated") for item in selected):
            fix_note = "; fix unknown (not hydrated)"
        else:
            fix_note = "; no fix published"
        notes.append(
            f"- `{row['name']}` leaves {identifiers}{extra} open{fix_note}."
        )
    return notes


def _upgrade_target(row: dict) -> str | None:
    """A verified target strictly above the installed version, or None."""
    target = row.get("minimal_safe_version")
    current = row.get("current_version")
    if not target or target == "*" or not current or current == "*":
        return None
    if row.get("findings_status") not in {None, "clean", "findings"}:
        return None
    if parse_semver(str(target)) <= parse_semver(str(current)):
        return None
    if not same_release_line(str(current), str(target)):
        return None
    return str(target)



def _deterministic_advice(analysis: dict | None) -> str:
    if not analysis or not analysis.get("packages"):
        return "No dependencies to advise on."
    rows = _sorted_rows(analysis)
    pieces: list[str] = []
    total = int(analysis.get("total_cves") or 0)
    if total:
        pieces.append(
            f"{total} known vulnerabilities across {analysis.get('package_count', 0)} "
            f"packages ({analysis.get('critical_count', 0)} critical)."
        )
        riskiest = rows[0]
        top_vuln = (riskiest.get("vulns") or [None])[0]
        target = _upgrade_target(riskiest)
        if top_vuln and target:
            identifier = top_vuln.get("cve") or top_vuln.get("id")
            pieces.append(
                f"Start with {riskiest['name']} ({identifier}) — move to {target}."
            )
        elif top_vuln and riskiest.get("findings_status") in {
            "partial",
            "lookup_failed",
            "skipped_unpinned",
        }:
            pieces.append(
                f"OSV coverage for {riskiest['name']} is incomplete, so no verified "
                "target is offered yet."
            )
        elif top_vuln:
            pieces.append(
                f"No verified same-release-line fix is available for {riskiest['name']}; "
                "review its open advisories before upgrading."
            )
    else:
        unverified = [
            row
            for row in rows
            if row.get("findings_status") not in {None, "clean"}
        ]
        if unverified:
            pieces.append(
                f"OSV coverage is incomplete for {len(unverified)} package(s); "
                "0 hydrated CVEs is not a clean result."
            )
        else:
            pieces.append(
                f"No known CVEs for the {analysis.get('package_count', 0)} audited versions."
            )
    deprecated = [row["name"] for row in rows if row.get("deprecated")]
    if deprecated:
        pieces.append("Deprecated packages: " + ", ".join(deprecated[:4]) + ".")
    if analysis.get("conflicts"):
        pieces.append(
            f"{len(analysis['conflicts'])} peer/policy conflict(s) must be resolved before applying."
        )
    else:
        pieces.append("No peer or policy conflicts detected.")
    pieces.append(
        f"Safety score {analysis.get('safety_score', 0)}/100 (grade {analysis.get('grade', 'F')})."
    )
    return " ".join(pieces)


def _compose_audit_reply(analysis: dict, meta: dict | None, llm: dict | None) -> str:
    telemetry = (llm or {}).get("telemetry")
    coverage = _coverage_lines(analysis)
    lines = [
        REPLY_HEADER,
        _summary_line(analysis),
        _source_line(meta),
        "",
        "**Top findings**",
        *_finding_lines(analysis),
        *([ "", "**OSV coverage**", *coverage] if coverage else []),
        *_conflict_lines(analysis),
        "",
        "**Copy-paste safe upgrade**",
        *_command_lines(analysis, safe=True),
        "",
        "**Advisor note**",
        (llm or {}).get("text") or _deterministic_advice(analysis),
        "",
    ]
    base_url = _public_base_url() or "http://localhost:8000"
    lines.append(f"Companion workbench: {base_url}")
    lines.append(_telemetry_line(telemetry))
    return "\n".join(lines)


def _llm_prompt(analysis: dict, meta: dict | None) -> str:
    rows = _sorted_rows(analysis)[:8]
    payload = {
        "detected_format": (meta or {}).get("detected_format"),
        "grade": analysis.get("grade"),
        "safety_score": analysis.get("safety_score"),
        "total_cves": analysis.get("total_cves"),
        "critical_count": analysis.get("critical_count"),
        "unknown_count": analysis.get("unknown_count"),
        "osv_status": analysis.get("osv_status"),
        "safe_target_rule": (
            "minimal_safe is the only same-release-line target. Never call a target "
            "outside that line safe; for 0.x the minor digit is breaking."
        ),
        "conflicts": [conflict["kind"] for conflict in analysis.get("conflicts") or []],
        "packages": [
            {
                "name": row["name"],
                "ecosystem": row["ecosystem"],
                "current": row["current_version"],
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
            for row in rows
        ],
    }
    return (
        "Audit payload (JSON):\n"
        + json.dumps(payload, ensure_ascii=False, sort_keys=True)
        + "\nSummarise the risk and the safest upgrade path."
    )


def _no_packages_reply(meta: dict | None) -> str:
    reason = (meta or {}).get("error") or "no dependencies detected"
    return "\n".join(
        [
            REPLY_HEADER,
            f"**Nothing to audit — {reason}.**",
            "Send a `package.json`, a `requirements.txt`, a GitHub repo URL, or inline "
            "packages such as `npm:lodash@4.17.20, axios@0.21.1`.",
            "",
            "Example prompt: `Audit npm:lodash@4.17.20, axios@0.21.1`",
        ]
    )


def _need_audit_reply(intent: str) -> str:
    return "\n".join(
        [
            REPLY_HEADER,
            f"**No audit in this session yet — `{intent.replace('_', ' ')}` needs one first.**",
            "Send `npm:lodash@4.17.20, axios@0.21.1` (or a manifest) and I will audit it, "
            "then this follow-up will work.",
        ]
    )


def _target_major_break(row: dict) -> bool:
    target = row.get("minimal_safe_version")
    current = row.get("current_version")
    if not target or target == "*" or not current or current == "*":
        return False
    return parse_semver(target)[0] > parse_semver(current)[0]


def _followup_safe_only(analysis: dict) -> str:
    all_rows = _sorted_rows(analysis)
    verified = [
        row
        for row in all_rows
        if row.get("findings_status") in {None, "clean", "findings"}
    ]
    unverified = [
        row
        for row in all_rows
        if row.get("findings_status") not in {None, "clean", "findings"}
    ]
    safe_rows = [row for row in verified if not _target_major_break(row)]
    deferred = [row for row in all_rows if _target_major_break(row)]
    if not safe_rows:
        lines = [
            REPLY_HEADER,
            "**Safe-only view**",
            "Every audited package either needs a major bump to reach its fix or has "
            "unverified OSV coverage, so there is no patch or minor upgrade to apply.",
        ]
        if deferred:
            lines.append(f"Deferred major bumps: {', '.join(row['name'] for row in deferred[:6])}")
        if unverified:
            lines.append(
                f"Unverified (not offered): {', '.join(row['name'] for row in unverified[:6])}"
            )
        lines.extend(["", "Ask for `alternatives` if you want curated replacements instead."])
        return "\n".join(lines)
    rows = [row for row in safe_rows if _upgrade_target(row)]
    already_latest = [
        row["name"]
        for row in safe_rows
        if not _upgrade_target(row)
    ]
    if not rows:
        lines = [
            REPLY_HEADER,
            "**Safe-only view**",
            "Every audited package is already on its safest same-release-line version.",
        ]
        if deferred:
            lines.append(f"Deferred major bumps: {', '.join(row['name'] for row in deferred[:6])}")
        if unverified:
            lines.append(
                f"Unverified (not offered): {', '.join(row['name'] for row in unverified[:6])}"
            )
        lines.extend(["", "Ask for `alternatives` if you want curated replacements instead."])
        return "\n".join(lines)
    commands = []
    npm = [
        f"{row['name']}@{row.get('minimal_safe_version')}"
        for row in rows
        if row["ecosystem"] == "npm" and row.get("minimal_safe_version") not in (None, "*")
    ]
    pypi = [
        f"{row['name']}=={row.get('minimal_safe_version')}"
        for row in rows
        if row["ecosystem"] != "npm" and row.get("minimal_safe_version") not in (None, "*")
    ]
    if npm:
        commands.append(f"npm install {' '.join(npm)}")
    if pypi:
        commands.append(f"pip install {' '.join(pypi)}")
    lines = [
        REPLY_HEADER,
        "**Safe-only view — zero major breaks**",
        *[
            f"- `{row['name']}` {row.get('current_version')} → "
            f"{row.get('minimal_safe_version')} ({row.get('severity')})"
            for row in rows
        ],
        "",
        "```bash",
        *(commands or ["# nothing to pin"]),
        "```",
    ]
    if deferred:
        lines.append(f"Deferred major bumps: {', '.join(row['name'] for row in deferred[:6])}")
    if already_latest:
        lines.append(
            f"Already on the safest same-release-line version: {', '.join(already_latest[:6])}"
        )
    return "\n".join(lines)


def _followup_alternatives(analysis: dict) -> str:
    rows = [row for row in _sorted_rows(analysis) if row.get("alternative")]
    lines = [REPLY_HEADER, "**Curated alternatives**"]
    for row in rows:
        alternative = row["alternative"]
        flags = []
        if not row.get("deprecated"):
            flags.append("maintained")
        if alternative.get("license"):
            flags.append(str(alternative["license"]))
        suffix = f" ({', '.join(flags)})" if flags else ""
        lines.append(
            f"- `{row['name']}` → `{alternative['name']}`{suffix} — {alternative.get('reason', '')}"
        )
    if not rows:
        lines.append(
            "- No curated replacement for the audited packages. Patch or pin them instead: "
            "`commands` shows the exact install line."
        )
    lines.extend(
        [
            "",
            "Swap only after checking the replacement's API surface and license.",
        ]
    )
    return "\n".join(lines)


def _followup_commands(analysis: dict) -> str:
    return "\n".join(
        [
            REPLY_HEADER,
            "**Copy-paste upgrade commands**",
            "Safe (patch/minor, keeps majors):",
            *_command_lines(analysis, safe=True),
            "",
            "Latest (may include major bumps):",
            *_command_lines(analysis, safe=False),
        ]
    )


def _parse_compare(text: str) -> list:
    body = text.strip()
    body = re.sub(r"^compare\s*:?\s*", "", body, flags=re.IGNORECASE)
    parts = re.split(r"\s+(?:vs\.?|versus)\s+", body, maxsplit=1, flags=re.IGNORECASE)
    if len(parts) != 2:
        return []
    specs = []
    for part in parts:
        parsed = parse_inline_query(part)
        if parsed:
            specs.append(parsed[0])
    return specs if len(specs) == 2 else []


def _compare_row_lines(left: dict, right: dict) -> list[str]:
    def cell(row: dict | None) -> str:
        if row is None:
            return "not in this audit"
        vuln_count = len(row.get("vulns") or [])
        return (
            f"{row.get('severity')} · {vuln_count} CVE(s) · {row.get('license') or 'unknown license'}"
            f" · latest {row.get('latest_version') or 'n/a'}"
            + (" · deprecated" if row.get("deprecated") else "")
        )

    return [
        f"- `{left.get('name', 'left')}` {left.get('current_version', '?')}: {cell(left)}",
        f"- `{right.get('name', 'right')}` {right.get('current_version', '?')}: {cell(right)}",
    ]


def _compare_verdict(left: dict, right: dict) -> str:
    left_rank = severity_rank(left.get("severity"))
    right_rank = severity_rank(right.get("severity"))
    if left_rank == right_rank == 0:
        return "Both are clean; decide on license and maintenance signals."
    if left_rank == right_rank:
        return (
            f"Both are equally risky ({left.get('severity')} vs {right.get('severity')}); "
            f"decide on license, maintenance signals and how deep each package is in the tree."
        )
    safer = left if left_rank < right_rank else right
    riskier = right if safer is left else left
    target = _upgrade_target(riskier)
    if target:
        return (
            f"`{safer.get('name')}` is the lower-risk dependency "
            f"({safer.get('severity')} vs {riskier.get('severity')}); upgrade "
            f"`{riskier.get('name')}` to {target} first."
        )
    return (
        f"`{safer.get('name')}` is the lower-risk dependency "
        f"({safer.get('severity')} vs {riskier.get('severity')}); no verified fix is "
        f"available for `{riskier.get('name')}` yet."
    )


async def _compare_reply(
    message: str,
    state: dict | None,
    *,
    memory: ConversationMemory,
    sender: str,
    client: httpx.AsyncClient | None,
) -> str:
    specs = _parse_compare(message)
    if not specs:
        return "\n".join(
            [
                REPLY_HEADER,
                "**Compare needs two packages** — for example `compare lodash vs axios`.",
            ]
        )
    analysis = (state or {}).get("analysis")
    rows = {row["name"]: row for row in (analysis or {}).get("packages", [])}
    missing = [spec for spec in specs if spec.name not in rows]
    if missing:
        owns_client = client is None
        active_client = client
        try:
            if active_client is None:
                active_client = httpx.AsyncClient(follow_redirects=False)
            fetched = await analyze_packages(missing, client=active_client)
        finally:
            if owns_client and active_client is not None:
                await active_client.aclose()
        for row in fetched.get("packages", []):
            rows[row["name"]] = row
    left = rows.get(specs[0].name) or {
        "name": specs[0].name,
        "current_version": specs[0].version,
        "severity": "CLEAN",
    }
    right = rows.get(specs[1].name) or {
        "name": specs[1].name,
        "current_version": specs[1].version,
        "severity": "CLEAN",
    }
    lines = [
        REPLY_HEADER,
        f"**Compare: `{left['name']}` vs `{right['name']}`**",
        *_compare_row_lines(left, right),
        "",
        _compare_verdict(left, right),
    ]
    memory.remember(sender, role="user", text=message)
    memory.remember(sender, role="assistant", text="\n".join(lines))
    return "\n".join(lines)


def _sla_fallback(message: str, state: dict | None, elapsed_ms: int) -> str:
    excerpt = " ".join(message.split())[:120]
    lines = [
        REPLY_HEADER,
        f"**Partial result — SLA budget reached while auditing `{excerpt}`.**",
        "The live OSV/registry pass did not finish inside the response budget, so I am "
        "returning the last known state instead of guessing.",
        "Retry with 5 or fewer packages, or send a manifest so the batch stays small.",
    ]
    previous = (state or {}).get("analysis")
    if previous:
        lines.extend(
            [
                "",
                f"Last completed audit: Grade {previous.get('grade')} · "
                f"Safety {previous.get('safety_score')}/100 · "
                f"{previous.get('total_cves')} CVE(s)",
            ]
        )
    lines.extend(["", _telemetry_line({"latencyMs": elapsed_ms, "fallback": True, "reason": "sla_timeout"})])
    return "\n".join(lines)


async def _run_audit(
    raw: str,
    client: httpx.AsyncClient,
    *,
    nebius: NebiusClient | None,
) -> tuple[str, dict | None, dict]:
    zero_breaking, block_copyleft = _policy_from_text(raw)
    packages, meta = await parse_user_input(raw, client)
    if not packages:
        return _no_packages_reply(meta), None, meta
    analysis = await analyze_packages(
        packages,
        client=client,
        zero_breaking=zero_breaking,
        block_copyleft=block_copyleft,
    )
    llm_client = nebius or NebiusClient()
    llm = await llm_client.complete(
        system_prompt=SYSTEM_PROMPT,
        user_prompt=_llm_prompt(analysis, meta),
        fallback_text=_deterministic_advice(analysis),
    )
    return _compose_audit_reply(analysis, meta, llm), analysis, meta


async def handle_user_query(
    text: str,
    sender: str,
    *,
    client: httpx.AsyncClient | None = None,
    nebius: NebiusClient | None = None,
    memory: ConversationMemory | None = None,
    sla_seconds: float | None = None,
) -> str:
    """Turn one inbound chat turn into a markdown reply."""
    message = (text or "").strip()
    store = memory or MEMORY
    if not message:
        return HELP_TEXT

    intent = _detect_intent(message)
    state = store.get(sender)

    if intent == "help":
        return HELP_TEXT
    if intent in {"safe_only", "alternatives", "commands"}:
        if not state or not state.get("analysis"):
            return _need_audit_reply(intent)
        analysis = state["analysis"]
        if intent == "safe_only":
            reply = _followup_safe_only(analysis)
        elif intent == "alternatives":
            reply = _followup_alternatives(analysis)
        else:
            reply = _followup_commands(analysis)
        store.remember(sender, role="user", text=message)
        store.remember(sender, role="assistant", text=reply)
        return reply
    if intent == "compare":
        return await _compare_reply(
            message,
            state,
            memory=store,
            sender=sender,
            client=client,
        )

    sla = sla_seconds if sla_seconds is not None else _sla_seconds()
    owns_client = client is None
    active_client = client
    started = time.perf_counter()
    try:
        if active_client is None:
            active_client = httpx.AsyncClient(follow_redirects=False)
        try:
            reply, analysis, _meta = await asyncio.wait_for(
                _run_audit(message, active_client, nebius=nebius), timeout=sla
            )
        except asyncio.TimeoutError:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            reply = _sla_fallback(message, state, elapsed_ms)
            store.remember(sender, role="assistant", text=reply)
            return reply
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reply = "\n".join(
                [
                    REPLY_HEADER,
                    f"**Audit failed cleanly — {type(exc).__name__}.**",
                    "The upstream registry/OSV call did not complete; retry shortly or use a "
                    "manifest with fewer packages.",
                ]
            )
            store.remember(sender, role="assistant", text=reply)
            return reply
    finally:
        if owns_client and active_client is not None:
            await active_client.aclose()

    store.remember(sender, role="user", text=message)
    if analysis is not None:
        store.remember(sender, role="assistant", text=reply, analysis=analysis, source_text=message)
    else:
        store.remember(sender, role="assistant", text=reply)
    return reply


def extract_text(message) -> str:
    """Join every non-empty text part of a ChatMessage."""
    parts: list[str] = []
    for item in getattr(message, "content", None) or []:
        text = getattr(item, "text", None)
        if isinstance(text, str) and text.strip():
            parts.append(text.strip())
    return "\n".join(parts).strip()


async def handle_chat_message(ctx, sender: str, msg) -> None:
    """ACP handler: acknowledge first, then answer non-empty text turns."""
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement,
        ChatMessage,
        TextContent,
    )

    await ctx.send(
        sender,
        ChatAcknowledgement(
            timestamp=datetime.now(timezone.utc),
            acknowledged_msg_id=msg.msg_id,
        ),
    )
    text = extract_text(msg)
    if not text:
        return
    if not LOCAL_TEST_MODE:
        track_shipmas_user(sender, channel="fetch")
    reply = await handle_user_query(text, sender)
    await ctx.send(
        sender,
        ChatMessage(
            timestamp=datetime.now(timezone.utc),
            msg_id=uuid4(),
            content=[TextContent(type="text", text=reply)],
        ),
    )


async def handle_chat_ack(ctx, sender: str, msg) -> None:
    """Handle inbound ChatAcknowledgement frames required by chat_protocol_spec."""
    ctx.logger.debug("Chat ack for %s", getattr(msg, "acknowledged_msg_id", None))


def build_chat_protocol():
    from uagents import Protocol
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement,
        ChatMessage,
        chat_protocol_spec,
    )

    protocol = Protocol(spec=chat_protocol_spec)
    protocol.on_message(ChatMessage)(handle_chat_message)
    protocol.on_message(ChatAcknowledgement)(handle_chat_ack)
    return protocol


def _seed_file() -> Path:
    configured = (os.getenv("PATCHPILOT_SEED_FILE") or "").strip()
    if configured:
        return Path(configured).expanduser()
    state_dir = (os.getenv("PATCHPILOT_STATE_DIR") or "").strip()
    base = Path(state_dir).expanduser() if state_dir else Path.home() / ".patchpilot"
    return base / "agent_seed"


def _read_seed_file(path: Path) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    if len(value) < 16:
        # Empty or partially written files are treated as missing.
        return ""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value


def _persist_seed(path: Path, value: str) -> None:
    """Atomically publish ``value`` without exposing a partial seed file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".agent_seed.", text=True
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o600)
        try:
            # link() is atomic and fails if another process already published a seed.
            os.link(temp_name, path)
        except FileExistsError:
            existing = _read_seed_file(path)
            if existing:
                return
            os.replace(temp_name, path)
        except OSError:
            os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except OSError:
            pass


def agent_seed() -> str:
    """Return a private, stable seed: env override or a 0600 mode persisted file.

    The old public ``sha256("patchpilot-seed::<name>")`` derivation let anyone
    reproduce the identity; the seed is now 256 bits from the OS CSPRNG and the
    file is readable by the operator only. Read-only filesystems yield an ephemeral
    seed instead of a 500 from ``/api/health``.
    """
    seed = (os.getenv("AGENT_SEED") or "").strip()
    if seed:
        return seed
    path = _seed_file()
    existing = _read_seed_file(path)
    if existing:
        return existing
    generated = secrets.token_hex(32)
    try:
        _persist_seed(path, generated)
    except OSError:
        return generated
    return _read_seed_file(path) or generated


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _event_loop() -> asyncio.AbstractEventLoop:
    """Return a loop usable by uAgents both in the CLI and in a sync test call."""
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        pass
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    return loop


def build_agent():
    from uagents import Agent

    handle = (os.getenv("NEXT_PUBLIC_FETCH_HANDLE") or "").strip() or None
    return Agent(
        name=os.getenv("AGENT_NAME") or "patchpilot",
        seed=agent_seed(),
        port=int(_env_float("AGENT_PORT", 8011)),
        mailbox=_env_bool("AGENT_MAILBOX", True),
        publish_agent_details=True,
        description=(
            "PatchPilot audits npm and PyPI dependencies for CVEs, licenses and safe "
            "upgrade paths."
        ),
        handle=handle,
        loop=_event_loop(),
    )


def _cli(argv: list[str] | None = None) -> int:
    global LOCAL_TEST_MODE
    parser = argparse.ArgumentParser(prog="patchpilot", description="PatchPilot agent")
    parser.add_argument(
        "--local-test",
        dest="local_test",
        metavar="TEXT",
        default=None,
        help="Run one audit locally without starting the mailbox.",
    )
    args = parser.parse_args(argv)
    if args.local_test is not None:
        LOCAL_TEST_MODE = True
        print(asyncio.run(handle_user_query(args.local_test, "local-test")))
        return 0
    agent = build_agent()
    agent.include(build_chat_protocol(), publish_manifest=True)
    agent.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
