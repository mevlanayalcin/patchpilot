# PatchPilot

Dependency CVE, license and safe-upgrade specialist. It reads a `package.json`, a
`requirements.txt`, a GitHub repository URL or an inline package list, checks every
pinned version against OSV.dev and the npm/PyPI registries, and returns a graded
report with a copy-paste upgrade command that does not silently cross a major
version.

Three surfaces, one engine:

| Surface | Entry point |
| --- | --- |
| Fetch.ai uAgents ACP chat agent (ASI:One) | `app/agent.py` |
| FastAPI workbench with staging cart and conflict resolver | `app/main.py` + `static/index.html` |
| Local CLI audit | `python -m app.agent --local-test "..."` |

Author: [@mevlanayalcin](https://github.com/mevlanayalcin)

## Local run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # fill NEBIUS_API_KEY if you want live narration
```

Run the agent (a private 0600 seed file is created on first use; set `AGENT_SEED` to
override it):

```bash
python -m app.agent
```

Run the workbench:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
# open http://localhost:8000
```

Print registration details without contacting the network:

```bash
python register_stub.py
```

One audit with no mailbox and no browser:

```bash
python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1, jsonwebtoken@8.5.1"
```

## Tests

```bash
pytest -v
```

Every HTTP call and every model call is faked; the suite runs offline. `pytest.ini`
sets `asyncio_mode = auto`, so async tests need no decorator.

## 30-second judge walkthrough

1. `uvicorn app.main:app` and open `http://localhost:8000` — no login, no cookie wall.
2. Click **Vulnerable Node/Express Stack**, press **Run audit**. The table fills with
   CVEs, fixed versions, licenses and the Nebius runtime badge fills with the measured
   `latencyMs` / `tokensPerSec` of that request.
3. Stage a package with **Safe**, then flip **Zero Breaking Changes** and stage
   **Latest** instead — the conflict resolver returns `MAJOR_BREAK` with pin / swap /
   rollback options. Undo and redo replay the staging history.
4. Click **Peer-Conflict React 18/19 Demo** and run it: `react 19` against
   `react-dom 18` produces a `PEER_MISMATCH` before any upgrade is staged.
5. Copy the one-line prompt card and send it to the agent on ASI:One.

One-line ASI:One prompt:

```
Audit npm:lodash@4.17.20, axios@0.21.1, jsonwebtoken@8.5.1
```

Follow-ups the agent answers: `safe only`, `alternatives`, `commands`,
`compare lodash vs axios`, `help`.

## What the numbers mean

- **Safety score** starts at 100 and subtracts per finding: `CRITICAL` -25, `HIGH` -14,
  `MEDIUM` -8, `LOW` -3, an unqueried/failed OSV lookup (`UNKNOWN`) -6, deprecated
  package -8, copyleft license -6, unknown license -2, major bump required -3, each
  conflict -4 (capped at five conflicts). Grade is A >= 90, B >= 80, C >= 70, D >= 60,
  otherwise F.
- **`minimal_safe_version`** is the highest stable fix that applies to the pinned
  version **on its current release line**; it never falls through to a higher major.
  While the major is zero, SemVer treats the minor digit as breaking, so `0.21.x` is a
  different line from `0.31.x` and `0.21.1 -> 0.31.0` is never labelled safe. With no
  same-line advisory fix it is the latest release on the current line, or the installed
  version when none exists. Advisories whose only fix is on another line stay in
  `open_advisories`; a fully hydrated row may also show clearly labelled `latest_*`
  commands that cross the line, while a partial or unverified row emits no command.
  Pre-release fixes (SemVer `-rc` and PEP 440 forms such as `2.0.0rc1`) are never
  recommended.
- **An incomplete OSV result cannot earn an A or B grade.** When the batch fails, a
  package is unpinned/unverified, the detail budget truncates advisories, or OSV
  returns a `next_page_token`, the safety score is capped at grade **C**.
- **Alias de-duplication is bounded by hydration.** OSV returns one record per advisory
  source, so the same CVE can arrive as a GHSA and a PYSEC. Records that expose the same
  CVE alias are merged before counting and scoring, and a disagreement keeps the higher
  severity and the higher fix (both ranges are retained). An unhydrated id has no alias data,
  so it stays a separate `UNKNOWN` until hydrated and a truncated count can still include
  alias duplicates. The count is therefore advisory ids, not a guaranteed unique-CVE
  count, while coverage is incomplete.
- **OSV coverage is explicit.** `osv_status` reports whether the batch succeeded,
  how many versions were skipped (`*` ranges), how many details were hydrated,
  whether the top-12 detail budget truncated the list, and whether OSV returned a
  `next_page_token` (treated as partial, never as a complete page). Advisories beyond
  the budget stay in `vulns` as `UNKNOWN`/`unhydrated`, never silently CLEAN; a failed
  lookup marks the package `lookup_failed`. The reply header reports unknown-severity
  findings next to critical count, and top findings are ordered by `SEVERITY_ORDER`
  while rotating across packages inside a severity band.
- **Nebius telemetry** is measured per request: `latencyMs` is wall-clock time around
  the completion and `tokensPerSec` is `completion_tokens / latency`. When the model is
  unavailable the report says `fallback` with the reason, names no model and prints no
  tok/s figure. A missing key says no model call was made; an attempted or failed call
  says the model output was not used. Nothing is estimated or invented.
- **A conflicting cart has no install command.** `/api/simulate-upgrade` returns
  `commands_suppressed=true`, empty `resolved_commands`, and blank
  `swaps_applied[].command` while `can_apply=false`; every command appears only after
  all peer/policy conflicts are resolved.

## HTTP API

| Route | Body | Returns |
| --- | --- | --- |
| `GET /` | — | the workbench (`static/index.html`) |
| `GET /api/health` | — | version, agent address, Agentverse/ASI:One links, Nebius state |
| `POST /api/audit` | `{"input", "zero_breaking", "block_copyleft"}` | full report (`osv_status`, `open_advisories`) + `telemetry` |
| `POST /api/simulate-upgrade` | `{"packages", "staged", "swaps", "zero_breaking", "block_copyleft"}` | `conflicts`, `resolved_commands`, `commands_suppressed`, `swaps_applied`, `can_apply` |

Bodies over 64KB get `413`, including chunked uploads without a `Content-Length`.

## Limits

- At most 20 packages per audit (the parser truncates at 20 and `/api/audit` rejects
  more than 20 if a caller bypasses the parser), and only the pinned/declared version is queried
  (`*` ranges are skipped by OSV). One batch call feeds at most 12 detail lookups,
  spread round-robin across packages; every remaining id stays visible as
  `UNKNOWN`/`unhydrated`.
- GitHub input is limited to `https://github.com/<owner>/<repo>`; the fetcher only
  touches `raw.githubusercontent.com` for `main`/`master` plus `package.json` or
  `requirements.txt`, with redirects disabled and a 64KB read cap.
- API bodies are capped at 64KB (`413` beyond that).
- Upstream timeouts: OSV batch 4s, OSV details 3s, registries 3.5s, LLM 8s, agent
  SLA 15s. Any failure degrades to a deterministic answer instead of an error page.

## Privacy

The optional usage ping sends only `u_<24 hex chars>`, an HMAC-SHA256 of
`project:channel:sender` keyed with the ingest key. Raw sender ids are never logged or
transmitted, and the ping is disabled unless `MS_PROJECT_ID` and `MS_INGEST_KEY` are
set. It never fires under pytest. The workbench loads no third-party browser script and
makes no analytics request; `MERRY_SHIPMAS_TELEMETRY_SLOT` is a documented marker, not
an external include.
