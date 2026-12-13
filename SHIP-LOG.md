# SHIP-LOG

Engineering log for the first shippable build. Every entry was executed on this
machine; nothing below is estimated.

## Build

- Scaffolded `requirements.txt`, `pytest.ini`, `.gitignore`, `.env.example`.
- Installed into `.venv` (Python 3.12.3): fastapi 0.168.0, uvicorn 0.56.0, httpx 0.28.1,
  uagents 0.26.1, uagents-core 0.4.12, openai 3.68.0, pydantic 2.14.4, pytest 9.2.0,
  pytest-asyncio 1.5.0. No pinning beyond the declared ranges.
- Confirmed the ACP surface before writing the handler: `ChatMessage` and
  `ChatAcknowledgement` are pydantic v1 models from `uagents_core.models.Model`, with
  `content` / `msg_id` / `timestamp` and `acknowledged_msg_id` respectively.

## Implementation notes worth remembering

- Inline parsing needed two passes: prose in the same sentence as a version
  (`check requests==2.25.0 pyyaml 5.4.1`) only works if the token scanner accepts a
  bare whitespace separator between name and version, and stop-words are filtered
  before they become packages.
- An `npm:` prefix is global to the list, but a `==` pin always wins back to PyPI.
  That keeps `pypi:fastapi@0.100.0, requests@2.25.0` correct while still handling
  `npm:lodash@4.17.20, requests==2.25.0`.
- The first URL routing treated only GitHub links as URLs, so `https://evil.example/x`
  fell through to inline parsing. Detection order is now JSON, requirements, URL,
  inline — URLs that are not exactly `https://github.com/<owner>/<repo>` are refused
  with `unsupported or unsafe repository URL`, which is what the SSRF test asserts.
- OSV batch responses are positional. A test fixture that shipped a fixed four-result
  payload exposed this: any subset query read the wrong row. The fake now resolves the
  `queries` body, which is how the real service behaves.
- `minimal_safe_version` initially took the smallest published fix. On the live API
  that produced `axios@0.30.3` while a `HIGH` advisory was only fixed in `0.31.1`, so
  the field now takes the highest fix at or above the current version. Live result:
  `lodash 4.17.20 -> 4.18.0`, `axios 0.21.1 -> 0.33.0`, both same-major.
- Peer-conflict resolutions were empty unless something was staged, because the pin
  target was derived from the effective version. Resolutions now compute an explicit
  aligned target (`19.0.0` for `react-dom` against `react 19`, `0.100.0` floor for
  `fastapi`, and so on).
- Findings were dominated by one package (five axios rows, no lodash). The reply now
  emits one advisory per package first, then fills the remaining slots.
- Review hardening: OSV detail hydration is round-robin and keeps every unhydrated id
  as an `UNKNOWN` finding with `osv_status` counters; OSV failure, non-200 and `*`
  versions are reported (`lookup_failed`, `skipped_unpinned`) instead of CLEAN.
  `open_advisories` lists findings whose fix is left open by the chosen same-major
  safe version.
- Peer checks now run on installed versions; latest versions only feed the explicit
  `MAJOR_BREAK` policy. The TypeScript rule reads the installed plugin's published
  `peerDependencies.typescript` range against the TypeScript version and skips a plugin
  staged to another version whose range was not fetched. FastAPI 0.100+ is correctly
  accepted with pydantic v1 or v2, and next 15 accepts react 18.2+.
- Package names and versions are validated with strict npm/PyPI patterns before any
  install command, including `/api/simulate-upgrade` `staged` / `swaps`. OSV package
  matching uses PEP 503 normalization for PyPI names (`Flask_Cors` matches
  `flask-cors`), so a normalized name cannot lose its fix. Wildcard targets are never
  turned into `@*` / `==*` pins.
- `agent_seed()` now creates a private 0600 seed file with `secrets.token_hex(32)` and
  the health endpoint derives the same address; the public SHA-256 derivation is gone.
  Writes use a temp file plus an atomic hard link, empty/partial files are regenerated,
  existing permissions are tightened, and a read-only state returns an ephemeral seed
  instead of a 500. `build_chat_protocol()` uses `Protocol(spec=chat_protocol_spec)`
  plus an acknowledgement handler, and the sync test path supplies an event loop.
- ACP replies now carry an **OSV coverage** block: failure, partial hydration,
  unpinned packages, unhydrated ids and open advisories. “No known CVEs” is only emitted
  when every package is genuinely clean, the grade is capped at C when coverage is
  incomplete, and safe commands exclude unchanged or unverified rows. A missing fix is
  printed as “no fix published” or “fix unknown (not hydrated)”, never as the affected
  version.
- The test fixture blocks `socket.socket.connect` in addition to
  `httpx.AsyncClient.send`, so sync HTTP stacks and uagents transports cannot open a
  socket either. The workbench no longer loads the third-party
  `app.merryshipmas.com/u.js` script; `MERRY_SHIPMAS_TELEMETRY_SLOT` is a documented
  marker and telemetry stays server-side and opt-in.

## Verification (real output)

```
$ .venv/bin/python -m pytest -q
........................................................................ [ 58%]
....................................................                     [100%]
124 passed in 1.18s
```

The same suite passes with every proxy variable pointed at a dead port; this is the
verbatim output:

```
$ env -u NEBIUS_API_KEY -u MS_PROJECT_ID -u MS_INGEST_KEY HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 NO_PROXY= no_proxy= .venv/bin/python -m pytest -q
........................................................................ [ 58%]
....................................................                     [100%]
124 passed in 1.21s
```

An autouse fixture also replaces `httpx.AsyncClient.send` with a hard failure and blocks
`socket.socket.connect`, so no test can open a real socket.

Offline CLI:

```
$ ./.venv/bin/python -m app.agent --local-test "help"
### PatchPilot — Dependency & CVE Audit
**PatchPilot helps**
- Paste a `package.json`, a `requirements.txt`, a GitHub repo URL, or inline packages.
...
```

Registration stub (private seed persisted at `PATCHPILOT_SEED_FILE`):

```
$ PATCHPILOT_SEED_FILE=/tmp/opencode/patchpilot-live-seed ./.venv/bin/python register_stub.py
PatchPilot registration stub
  agent name      : patchpilot
  agent address   : agent1q2qyxmxvngappvwtx3j2f9wmm6t6j0720pp8v8ppu72cq5gmcx6370n4rkf
  mailbox         : true
  agentverse      : https://agentverse.ai/agents/details/agent1q2qyxmxvngappvwtx3j2f9wmm6t6j0720pp8v8ppu72cq5gmcx6370n4rkf/profile
  asi:one handle  : (set NEXT_PUBLIC_FETCH_HANDLE after claiming handle)
  nebius          : not configured (set NEBIUS_API_KEY)
  shipmas ping    : disabled (missing MS_PROJECT_ID/MS_INGEST_KEY)
```

Live audit against OSV.dev and the npm registry (abridged: bash fences, Advisor note and
Companion workbench line omitted; no Nebius key, so the narration is the deterministic
fallback; OSV returned more ids than the 12-detail budget):

```
$ ./.venv/bin/python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1"
### PatchPilot — Dependency & CVE Audit
**Grade D · Safety 69/100 · 28 CVE(s) · 0 critical · 2 packages**
Source: inline (inline)

**Top findings**
- `axios@0.21.1` **HIGH** CVE-2026-44495 ... · fix `0.31.1`
- `lodash@4.17.20` **MEDIUM** CVE-2020-28500 ... · fix `4.17.21`
- `axios@0.21.1` **MEDIUM** CVE-2025-62718 ... · fix `0.31.0`
- `axios@0.21.1` **HIGH** CVE-2026-25639 ... · fix `0.30.3`
- `axios@0.21.1` **MEDIUM** CVE-2026-42034 ... · fix `0.31.1`

**OSV coverage**
- **Advisory detail incomplete**: hydrated 12 of 28 ids; 16 remain UNKNOWN (fix unknown, not hydrated).
- `axios`: some advisory details are unhydrated (UNKNOWN).
- `axios` leaves GHSA-cph5-m8f7-6c5x, GHSA-fvcv-3m26-pcqx, GHSA-hfxv-24rg-xrqf +13 open; fix unknown (not hydrated).

**Copy-paste safe upgrade**
npm install lodash@4.18.0
Model: deepseek-ai/DeepSeek-V4.1-Flash-1017 | Latency: 0ms | 0.0 tok/s (deterministic fallback: nebius_api_key_missing)
```

HTTP surface (uvicorn on 127.0.0.1:8089):

```
GET  /                       -> 200, 27869 bytes, text/html, telemetry slot present
GET  /api/health             -> 200, agent_address agent1q2qyxm...n4rkf, nebius_configured=false
POST /api/audit (live)       -> 200 in 2.002s, grade D, 28 CVEs,
                                osv_status truncated=true, partial=true, hydrated=12,
                                unhydrated=16, pagination=0;
                                safe_npm "npm install lodash@4.18.0" (axios is partial and excluded)
POST /api/simulate-upgrade   -> can_apply=false, PEER_MISMATCH + MAJOR_BREAK,
                                npm install react@19.0.0 react-dom@18.3.1
POST /api/audit (70KB body)  -> 413
```

The workbench default command block is labelled "verified same-major defaults"; the
string "safe defaults" no longer appears in the page.

## Known edges

- `minimal_safe_version` is the highest stable fix on the current major and never
  crosses a major. A cross-major-only fix stays in `open_advisories` and appears only
  under the clearly labelled `latest_*` commands. Safe commands and the Safe button skip
  unchanged, unpinned, `partial` and `lookup_failed` rows.
- An incomplete OSV result (batch failure, unhydrated ids, skipped/unpinned rows, or a
  `next_page_token`) caps the grade at C even when the arithmetic score would be A/B.
- Peer rules are a curated list of five ecosystem pairs. Unknown peers and plugins
  without a published peer range are not guessed — they simply do not raise a conflict.
  A plugin staged to a version other than the installed one is skipped, because its
  peer range was not fetched.
- `registry_meta` returns `latest_version: None` on a 404; the row keeps
  `minimal_safe_version` at the installed version and emits no safe command, instead of
  suggesting a version that may not exist.
- The agent's Nebius narration is advisory prose; every number in the reply comes from
  the deterministic engine, never from the model. With no key the reply uses the
  deterministic note and reports `0ms / 0.0 tok/s` because no call was made.

## v1.1.0 (Peer-Feedback Iteration — @erickptydigital)

- **Feedback addressed (`b0045dc0-8516-483f-bb08-f66959930bb8`):** Added an above-the-fold
  "Why teams run this before every deploy" 3-card value strip explaining the three concrete
  pre-release jobs (minimal same-major CVE patch pins without breaking callers, peer-conflict
  simulation before touching lockfiles, and copyleft/deprecated package checks) in plain English.
- Bumped package `__version__` to `1.1.0` and updated UI regression coverage (`124 passed`).
