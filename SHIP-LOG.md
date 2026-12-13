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
  `lodash 4.17.20 -> 4.18.0`; axios 0.21.1 has no same-line fix, so its 0.30.3 /
  0.31.1 fixes stay in `open_advisories`. Because OSV detail coverage for axios is
  partial, the row is `partial` and receives no `latest_*` command at all.
- Peer-conflict resolutions were empty unless something was staged, because the pin
  target was derived from the effective version. Resolutions now compute an explicit
  aligned target (`19.0.0` for `react-dom` against `react 19`, `0.100.0` floor for
  `fastapi`, and so on).
- Findings were dominated by one package (five axios rows, no lodash). The reply now
  sorts strictly by severity while rotating packages inside each severity band, so the
  top five stay ordered and both packages remain visible.
- Review hardening: OSV detail hydration is round-robin and keeps every unhydrated id
  as an `UNKNOWN` finding with `osv_status` counters; OSV failure, non-200 and `*`
  versions are reported (`lookup_failed`, `skipped_unpinned`) instead of CLEAN.
  `open_advisories` lists findings whose fix is left open by the chosen
  same-release-line safe version.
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

- OSV returns one record per advisory source, so a single CVE can arrive as a hydrated
  GHSA plus a hydrated PYSEC. `_dedupe_vulns` merges records that expose the same CVE
  alias before counting, scoring and listing open advisories; the higher severity and the
  higher fix win and both ranges are kept, and a test pins a disagreeing hydrated pair to
  HIGH / 1.2.0 with the conservative safe command. An unhydrated id exposes no alias data,
  so it keys by its own id
  and cannot merge until hydrated: truncated counts are advisory ids and may still contain
  alias duplicates, which the tests pin to two findings and one UNKNOWN.

## Verification (real, this machine)

Final suite: 143 tests, run normally and again with every proxy variable pointed at a
dead port. Both captures are below.

```
$ .venv/bin/python -m pytest -q
........................................................................ [ 50%]
.......................................................................  [100%]
143 passed in 1.14s
```

```
$ env -u NEBIUS_API_KEY -u MS_PROJECT_ID -u MS_INGEST_KEY HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 NO_PROXY= no_proxy= .venv/bin/python -m pytest -q
........................................................................ [ 50%]
.......................................................................  [100%]
143 passed in 1.15s
```

Collection count and the selected round-four/five/six tests, verbatim:

```
$ .venv/bin/python -m pytest --collect-only -q | tail -1
143 tests collected in 0.19s
```

```
$ .venv/bin/python -m pytest -v -k "resolution_clears or compound_pip_requirements or non_string_metadata or registry_metadata_text or registry_meta or pagination_only or zero_x or top_findings or summary_reports or fallback_footer or package_cap or allowed_origins or swap_commands or nearest_fix or github_does_not_follow_redirects or incomplete_audit or index_serves or alias_records" tests/test_patchpilot.py
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0 -- /home/dell/.gemini/antigravity/scratch/patchpilot/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/dell/.gemini/antigravity/scratch/patchpilot
configfile: pytest.ini
plugins: platformdirs-4.14.10, anyio-4.16.0, asyncio-1.5.0
asyncio: mode=Mode.AUTO, debug=False, asyncio_default_fixture_loop_scope=function, asyncio_default_test_loop_scope=function
collecting ... collected 143 items / 113 deselected / 30 selected

tests/test_patchpilot.py::test_parse_user_input_github_does_not_follow_redirects PASSED [  3%]
tests/test_patchpilot.py::test_parse_user_input_detects_compound_pip_requirements_as_pypi PASSED [  6%]
tests/test_patchpilot.py::test_fetch_registry_meta_npm_and_pypi PASSED   [ 10%]
tests/test_patchpilot.py::test_fetch_registry_meta_reads_installed_eslint_peer_range PASSED [ 13%]
tests/test_patchpilot.py::test_fetch_registry_meta_handles_404_and_timeout PASSED [ 16%]
tests/test_patchpilot.py::test_zero_x_peer_alignment_uses_align_major_and_zero_breaking PASSED [ 20%]
tests/test_patchpilot.py::test_zero_x_safe_targets_stay_on_the_same_minor_line PASSED [ 23%]
tests/test_patchpilot.py::test_zero_x_safe_command_never_crosses_a_minor PASSED [ 26%]
tests/test_patchpilot.py::test_alias_records_for_one_cve_are_counted_once PASSED [ 30%]
tests/test_patchpilot.py::test_top_findings_are_severity_ordered_and_show_the_safe_fix PASSED [ 33%]
tests/test_patchpilot.py::test_summary_reports_unknown_severities PASSED [ 36%]
tests/test_patchpilot.py::test_fallback_footer_does_not_claim_a_model_call PASSED [ 40%]
tests/test_patchpilot.py::test_registry_metadata_text_is_sanitized_before_reply PASSED [ 43%]
tests/test_patchpilot.py::test_pagination_only_coverage_has_its_own_wording PASSED [ 46%]
tests/test_patchpilot.py::test_coverage_nearest_fix_is_numeric_not_list_order PASSED [ 50%]
tests/test_patchpilot.py::test_index_serves_workbench_without_login PASSED [ 53%]
tests/test_patchpilot.py::test_allowed_origins_follow_public_base PASSED [ 56%]
tests/test_patchpilot.py::test_audit_endpoint_rejects_more_than_the_package_cap PASSED [ 60%]
tests/test_patchpilot.py::test_simulate_upgrade_suppresses_swap_commands_when_conflicted PASSED [ 63%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[react-peer-payload0] PASSED [ 66%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[react-dom-staged-alone-payload1] PASSED [ 70%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[types-react-staged-alone-payload2] PASSED [ 73%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[next-react-payload3] PASSED [ 76%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[fastapi-pydantic-payload4] PASSED [ 80%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[types-react-payload5] PASSED [ 83%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[typescript-plugin-payload6] PASSED [ 86%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[major-break-payload7] PASSED [ 90%]
tests/test_patchpilot.py::test_every_offered_resolution_clears_its_conflict[license-swap-payload8] PASSED [ 93%]
tests/test_patchpilot.py::test_simulate_upgrade_rejects_non_string_metadata PASSED [ 96%]
tests/test_patchpilot.py::test_workbench_marks_partial_osv_grade_with_incomplete_audit_label PASSED [100%]

====================== 30 passed, 113 deselected in 0.39s ======================
```

An autouse fixture replaces `httpx.AsyncClient.send` with a hard failure and blocks
`socket.connect`, `connect_ex`, `sendto`, `sendmsg`, `getaddrinfo` and
`create_connection`, so a test cannot resolve or open a real socket.

Offline CLI:

```
$ ./.venv/bin/python -m app.agent --local-test "help"
### PatchPilot — Dependency & CVE Audit
**PatchPilot helps**
- Paste a `package.json`, a `requirements.txt`, a GitHub repo URL, or inline packages.
...
```

Registration stub (private seed persisted at the default `~/.patchpilot/agent_seed`):

```
$ .venv/bin/python register_stub.py
PatchPilot registration stub
  agent name      : patchpilot
  agent address   : agent1qgp07n5lmzc0vwtq8g3eu8llll7gsq066czayfpf73ejusz55zs55y79f85
  mailbox         : true
  agentverse      : https://agentverse.ai/agents/details/agent1qgp07n5lmzc0vwtq8g3eu8llll7gsq066czayfpf73ejusz55zs55y79f85/profile
  asi:one handle  : (set NEXT_PUBLIC_FETCH_HANDLE after claiming handle)
  nebius          : not configured (set NEBIUS_API_KEY)
  shipmas ping    : disabled (missing MS_PROJECT_ID/MS_INGEST_KEY)
  next step       : python -m app.agent
```

Live audit against OSV.dev and the npm registry (no Nebius key, so deterministic
fallback; the reply is complete, no finding text elided):

````
$ ./.venv/bin/python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1"
### PatchPilot — Dependency & CVE Audit
**Grade D · Safety 69/100 · 28 CVE(s) · 0 critical (16 unknown) · 2 packages**
Source: inline (inline)

**Top findings**
- `axios@0.21.1` **HIGH** CVE-2026-25639 — Axios is Vulnerable to Denial of Service via __proto__ Key in mergeConfig · fix `0.30.3`
- `lodash@4.17.20` **HIGH** CVE-2021-23337 — Command Injection in lodash · fix `4.17.21`
- `axios@0.21.1` **HIGH** CVE-2026-42035 — Axios: Header Injection via Prototype Pollution · fix `0.31.1`
- `lodash@4.17.20` **HIGH** CVE-2026-4800 — lodash vulnerable to Code Injection via _.template imports key names · fix `4.18.0`
- `axios@0.21.1` **HIGH** CVE-2026-44495 — axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge · fix `0.31.1`

**OSV coverage**
- **Advisory detail incomplete**: hydrated 12 of 28 ids; 16 remain UNKNOWN (fix unknown, not hydrated).
- `axios`: some advisory details are unhydrated (UNKNOWN).
- `axios` leaves CVE-2026-44495, CVE-2025-62718, CVE-2026-25639 +21 open; nearest known fix `0.30.3` (hydrated advisories only).

**Copy-paste safe upgrade**
```bash
npm install lodash@4.18.0
```

**Advisor note**
28 known vulnerabilities across 2 packages (0 critical). OSV coverage for axios is incomplete, so no verified target is offered yet. No peer or policy conflicts detected. Safety score 69/100 (grade D).

Companion workbench: http://localhost:8000
Model: deterministic fallback (nebius_api_key_missing); no model call was made.
````

The same audit with a real Nebius credential supplied only through the environment
(secret redacted; full reply):

```
$ NEBIUS_API_KEY=<redacted> ./.venv/bin/python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1"
### PatchPilot — Dependency & CVE Audit
**Grade D · Safety 69/100 · 28 CVE(s) · 0 critical (16 unknown) · 2 packages**
Source: inline (inline)

**Top findings**
- `axios@0.21.1` **HIGH** CVE-2026-25639 — Axios is Vulnerable to Denial of Service via __proto__ Key in mergeConfig · fix `0.30.3`
- `lodash@4.17.20` **HIGH** CVE-2021-23337 — Command Injection in lodash · fix `4.17.21`
- `axios@0.21.1` **HIGH** CVE-2026-42035 — Axios: Header Injection via Prototype Pollution · fix `0.31.1`
- `lodash@4.17.20` **HIGH** CVE-2026-4800 — lodash vulnerable to Code Injection via _.template imports key names · fix `4.18.0`
- `axios@0.21.1` **HIGH** CVE-2026-44495 — axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge · fix `0.31.1`

**OSV coverage**
- **Advisory detail incomplete**: hydrated 12 of 28 ids; 16 remain UNKNOWN (fix unknown, not hydrated).
- `axios`: some advisory details are unhydrated (UNKNOWN).
- `axios` leaves CVE-2026-44495, CVE-2025-62718, CVE-2026-25639 +21 open; nearest known fix `0.30.3` (hydrated advisories only).

**Copy-paste safe upgrade**
```bash
npm install lodash@4.18.0
```

**Advisor note**
The audit is partial and truncated: 16 advisories were not hydrated, so the real exposure is likely higher than the 28 CVEs shown. Axios 0.21.1 is the top risk, with HIGH-severity CVE-2026-44495 and CVE-2026-25639 fixed only in 0.30.3 and 0.31.1, which are outside its 0.21 release line, so no same-line safe target exists and the upgrade must be treated as breaking. Lodash 4.17.20 has a same-line safe target of 4.18.0, which covers CVE-2026-4800 plus the two 4.17.21 fixes, so upgrade there first. For axios, plan a deliberate jump to 0.31.1 or later and retest, since the audit cannot confirm safety beyond the same-line rule. Re-run the audit with hydration completed before treating any target as safe.

Companion workbench: http://localhost:8000
Model: deepseek-ai/DeepSeek-V4.1-Flash-1017 | Latency: 1920ms | 106.2 tok/s
```

HTTP surface (uvicorn on 127.0.0.1:8089):

```
GET  /                       -> 200, 30784 bytes, text/html; charset=utf-8, telemetry slot present
GET  /api/health             -> 200, agent_address agent1qgp07n5...y79f85, nebius_configured=false, max_packages=20
POST /api/audit (live)       -> 200 in 0.695s, grade D, 28 CVEs, 0 critical, 16 unknown,
                                osv_status truncated=true, partial=true, hydrated=12, unhydrated=16, pagination=0;
                                axios minimal_safe=0.21.1 (partial, install_cmd_latest=None);
                                safe_npm 'npm install lodash@4.18.0'
POST /api/simulate-upgrade   -> 200, can_apply=false, commands_suppressed=true,
                               MAJOR_BREAK+PEER_MISMATCH; resolved npm '';
                                swaps_applied [{"from":"request","to":"undici","command":""}]
POST /api/audit (70KB body)  -> 413

```

Static asset check, tied to the shipped file rather than a hand-made copy:

```
$ python3 - <<'PY'
import re
html = open("static/index.html").read()
scripts = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", html, re.S)
print("inline scripts:", len(scripts))
open("/tmp/opencode/patchpilot-static.js", "w").write("\n".join(scripts))
PY
inline scripts: 1
$ node --check /tmp/opencode/patchpilot-static.js
(no output, exit 0)
$ sha256sum static/index.html /tmp/opencode/patchpilot-static.js
07bf44076a9912bdb2a1cc7d0a3820deaeb405b167d46dfe5177c549f1cf590b  static/index.html
400f706b82fce03272e5987e2bf53d5fca2a949e5cd0c93c3b4db8087d2ecd7d  /tmp/opencode/patchpilot-static.js
```

The workbench default command block is labelled "verified same-release-line defaults"; the
string "safe defaults" no longer appears in the page, and while a conflict exists the
command pane says the command is blocked instead of printing one.

## Known edges

- `minimal_safe_version` is the highest stable fix on the current release line and
  never crosses a breaking boundary. Above zero that is the major; while the major is
  zero SemVer makes the minor digit breaking, so `0.21.x` and `0.31.x` are different
  lines. A fix outside the line stays in `open_advisories`; a fully hydrated row may
  also render clearly labelled `latest_*` commands, while unchanged, unpinned, `partial`
  and `lookup_failed` rows emit no command at all. Safe commands and the Safe button use
  the same filter.
- An incomplete OSV result (batch failure, unhydrated ids, skipped/unpinned rows, or a
  `next_page_token`) caps the grade at C even when the arithmetic score would be A/B.
- Peer rules are a curated list of five ecosystem pairs. Unknown peers and plugins
  without a published peer range are not guessed — they simply do not raise a conflict.
  A plugin staged to a version other than the installed one is skipped, because its
  peer range was not fetched.
- `registry_meta` returns `latest_version: None` on a 404; the row keeps
  `minimal_safe_version` at the installed version and emits no safe command, instead of
  suggesting a version that may not exist.
- The agent's Nebius narration is advisory prose and is not authoritative: the header,
  grade, findings, telemetry and commands are computed by the deterministic engine, and
  the model never supplies them. The model's text is not used to compute the header,
  grade, findings or commands: an earlier run cited a
  HIGH axios fix at `0.31.0` that does not appear among the deterministic HIGH rows, and
  the fresh run above happens to cite `0.30.3`/`0.31.1`; neither is used to compute the
  header, findings or commands. A missing key prints "no model call was made"; an attempted or failed call
  prints "model output was not used", and neither prints a model name or tok/s figure.
  A real call reports the measured latency and tokens per second.

## v1.1.0 (Peer-Feedback Iteration — @erickptydigital)

- **Feedback addressed (`b0045dc0-8516-483f-bb08-f66959930bb8`):** Added an above-the-fold
  "Why teams run this before every deploy" 3-card value strip explaining the three concrete
  pre-release jobs (minimal same-release-line CVE patch pins without breaking callers, peer-conflict
  simulation before touching lockfiles, and copyleft/deprecated package checks) in plain English.
- Bumped package `__version__` to `1.1.0`; that committed baseline collects `124 passed`.

## v1.2.0 (Peer-Feedback Iteration — @syrex1013 + Live Fetch.ai Mailbox)

- **Feedback addressed (`@syrex1013`):** Added an explicit `Incomplete audit` warning badge next
  to the `Grade` chip in `static/index.html` whenever OSV advisory hydration or lookup is partial.
- **Fetch.ai Agentverse & ASI:One:** The submission operator reported a live mailbox
  round-trip and ASI:One chat for the deployed instance, whose per-host seed derives
  `agent1qf52...x7ukded`. This packet does not reproduce that transcript, and the local
  durable seed derives `agent1qgp07...y79f85` as shown by `register_stub.py` and
  `/api/health` above. No latency or token figure from that report is used as evidence.
