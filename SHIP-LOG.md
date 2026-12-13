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

## Verification (real output)

```
$ ./.venv/bin/python -m pytest -v
...
============================== 82 passed in 0.66s ==============================
```

The same suite passes with every proxy variable pointed at a dead port
(`HTTPS_PROXY=HTTP_PROXY=ALL_PROXY=http://127.0.0.1:9`, `NO_PROXY=`), which is the
offline proof: no test opens a real socket.

Offline CLI:

```
$ ./.venv/bin/python -m app.agent --local-test "help"
### PatchPilot — Dependency & CVE Audit
**PatchPilot helps**
- Paste a `package.json`, a `requirements.txt`, a GitHub repo URL, or inline packages.
...
```

Registration stub:

```
$ ./.venv/bin/python register_stub.py
  agent address   : agent1q2wkgmctff8th40p484kga0cvtkp08gmmrvgls76uukm5nh5wdlfjs62q6t
  agentverse      : https://agentverse.ai/agents/details/agent1q2wkgmctff8th40p484kga0cvtkp08gmmrvgls76uukm5nh5wdlfjs62q6t/profile
  asi:one handle  : https://asi1.ai/chat?handle=patchpilot
  nebius          : not configured (set NEBIUS_API_KEY)
  shipmas ping    : disabled (missing MS_PROJECT_ID/MS_INGEST_KEY)
```

Live audit against OSV.dev and the npm registry (no Nebius key, so the narration is the
deterministic fallback):

```
$ ./.venv/bin/python -m app.agent --local-test "Audit npm:lodash@4.17.20, axios@0.21.1"
**Grade D · Safety 69/100 · 12 CVE(s) · 0 critical · 2 packages**
- `axios@0.21.1` **HIGH** CVE-2026-44495 ... · fix `0.31.1`
- `lodash@4.17.20` **MEDIUM** CVE-2020-28500 ... · fix `4.17.21`
npm install axios@0.33.0 lodash@4.18.0
Model: deepseek-ai/DeepSeek-V4.1-Flash-1017 | Latency: 1ms | 0.0 tok/s (deterministic fallback: nebius_api_key_missing)
```

HTTP surface (uvicorn on 127.0.0.1:8077):

```
GET  /                       -> 200, 24736 bytes, text/html, telemetry slot present
GET  /api/health             -> {"status":"ok","version":"1.0.0","agent_name":"patchpilot", ...}
POST /api/simulate-upgrade   -> can_apply=false, PEER_MISMATCH + MAJOR_BREAK with pin/rollback targets
POST /api/audit (70KB body)  -> 413
POST /api/audit (live)       -> 200 in 0.94s, grade D, 12 CVEs, telemetry fallback=true
```

## Known edges

- `minimal_safe_version` is the highest reported fix, so it can jump several minors; it
  never crosses a major unless every advisory is only fixed there.
- Peer rules are a curated list of five ecosystems pairs. Unknown peers are not guessed —
  they simply do not raise a conflict.
- `registry_meta` returns `latest_version: None` on a 404, and the safe command then
  pins the current version instead of suggesting a version that may not exist.
- The agent's llama-family narration is advisory prose; every number in the reply comes
  from the deterministic engine, never from the model.
