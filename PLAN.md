# PLAN

## Shape of the system

```
input ──> parsers.py ──> advisory.py ──> agent.py   (ACP reply)
                              │            main.py   (HTTP JSON)
                              └────────────> scoring, conflicts, commands
```

Everything that touches the network is an injected `httpx.AsyncClient`, so the whole
pipeline can be exercised offline. `nebius_client.py` takes the same approach for the
`openai.AsyncOpenAI` handle.

## Decisions

**Parsers over heuristics.** Four explicit parsers (`package.json`, requirements,
inline, GitHub) beat one clever regex. Inline text is split on commas, `and`, newlines
and semicolons, then scanned for `name@version` / `name==version` / `name 1.2.3`
tokens; stop-words and unknown bare words are dropped so prose does not become fake
dependencies. A `==` pin always means PyPI; an `npm:`/`pypi:` prefix otherwise decides;
the curated name map is the last resort.

**SSRF is a parser problem, not a fetch problem.** `parse_github_repo_url` accepts only
`https://github.com/<owner>/<repo>` with `[A-Za-z0-9_.-]` segments, no `..`, no query,
no fragment, no credentials, no port. The fetcher then hits `raw.githubusercontent.com`
directly with `follow_redirects=False`, a 4s timeout, a 64KB read cap and only for
`main`/`master` and the two manifest names. Any other URL is refused before a socket is
opened.

**Batch OSV, hydrate the top 12 without hiding the rest.** One `querybatch` call for all
packages, then at most 12 detail fetches concurrently, round-robin across packages so one
noisy dependency cannot consume the budget. Ids outside the budget remain in the report
as `UNKNOWN`/`unhydrated`, and `osv_status` records success, skips, hydration and
truncation. A failed lookup is never rendered as CLEAN.

**Scoring is arithmetic, not vibes.** Fixed penalties per severity, deprecation, license
risk, major bump and conflict, clamped to 0-100, mapped to A-F. Two runs on the same
data always produce the same grade, which is what makes the test suite meaningful.

**`minimal_safe_version` clears the advisory set.** OSV ranges are evaluated
(`introduced` / `fixed` / `last_affected`) so a fix from an unrelated branch is not
recommended. Among applicable fixes it takes the highest stable one on the current
major, falling back to a cross-major fix only when nothing on the current major clears
the finding. Pre-releases are excluded. Taking the lowest fix would hand users an
upgrade that still leaves a known CVE.

**Staged work is a state machine, and the server owns it.** `/api/simulate-upgrade`
accepts `staged` versions and `swaps` (curated replacements). Swapped packages leave the
conflict set and produce an explicit uninstall/install command, so `can_apply` reflects
the plan the user sees in the cart rather than a partial view.

**Conflict engine stays deterministic and small.** Five peer rules (`react`/`react-dom`,
`next`/`react`, `fastapi`/`pydantic`, `@types/react`/`react`, `typescript`/
`@typescript-eslint/*`), one `MAJOR_BREAK` rule for staged upgrades, one
`LICENSE_POLICY` rule for copyleft. Peer checks run on the versions actually installed,
not on hypothetical latest versions; the TypeScript rule evaluates the plugin's published
`peerDependencies.typescript` range against the TypeScript version and skips a package
that does not publish one instead of guessing from major numbers. Each conflict carries
`pin_safe_minor`, `swap_alternative` and/or `rollback` resolutions with concrete target
versions; the UI and `/api/simulate-upgrade` both replay the same function, so the cart,
the API and the tests cannot disagree.

**SLA before narration.** `asyncio.wait_for` wraps parse + analyze + complete with a 15s
budget (env `AGENT_SLA_SECONDS`) and the LLM itself times out at 8s. If the SLA trips,
the reply is still a complete markdown answer: header, partial-state note, last known
grade, telemetry line marked `deterministic fallback: sla_timeout`.

**Telemetry is derived, never simulated.** `latencyMs` comes from
`time.perf_counter()` around the completion, `tokensPerSec` from
`usage.completion_tokens` divided by that latency. Missing usage or a failed call yields
`0.0` plus a reason string.

## Test strategy

`tests/test_patchpilot.py` fakes `httpx` (exact-URL routes, a stream context manager, and
callable handlers that see the request body) and the OpenAI client. Coverage focuses on
behaviour that breaks silently in production: operator stripping, SSRF rejection,
oversized manifests, OSV alignment when a batch returns fewer results than queries,
registry 404/timeouts, peer and policy conflicts, telemetry arithmetic, SLA fallback,
ack-before-reply ordering, and the 413 body cap.

## Non-goals

- No live network calls in tests, ever.
- No database; memory is a bounded in-process `OrderedDict`.
- No automatic dependency edits — PatchPilot suggests commands, humans apply them.
