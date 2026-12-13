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

**`minimal_safe_version` stays on the current release line and lists what remains open.**
OSV ranges are evaluated (`introduced` / `fixed` / `last_affected`) so a fix from an
unrelated branch is not recommended. Among applicable fixes it takes the highest stable
one on the current line and never falls back to a higher major; while the major is zero
the minor digit is the breaking boundary, so `0.21.x` and `0.31.x` are different lines.
A fix outside that line is surfaced in `open_advisories`; a fully hydrated row may add
clearly labelled `latest_*` commands, while a partial or unverified row emits none.
Pre-releases are excluded (SemVer `-rc` and PEP 440
`rc`/`a`/`b`/`dev` forms). Findings whose fix is not on the chosen target are reported in
`open_advisories` instead of being called cleared.

**Staged work is a state machine, and the server owns it.** `/api/simulate-upgrade`
accepts `staged` versions and `swaps` (curated replacements). Swapped packages leave the
conflict set and produce an explicit uninstall/install command, so `can_apply` reflects
the plan the user sees in the cart rather than a partial view. While `can_apply` is
false, `resolved_commands` is empty, `swaps_applied[].command` is blank and
`commands_suppressed` is true: the API never hands back a copy-paste command for a plan
its own engine calls conflicting, even when one swap alone would be valid.

**Conflict engine stays deterministic and small.** Five peer rules (`react`/`react-dom`,
`next`/`react`, `fastapi`/`pydantic`, `@types/react`/`react`, `typescript`/
`@typescript-eslint/*`), one breaking-upgrade rule for staged upgrades, one
`LICENSE_POLICY` rule for copyleft. Peer checks run on the versions actually installed,
not on hypothetical latest versions; the TypeScript rule evaluates the installed
plugin's published `peerDependencies.typescript` range against the TypeScript version,
skips a package that does not publish one, and skips a plugin staged to a different
version whose range was not fetched. Each resolution names the package it acts on
(`pin_safe_minor` for a newer same-release-line target, `swap_alternative`, or `rollback`
of the staged counterpart); pins equal to the installed version are dropped, and a
conflict with nothing actionable (for example a copyleft package with no curated swap)
carries an empty resolution list rather than a no-op button. The UI and
`/api/simulate-upgrade` both replay the same function, so the cart, the API and the tests
cannot disagree.

**SLA before narration.** `asyncio.wait_for` wraps parse + analyze + complete with a 15s
budget (env `AGENT_SLA_SECONDS`) and the LLM itself times out at 8s. If the SLA trips,
the reply is still a complete markdown answer: header, partial-state note, last known
grade, telemetry line marked `deterministic fallback (sla_timeout); model output was not used`.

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
