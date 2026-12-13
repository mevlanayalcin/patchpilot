"""PatchPilot — dependency CVE, license and safe-upgrade specialist.

Package layout:
    parsers.py     input normalisation (package.json, requirements.txt, inline text, GitHub)
    advisory.py    OSV.dev + registry lookups, risk scoring, conflict engine
    nebius_client.py  Token Factory inference wrapper with real telemetry
    telemetry.py   hashed, opt-in usage ping
    agent.py       Fetch.ai uAgents ACP entry point
    main.py        FastAPI companion workbench
"""

__version__ = "1.0.1"
