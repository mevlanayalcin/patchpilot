"""Offline test suite: every HTTP and model call is faked."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import socket
import stat
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import advisory, agent, main, telemetry
from app.advisory import (
    CURATED_ALTERNATIVES,
    analyze_packages,
    detect_conflicts,
    fetch_registry_meta,
    license_risk,
    parse_semver,
    query_osv_batch,
)
from app.nebius_client import NebiusClient
from app.parsers import (
    MAX_PACKAGES,
    PackageSpec,
    clean_version,
    is_safe_package_name,
    is_safe_version,
    parse_github_repo_url,
    parse_inline_query,
    parse_package_json,
    parse_requirements_txt,
    parse_user_input,
)
from app.telemetry import build_hashed_person_id, ping_shipmas_user, track_shipmas_user

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns"
NPM = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
RAW = "https://raw.githubusercontent.com"


@pytest.fixture(autouse=True)
def block_live_http(monkeypatch):
    """Any real AsyncClient request or raw socket connection is a test bug."""

    async def blocked(self, request, *args, **kwargs):
        raise AssertionError(f"live HTTP attempt blocked in tests: {request.method} {request.url}")

    def blocked_connect(self, address, *args, **kwargs):
        raise AssertionError(f"live socket attempt blocked in tests: {address!r}")

    def blocked_socket(*args, **kwargs):
        raise AssertionError(f"live socket send attempted in tests: {args!r}")

    def blocked_resolve(*args, **kwargs):
        raise AssertionError(f"live DNS lookup attempted in tests: {args!r}")

    monkeypatch.setattr(httpx.AsyncClient, "send", blocked)
    # TestClient is in-process (ASGI) and needs no socket. Block connect/connect_ex,
    # datagram sends and name resolution so sync HTTP stacks, aiohttp and uagents
    # transports cannot reach the network either.
    monkeypatch.setattr(socket.socket, "connect", blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked_connect)
    monkeypatch.setattr(socket.socket, "sendto", blocked_socket)
    monkeypatch.setattr(socket.socket, "sendmsg", blocked_socket, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", blocked_resolve)
    monkeypatch.setattr(socket, "create_connection", blocked_socket)


# --- fakes ---------------------------------------------------------------------


class FakeResponse:
    def __init__(self, status_code: int = 200, payload=None, content: bytes = b""):
        self.status_code = status_code
        self._payload = payload
        self.content = content

    def json(self):
        if self._payload is None:
            raise ValueError("no json payload")
        return self._payload

    async def aiter_bytes(self):
        if not self.content:
            yield b""
            return
        for index in range(0, len(self.content), 8192):
            yield self.content[index : index + 8192]


class FakeStream:
    def __init__(self, response: FakeResponse):
        self._response = response

    async def __aenter__(self):
        return self._response

    async def __aexit__(self, *exc_info):
        return False


class FakeHttpClient:
    """Minimal httpx.AsyncClient stand-in keyed by exact URL."""

    def __init__(self, get=None, post=None, stream=None):
        self._get = get or {}
        self._post = post or {}
        self._stream = stream or {}
        self.calls: list[tuple[str, str]] = []

    @staticmethod
    def _resolve(handler, kwargs):
        return handler(**kwargs) if callable(handler) else handler

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        if url not in self._get:
            raise httpx.ConnectError("no route", request=httpx.Request("GET", url))
        return self._resolve(self._get[url], kwargs)

    async def post(self, url, **kwargs):
        self.calls.append(("POST", url))
        if url not in self._post:
            raise httpx.ConnectError("no route", request=httpx.Request("POST", url))
        return self._resolve(self._post[url], kwargs)

    def stream(self, method, url, **kwargs):
        self.calls.append((method, url))
        if url not in self._stream:
            raise httpx.ConnectError("no route", request=httpx.Request(method, url))
        return FakeStream(self._resolve(self._stream[url], kwargs))

    async def aclose(self):
        return None


class FakeCompletions:
    def __init__(
        self,
        *,
        text: str = "Patch lodash first.",
        prompt_tokens: int = 11,
        completion_tokens: int = 42,
        delay: float = 0.0,
        error: Exception | None = None,
    ):
        self.text = text
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.delay = delay
        self.error = error
        self.kwargs = None

    async def create(self, **kwargs):
        self.kwargs = kwargs
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self.text))],
            usage=SimpleNamespace(
                prompt_tokens=self.prompt_tokens,
                completion_tokens=self.completion_tokens,
            ),
        )


class FakeOpenAI:
    def __init__(self, completions: FakeCompletions):
        self.chat = SimpleNamespace(completions=completions)


class FakeCtx:
    def __init__(self):
        self.sent = []

    async def send(self, sender, message):
        self.sent.append((sender, message))


class FakeNebius:
    model = "test-model"
    configured = True

    def __init__(self, *args, **kwargs):
        pass

    async def complete(self, *, user_prompt, fallback_text, system_prompt=None, **kwargs):
        return {
            "text": "Advisor: patch lodash and axios first.",
            "telemetry": {
                "model": self.model,
                "latencyMs": 12,
                "tokensPerSec": 34.5,
                "promptTokens": 5,
                "completionTokens": 10,
                "simulated": False,
                "fallback": False,
                "reason": None,
            },
        }


def osv_vuln(
    vuln_id: str,
    *,
    aliases: list[str] | None = None,
    severity: str = "HIGH",
    fixed: str = "4.17.21",
    summary: str = "Prototype pollution",
) -> dict:
    return {
        "id": vuln_id,
        "aliases": aliases or [],
        "summary": summary,
        "database_specific": {"severity": severity},
        "affected": [
            {
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ]
            }
        ],
    }


def row(
    name: str,
    current: str,
    *,
    ecosystem: str = "npm",
    latest: str | None = None,
    minimal: str | None = None,
    license_name: str | None = "MIT",
    risk: str | None = None,
    alternative: dict | None = None,
    major_bump: bool = False,
    severity: str = "CLEAN",
    deprecated: str | None = None,
    vulns: list[dict] | None = None,
    peer_typescript: str | None = None,
    peer_typescript_latest: str | None = None,
) -> dict:
    return {
        "name": name,
        "ecosystem": ecosystem,
        "current_version": current,
        "latest_version": latest,
        "minimal_safe_version": minimal if minimal is not None else current,
        "major_bump": major_bump,
        "license": license_name,
        "license_risk": risk if risk is not None else license_risk(license_name),
        "deprecated": deprecated,
        "vulns": vulns or [],
        "severity": severity,
        "alternative": alternative,
        "peer_typescript": peer_typescript,
        "peer_typescript_latest": peer_typescript_latest,
    }


# --- parsers -------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("^1.2.3", "1.2.3"),
        ("~1.2.3", "1.2.3"),
        (">=1.2.3", "1.2.3"),
        ("<=3.0.0", "3.0.0"),
        ("==4.5.6", "4.5.6"),
        ("~=2.0.1", "2.0.1"),
        (">1.0.0", "1.0.0"),
        ("<2.0.0", "2.0.0"),
        ("=1.0.0", "1.0.0"),
        ("", "*"),
        ("*", "*"),
        ("latest", "*"),
        ("next", "*"),
        ("beta", "*"),
        ("canary", "*"),
        ("1.2.x", "1.2.0"),
        (">=1.2.3 <2.0.0", "1.2.3"),
        ("  ^  1.4.0  ", "1.4.0"),
    ],
)
def test_clean_version(raw, expected):
    assert clean_version(raw) == expected


def test_parse_package_json_covers_both_blocks_and_caps():
    text = json.dumps(
        {
            "dependencies": {"lodash": "^4.17.20", "axios": "0.21.1"},
            "devDependencies": {"jest": "29.7.0", "lodash": "4.17.21"},
        }
    )
    specs = parse_package_json(text)
    assert [(spec.name, spec.version) for spec in specs] == [
        ("lodash", "4.17.20"),
        ("axios", "0.21.1"),
        ("jest", "29.7.0"),
    ]
    assert specs[0].ecosystem == "npm"
    assert specs[0].raw_spec == "^4.17.20"


def test_parse_package_json_treats_dist_tags_as_unpinned():
    text = json.dumps(
        {
            "dependencies": {
                "react": "next",
                "next": "canary",
                "typescript": "beta",
                "lodash": "4.17.21",
            }
        }
    )
    specs = {spec.name: spec.version for spec in parse_package_json(text)}
    assert specs["react"] == "*"
    assert specs["next"] == "*"
    assert specs["typescript"] == "*"
    assert specs["lodash"] == "4.17.21"


def test_parse_package_json_caps_at_twenty_and_rejects_junk():
    payload = {"dependencies": {f"pkg{index}": "1.0.0" for index in range(30)}}
    assert len(parse_package_json(json.dumps(payload))) == MAX_PACKAGES
    assert parse_package_json("{not json") == []
    assert parse_package_json("[]") == []


def test_parse_requirements_txt_skips_noise():
    text = "\n".join(
        [
            "# pinned stack",
            "-r base.txt",
            "-e .",
            "--index-url https://example.invalid/simple",
            "flask==2.0.1",
            "pkg[extra]>=1.2,<2 ; python_version > '3.8'",
            "requests",
            "flask==9.9.9",
        ]
    )
    specs = parse_requirements_txt(text)
    assert [(spec.name, spec.version) for spec in specs] == [
        ("flask", "2.0.1"),
        ("pkg", "1.2"),
        ("requests", "*"),
    ]
    assert all(spec.ecosystem == "pypi" for spec in specs)


def test_parse_requirements_txt_caps_at_twenty():
    text = "\n".join(f"pkg{index}==1.0.{index}" for index in range(26))
    assert len(parse_requirements_txt(text)) == MAX_PACKAGES


def test_parse_inline_prefixed_syntax():
    npm_specs = parse_inline_query("npm:lodash@4.17.20, axios@0.21.1")
    assert [(spec.name, spec.version, spec.ecosystem) for spec in npm_specs] == [
        ("lodash", "4.17.20", "npm"),
        ("axios", "0.21.1", "npm"),
    ]
    pypi_specs = parse_inline_query("pypi:fastapi@0.100.0, requests@2.25.0")
    assert [(spec.name, spec.version, spec.ecosystem) for spec in pypi_specs] == [
        ("fastapi", "0.100.0", "pypi"),
        ("requests", "2.25.0", "pypi"),
    ]


def test_parse_inline_natural_language():
    first = parse_inline_query("Audit lodash 4.17.20 and axios@0.21.1")
    assert [(spec.name, spec.version, spec.ecosystem) for spec in first] == [
        ("lodash", "4.17.20", "npm"),
        ("axios", "0.21.1", "npm"),
    ]
    second = parse_inline_query("check requests==2.25.0 pyyaml 5.4.1")
    assert [(spec.name, spec.version, spec.ecosystem) for spec in second] == [
        ("requests", "2.25.0", "pypi"),
        ("pyyaml", "5.4.1", "pypi"),
    ]


def test_parse_inline_defaults_and_scoped_names():
    specs = parse_inline_query("Audit @types/react@18.2.0 and some-tool 1.0.0")
    assert [spec.name for spec in specs] == ["@types/react", "some-tool"]
    assert all(spec.ecosystem == "npm" for spec in specs)
    assert parse_inline_query("") == []


def test_parse_github_repo_url_strict():
    assert parse_github_repo_url("https://github.com/mevlanayalcin/patchpilot") == (
        "mevlanayalcin",
        "patchpilot",
    )
    assert parse_github_repo_url("https://github.com/mevlanayalcin/patchpilot.git") == (
        "mevlanayalcin",
        "patchpilot",
    )
    assert parse_github_repo_url("https://github.com/owner/repo/") == ("owner", "repo")
    for rejected in [
        "http://github.com/owner/repo",
        "https://evil.com/owner/repo",
        "https://github.com/owner",
        "https://github.com/owner/repo/tree/main",
        "https://github.com/owner/repo?ref=main",
        "https://github.com/owner/repo#readme",
        "https://github.com/../etc/passwd",
        "https://github.com/owner/../repo",
        "https://www.github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "",
    ]:
        assert parse_github_repo_url(rejected) is None, rejected


def test_unsafe_package_names_and_versions_are_rejected():
    assert is_safe_package_name("lodash", "npm")
    assert is_safe_package_name("@types/react", "npm")
    assert is_safe_package_name("requests", "pypi")
    assert not is_safe_package_name("x; curl evil", "npm")
    assert not is_safe_package_name("../../etc/passwd", "pypi")
    assert is_safe_version("4.17.20")
    assert is_safe_version("*")
    assert not is_safe_version("1.0.0; rm -rf /")
    assert not is_safe_version("1.0.0 && whoami")

    with pytest.raises(ValidationError):
        PackageSpec(name="x; curl evil", version="1.0.0", ecosystem="npm")
    with pytest.raises(ValidationError):
        PackageSpec(name="lodash", version="1.0.0; rm", ecosystem="npm")

    specs = parse_package_json(
        json.dumps(
            {
                "dependencies": {
                    "x; curl evil": "1.0.0",
                    "lodash": "1.0.0; rm -rf /",
                }
            }
        )
    )
    assert [spec.name for spec in specs] == ["lodash"]
    assert specs[0].version == "*"

    inline = parse_inline_query("npm:lodash@4.17.20; rm -rf /")
    assert [(spec.name, spec.version) for spec in inline] == [("lodash", "4.17.20")]


async def test_parse_user_input_github_manifest():
    body = json.dumps({"dependencies": {"lodash": "4.17.20"}}).encode()
    client = FakeHttpClient(
        stream={
            f"{RAW}/owner/repo/main/package.json": FakeResponse(content=body),
        }
    )
    specs, meta = await parse_user_input("https://github.com/owner/repo", client)
    assert [(spec.name, spec.version) for spec in specs] == [("lodash", "4.17.20")]
    assert meta["source"].endswith("/main/package.json")
    assert meta["detected_format"] == "package.json"
    assert meta["truncated"] is False
    assert meta["error"] is None
    assert all(url.startswith(f"{RAW}/owner/repo/") for _, url in client.calls)


async def test_parse_user_input_github_does_not_follow_redirects():
    class RedirectClient:
        def __init__(self):
            self.follow_flags = []

        def stream(self, method, url, **kwargs):
            self.follow_flags.append(kwargs.get("follow_redirects"))
            return FakeStream(FakeResponse(status_code=302, content=b""))

    client = RedirectClient()
    specs, meta = await parse_user_input("https://github.com/owner/repo", client)
    assert specs == []
    assert client.follow_flags
    assert all(flag is False for flag in client.follow_flags)
    assert "no package.json" in meta["error"]


async def test_parse_user_input_github_falls_back_to_master_requirements():
    client = FakeHttpClient(
        stream={
            f"{RAW}/owner/repo/master/requirements.txt": FakeResponse(
                content=b"requests==2.25.0\n"
            ),
        }
    )
    specs, meta = await parse_user_input("see https://github.com/owner/repo for context", client)
    assert [(spec.name, spec.ecosystem) for spec in specs] == [("requests", "pypi")]
    assert meta["detected_format"] == "requirements.txt"


async def test_parse_user_input_rejects_unsafe_urls():
    client = FakeHttpClient()
    specs, meta = await parse_user_input("https://evil.example.com/owner/repo", client)
    assert specs == []
    assert meta["error"] == "unsupported or unsafe repository URL"
    assert client.calls == []

    traversal_specs, traversal_meta = await parse_user_input(
        "https://github.com/owner/repo/../../etc/passwd", client
    )
    assert traversal_specs == []
    assert traversal_meta["error"] == "unsupported or unsafe repository URL"


async def test_parse_user_input_rejects_oversized_manifest():
    oversized = b"{" + b' "padding": "' + b"a" * 70000 + b'"}'
    client = FakeHttpClient(
        stream={f"{RAW}/owner/repo/main/package.json": FakeResponse(content=oversized)}
    )
    specs, meta = await parse_user_input("https://github.com/owner/repo", client)
    assert specs == []
    assert meta["truncated"] is True
    assert "64KB" in meta["error"]


async def test_parse_user_input_detects_package_json_requirements_and_inline():
    json_specs, json_meta = await parse_user_input(
        json.dumps({"dependencies": {"lodash": "4.17.20"}})
    )
    assert json_meta["detected_format"] == "package.json"
    assert json_specs[0].name == "lodash"

    req_specs, req_meta = await parse_user_input("flask==2.0.1\nrequests==2.25.0")
    assert req_meta["detected_format"] == "requirements.txt"
    assert [spec.ecosystem for spec in req_specs] == ["pypi", "pypi"]

    inline_specs, inline_meta = await parse_user_input("npm:lodash@4.17.20")
    assert inline_meta["detected_format"] == "inline"
    assert inline_specs[0].name == "lodash"

    empty_specs, empty_meta = await parse_user_input("   ")
    assert empty_specs == []
    assert empty_meta["detected_format"] == "empty"


async def test_parse_user_input_detects_compound_pip_requirements_as_pypi():
    text = (
        "flask>=2.0.1,<3\n"
        "pkg[extra]>=1.2,<2 ; python_version > '3.8'\n"
        "uagents>=0.22.0,<1\n"
    )
    specs, meta = await parse_user_input(text)
    assert meta["detected_format"] == "requirements.txt"
    assert [(spec.name, spec.version, spec.ecosystem) for spec in specs] == [
        ("flask", "2.0.1", "pypi"),
        ("pkg", "1.2", "pypi"),
        ("uagents", "0.22.0", "pypi"),
    ]
    continued, continued_meta = await parse_user_input("requests>=2.0,\\\n<3\n")
    assert continued_meta["detected_format"] == "requirements.txt"
    assert [(spec.name, spec.version, spec.ecosystem) for spec in continued] == [
        ("requests", "2.0", "pypi")
    ]


# --- advisory engine -----------------------------------------------------------


def test_parse_semver_and_license_risk():
    assert parse_semver("4.17.21") == (4, 17, 21)
    assert parse_semver("1.2") == (1, 2, 0)
    assert parse_semver("") == (0, 0, 0)
    assert license_risk("MIT") == "permissive"
    assert license_risk("Apache-2.0") == "permissive"
    assert license_risk("GPL-3.0") == "copyleft"
    assert license_risk("AGPL-3.0-only") == "copyleft"
    assert license_risk("UNLICENSED") == "unknown"
    assert license_risk("Proprietary") == "unknown"
    assert license_risk("The Unlicense") == "permissive"
    assert license_risk(None) == "unknown"


async def test_query_osv_batch_hydrates_details():
    packages = [
        PackageSpec(name="lodash", version="4.17.20", ecosystem="npm"),
        PackageSpec(name="clean-pkg", version="1.0.0", ecosystem="npm"),
    ]
    client = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={
                    "results": [
                        {"vulns": [{"id": "GHSA-aaaa"}, {"id": "GHSA-bbbb"}]},
                        {},
                    ]
                }
            )
        },
        get={
            f"{OSV_VULN}/GHSA-aaaa": FakeResponse(
                payload=osv_vuln(
                    "GHSA-aaaa",
                    aliases=["CVE-2021-23337"],
                    severity="HIGH",
                    fixed="4.17.21",
                )
            ),
            f"{OSV_VULN}/GHSA-bbbb": FakeResponse(
                payload=osv_vuln("GHSA-bbbb", severity="CRITICAL", fixed="4.17.21")
            ),
        },
    )
    result = await query_osv_batch(packages, client)
    lodash_vulns = result[("lodash", "npm")]
    assert [vuln["id"] for vuln in lodash_vulns] == ["GHSA-aaaa", "GHSA-bbbb"]
    assert lodash_vulns[0]["cve"] == "CVE-2021-23337"
    assert lodash_vulns[1]["severity"] == "CRITICAL"
    assert lodash_vulns[1]["fixed"] == "4.17.21"
    assert result[("clean-pkg", "npm")] == []


async def test_query_osv_batch_treats_next_page_token_as_partial():
    packages = [PackageSpec(name="big", version="1.0.0", ecosystem="npm")]
    client = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={
                    "results": [
                        {"vulns": [{"id": "GHSA-a"}], "next_page_token": "page-2"}
                    ]
                }
            )
        },
        get={f"{OSV_VULN}/GHSA-a": FakeResponse(payload=osv_vuln("GHSA-a"))},
    )
    status: dict = {}
    result = await query_osv_batch(packages, client, status=status)
    assert result[("big", "npm")][0]["id"] == "GHSA-a"
    assert status["pagination"] == 1
    assert status["pagination_packages"] == ["big"]
    assert status["partial"] is True


async def test_query_osv_batch_caps_details_at_twelve_without_hiding_findings():
    packages = [PackageSpec(name="big", version="1.0.0", ecosystem="npm")]
    ids = [f"GHSA-{index:04d}" for index in range(15)]
    get_routes = {
        f"{OSV_VULN}/{vuln_id}": FakeResponse(
            payload=osv_vuln(vuln_id, aliases=[f"CVE-2024-{index:04d}"])
        )
        for index, vuln_id in enumerate(ids)
    }
    client = FakeHttpClient(
        post={OSV_BATCH: FakeResponse(payload={"results": [{"vulns": [{"id": i} for i in ids]}]})},
        get=get_routes,
    )
    status: dict = {}
    result = await query_osv_batch(packages, client, status=status)
    vulns = result[("big", "npm")]
    assert len([call for call in client.calls if call[1].startswith(OSV_VULN)]) == 12
    assert len(vulns) == 15
    assert sum(1 for vuln in vulns if not vuln.get("unhydrated")) == 12
    assert sum(1 for vuln in vulns if vuln.get("unhydrated")) == 3
    assert status["truncated"] is True
    assert status["hydrated"] == 12
    assert status["unhydrated"] == 3


async def test_query_osv_batch_spreads_hydration_across_packages():
    packages = [
        PackageSpec(name="big", version="1.0.0", ecosystem="npm"),
        PackageSpec(name="small", version="1.0.0", ecosystem="npm"),
    ]
    big_ids = [f"GHSA-big-{index}" for index in range(15)]
    small_id = "GHSA-small"
    get_routes = {
        f"{OSV_VULN}/{vuln_id}": FakeResponse(payload=osv_vuln(vuln_id))
        for vuln_id in [*big_ids, small_id]
    }
    client = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={
                    "results": [
                        {"vulns": [{"id": vuln_id} for vuln_id in big_ids]},
                        {"vulns": [{"id": small_id}]},
                    ]
                }
            )
        },
        get=get_routes,
    )
    status: dict = {}
    result = await query_osv_batch(packages, client, status=status)
    assert len(result[("big", "npm")]) == 15
    assert result[("small", "npm")][0]["id"] == small_id
    assert result[("small", "npm")][0].get("unhydrated") is not True
    assert status["hydrated"] == 12
    assert status["unhydrated"] == 4


async def test_query_osv_batch_network_failure_is_reported():
    packages = [PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")]

    def boom(**kwargs):
        raise httpx.TimeoutException("slow", request=httpx.Request("POST", OSV_BATCH))

    client = FakeHttpClient(post={OSV_BATCH: boom})
    status: dict = {}
    assert await query_osv_batch(packages, client, status=status) == {
        ("lodash", "npm"): []
    }
    assert status["ok"] is False
    assert "TimeoutException" in status["error"]


async def test_query_osv_batch_reports_non_200():
    packages = [PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")]
    client = FakeHttpClient(post={OSV_BATCH: FakeResponse(status_code=503)})
    status: dict = {}
    result = await query_osv_batch(packages, client, status=status)
    assert result[("lodash", "npm")] == []
    assert status["ok"] is False
    assert "503" in status["error"]


async def test_query_osv_batch_reports_result_mismatch():
    packages = [
        PackageSpec(name="lodash", version="4.17.20", ecosystem="npm"),
        PackageSpec(name="axios", version="0.21.1", ecosystem="npm"),
    ]
    client = FakeHttpClient(
        post={OSV_BATCH: FakeResponse(payload={"results": [{"vulns": [{"id": "GHSA-a"}]}]})},
        get={f"{OSV_VULN}/GHSA-a": FakeResponse(payload=osv_vuln("GHSA-a"))},
    )
    status: dict = {}
    result = await query_osv_batch(packages, client, status=status)
    assert result[("lodash", "npm")][0]["id"] == "GHSA-a"
    assert status["ok"] is False
    assert "1 results for 2 queries" in status["error"]


async def test_query_osv_batch_skips_wildcard_versions():
    packages = [PackageSpec(name="lodash", version="*", ecosystem="npm")]
    client = FakeHttpClient()
    status: dict = {}
    assert await query_osv_batch(packages, client, status=status) == {
        ("lodash", "npm"): []
    }
    assert client.calls == []
    assert status["skipped"] == 1
    assert status["queried"] == 0


async def test_fetch_registry_meta_npm_and_pypi():
    npm_pkg = PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")
    pypi_pkg = PackageSpec(name="requests", version="2.25.0", ecosystem="pypi")
    mixed_case = PackageSpec(name="Flask_Cors", version="3.0.10", ecosystem="pypi")
    client = FakeHttpClient(
        get={
            f"{NPM}/lodash/latest": FakeResponse(
                payload={"version": "4.17.21", "license": "MIT", "deprecated": "use lodash-es"}
            ),
            f"{PYPI}/requests/json": FakeResponse(
                payload={
                    "info": {
                        "version": "2.32.3",
                        "license": "",
                        "classifiers": ["License :: OSI Approved :: Apache Software License"],
                    }
                }
            ),
            # PEP 503 form: the no-redirect client must not be sent to /Flask_Cors.
            f"{PYPI}/flask-cors/json": FakeResponse(
                payload={"info": {"version": "6.0.1", "license": "MIT"}}
            ),
            f"{PYPI}/redirected/json": FakeResponse(status_code=301),
        }
    )
    npm_meta = await fetch_registry_meta(npm_pkg, client)
    assert npm_meta == {
        "name": "lodash",
        "ecosystem": "npm",
        "latest_version": "4.17.21",
        "license": "MIT",
        "deprecated": "use lodash-es",
        "error": None,
    }
    pypi_meta = await fetch_registry_meta(pypi_pkg, client)
    assert pypi_meta["latest_version"] == "2.32.3"
    assert pypi_meta["license"] == "Apache Software License"
    assert pypi_meta["deprecated"] is None

    mixed_meta = await fetch_registry_meta(mixed_case, client)
    assert mixed_meta["latest_version"] == "6.0.1"
    assert any(url.endswith("/flask-cors/json") for _, url in client.calls)
    assert not any("Flask_Cors" in url for _, url in client.calls)

    # A redirect is not followed by the shared client; it is reported, not chased.
    redirected = await fetch_registry_meta(
        PackageSpec(name="Redirected", version="1.0.0", ecosystem="pypi"), client
    )
    assert redirected["latest_version"] is None
    assert redirected["error"] == "registry returned 301"


async def test_fetch_registry_meta_reads_installed_eslint_peer_range():
    pkg = PackageSpec(
        name="@typescript-eslint/parser", version="6.21.0", ecosystem="npm"
    )
    client = FakeHttpClient(
        get={
            f"{NPM}/@typescript-eslint%2Fparser/latest": FakeResponse(
                payload={"version": "8.0.0", "license": "MIT", "peerDependencies": {"typescript": "^8.0.0"}}
            ),
            f"{NPM}/@typescript-eslint%2Fparser/6.21.0": FakeResponse(
                payload={
                    "version": "6.21.0",
                    "license": "MIT",
                    "peerDependencies": {"typescript": ">=4.3.5 <5.3.0"},
                }
            ),
        }
    )
    meta = await fetch_registry_meta(pkg, client)
    assert meta["latest_version"] == "8.0.0"
    assert meta["peer_typescript"] == ">=4.3.5 <5.3.0"


async def test_fetch_registry_meta_handles_404_and_timeout():
    missing = PackageSpec(name="ghost-pkg", version="1.0.0", ecosystem="pypi")
    client = FakeHttpClient(get={f"{PYPI}/ghost-pkg/json": FakeResponse(status_code=404)})
    meta = await fetch_registry_meta(missing, client)
    assert meta["latest_version"] is None
    assert meta["error"] == "registry returned 404"

    def boom(**kwargs):
        raise httpx.TimeoutException("slow", request=httpx.Request("GET", f"{NPM}/x/latest"))

    broken = PackageSpec(name="x", version="1.0.0", ecosystem="npm")
    timeout_client = FakeHttpClient(get={f"{NPM}/x/latest": boom})
    timeout_meta = await fetch_registry_meta(broken, timeout_client)
    assert timeout_meta["latest_version"] is None
    assert "TimeoutException" in timeout_meta["error"]


class OsvBatchHandler:
    """Build an OSV querybatch response for whatever packages were queried."""

    def __init__(self, vulns_by_package: dict[str, list[str]]):
        self.vulns_by_package = vulns_by_package
        self.queries: list[dict] = []

    def __call__(self, **kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        self.queries = queries
        results = []
        for query in queries:
            name = query["package"]["name"]
            ids = self.vulns_by_package.get(name, [])
            results.append({"vulns": [{"id": vuln_id} for vuln_id in ids]} if ids else {})
        return FakeResponse(payload={"results": results})


def build_advisory_client() -> FakeHttpClient:
    return FakeHttpClient(
        post={
            OSV_BATCH: OsvBatchHandler(
                {"lodash": ["GHSA-lodash"], "requests": ["GHSA-requests"]}
            )
        },
        get={
            f"{OSV_VULN}/GHSA-lodash": FakeResponse(
                payload=osv_vuln(
                    "GHSA-lodash",
                    aliases=["CVE-2021-23337"],
                    severity="HIGH",
                    fixed="4.17.21",
                    summary="Command injection in template",
                )
            ),
            f"{OSV_VULN}/GHSA-requests": FakeResponse(
                payload=osv_vuln(
                    "GHSA-requests",
                    aliases=["CVE-2023-32681"],
                    severity="MEDIUM",
                    fixed="2.31.0",
                    summary="Proxy-Authorization leak",
                )
            ),
            f"{NPM}/lodash/latest": FakeResponse(payload={"version": "4.17.21", "license": "MIT"}),
            f"{NPM}/express/latest": FakeResponse(payload={"version": "5.1.0", "license": "MIT"}),
            f"{PYPI}/requests/json": FakeResponse(
                payload={"info": {"version": "2.32.3", "license": "Apache-2.0"}}
            ),
            f"{PYPI}/ghost/json": FakeResponse(status_code=404),
        },
    )


async def test_analyze_packages_full_report():
    packages = [
        PackageSpec(name="lodash", version="4.17.20", ecosystem="npm"),
        PackageSpec(name="express", version="4.18.2", ecosystem="npm"),
        PackageSpec(name="requests", version="2.25.0", ecosystem="pypi"),
        PackageSpec(name="ghost", version="1.0.0", ecosystem="pypi"),
    ]
    report = await analyze_packages(packages, client=build_advisory_client())
    rows = {item["name"]: item for item in report["packages"]}

    assert rows["lodash"]["latest_version"] == "4.17.21"
    assert rows["lodash"]["minimal_safe_version"] == "4.17.21"
    assert rows["lodash"]["severity"] == "HIGH"
    assert rows["lodash"]["vulns"][0]["cve"] == "CVE-2021-23337"
    assert rows["lodash"]["license_risk"] == "permissive"
    assert rows["lodash"]["install_cmd_safe"] == "npm install lodash@4.17.21"
    assert rows["lodash"]["install_cmd_latest"] == "npm install lodash@4.17.21"
    assert rows["lodash"]["alternative"]["name"] == "lodash-es"

    assert rows["express"]["severity"] == "CLEAN"
    assert rows["express"]["major_bump"] is True
    assert rows["express"]["minimal_safe_version"] == "4.18.2"

    assert rows["requests"]["severity"] == "MEDIUM"
    assert rows["requests"]["minimal_safe_version"] == "2.31.0"
    assert rows["requests"]["license"] == "Apache-2.0"
    assert rows["requests"]["install_cmd_safe"] == "pip install requests==2.31.0"

    assert rows["ghost"]["latest_version"] is None
    assert rows["ghost"]["minimal_safe_version"] == "1.0.0"
    assert rows["ghost"]["license_risk"] == "unknown"
    assert rows["ghost"]["registry_error"] == "registry returned 404"

    assert report["total_cves"] == 2
    assert report["critical_count"] == 0
    assert report["high_count"] == 1
    assert report["package_count"] == 4
    assert report["safety_score"] == 73
    assert report["risk_score"] == 27
    assert report["grade"] == "C"
    assert report["upgrade_commands"]["safe_npm"] == "npm install lodash@4.17.21"
    assert report["upgrade_commands"]["safe_pypi"] == "pip install requests==2.31.0"
    assert report["conflicts"] == []


async def test_analyze_packages_survives_total_network_outage():
    def boom(**kwargs):
        raise httpx.ConnectError("offline", request=httpx.Request("GET", NPM))

    client = FakeHttpClient(get={f"{NPM}/lodash/latest": boom}, post={OSV_BATCH: boom})
    report = await analyze_packages(
        [PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert report["total_cves"] == 0
    assert package["severity"] == "UNKNOWN"
    assert package["findings_status"] == "lookup_failed"
    assert report["osv_status"]["ok"] is False
    assert "ConnectError" in report["osv_status"]["error"]
    assert report["grade"] in {"A", "B", "C", "D", "F"}


async def test_analyze_packages_marks_unpinned_versions_unknown():
    client = FakeHttpClient(
        get={f"{NPM}/lodash/latest": FakeResponse(payload={"version": "4.17.21", "license": "MIT"})}
    )
    report = await analyze_packages(
        [PackageSpec(name="lodash", version="*", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["findings_status"] == "skipped_unpinned"
    assert package["severity"] == "UNKNOWN"
    assert report["osv_status"]["skipped"] == 1


async def test_analyze_packages_uses_current_versions_for_peer_conflicts():
    client = FakeHttpClient(
        get={
            f"{NPM}/react/latest": FakeResponse(payload={"version": "19.0.0", "license": "MIT"}),
            f"{NPM}/react-dom/latest": FakeResponse(
                payload={"version": "19.0.0", "license": "MIT"}
            ),
        }
    )
    report = await analyze_packages(
        [
            PackageSpec(name="react", version="19.0.0", ecosystem="npm"),
            PackageSpec(name="react-dom", version="18.2.0", ecosystem="npm"),
        ],
        client=client,
    )
    kinds = [conflict["kind"] for conflict in report["conflicts"]]
    assert "PEER_MISMATCH" in kinds
    assert report["packages"][1]["current_version"] == "18.2.0"


async def test_analyze_packages_does_not_invent_python_peer_conflict():
    client = FakeHttpClient(
        get={
            f"{PYPI}/fastapi/json": FakeResponse(
                payload={"info": {"version": "0.115.0", "license": "MIT"}}
            ),
            f"{PYPI}/pydantic/json": FakeResponse(
                payload={"info": {"version": "2.9.0", "license": "MIT"}}
            ),
        }
    )
    report = await analyze_packages(
        [
            PackageSpec(name="fastapi", version="0.95.0", ecosystem="pypi"),
            PackageSpec(name="pydantic", version="1.10.13", ecosystem="pypi"),
        ],
        client=client,
    )
    assert report["conflicts"] == []


# --- conflict engine -----------------------------------------------------------


def test_peer_conflict_react_react_dom():
    rows = [
        row("react", "19.0.0", latest="19.0.0"),
        row("react-dom", "18.2.0", latest="19.0.0"),
    ]
    conflicts = detect_conflicts(rows, {})
    assert len(conflicts) == 1
    conflict = conflicts[0]
    assert conflict["kind"] == "PEER_MISMATCH"
    assert conflict["package"] == "react-dom"
    assert conflict["id"] == "peer:react:react-dom"
    assert {resolution["action"] for resolution in conflict["resolutions"]} == {
        "align_major",
    }

    aligned = detect_conflicts(
        [row("react", "18.2.0"), row("react-dom", "18.2.0")], {}
    )
    assert aligned == []


def test_peer_conflict_next_and_react():
    fifteen = detect_conflicts(
        [row("next", "15.0.0"), row("react", "17.0.0")], {}
    )
    assert fifteen[0]["id"] == "peer:next:react"
    assert detect_conflicts([row("next", "15.0.0"), row("react", "18.2.0")], {}) == []
    fourteen = detect_conflicts(
        [row("next", "14.2.0"), row("react", "19.0.0")], {}
    )
    assert fourteen[0]["kind"] == "PEER_MISMATCH"


def test_peer_conflict_fastapi_pydantic():
    old_fastapi = detect_conflicts(
        [row("fastapi", "0.95.0", ecosystem="pypi"), row("pydantic", "2.6.0", ecosystem="pypi")], {}
    )
    assert old_fastapi[0]["package"] == "fastapi"
    assert detect_conflicts(
        [row("fastapi", "0.110.0", ecosystem="pypi"), row("pydantic", "2.6.0", ecosystem="pypi")], {}
    ) == []
    # FastAPI 0.100+ still supports pydantic v1; do not manufacture a conflict.
    assert detect_conflicts(
        [row("fastapi", "0.110.0", ecosystem="pypi"), row("pydantic", "1.10.13", ecosystem="pypi")], {}
    ) == []


def test_zero_x_peer_alignment_uses_align_major_and_zero_breaking():
    rows = [
        row("fastapi", "0.95.0", ecosystem="pypi", latest="0.110.0", minimal="0.110.0"),
        row("pydantic", "2.6.0", ecosystem="pypi"),
    ]
    conflict = detect_conflicts(rows, {})[0]
    assert conflict["package"] == "fastapi"
    pin = next(
        item for item in conflict["resolutions"] if item["target_version"] == "0.110.0"
    )
    # 0.95 -> 0.110 crosses the 0.x minor line, so it is an alignment, not a safe pin.
    assert pin["action"] == "align_major"
    assert "Safe" not in pin["label"]

    zero_breaking = detect_conflicts(rows, {"fastapi": "0.110.0"}, zero_breaking=True)
    assert any(item["kind"] == "MAJOR_BREAK" for item in zero_breaking)


def test_peer_conflict_types_react_and_eslint():
    types_conflict = detect_conflicts(
        [row("@types/react", "18.2.0"), row("react", "19.0.0")], {}
    )
    assert types_conflict[0]["id"] == "peer:@types/react:react"
    eslint_conflict = detect_conflicts(
        [
            row("typescript", "5.4.0"),
            row(
                "@typescript-eslint/parser",
                "6.21.0",
                latest="8.0.0",
                peer_typescript=">=4.3.5 <5.3.0",
            ),
        ],
        {},
    )
    assert eslint_conflict[0]["kind"] == "PEER_MISMATCH"
    assert eslint_conflict[0]["package"] == "@typescript-eslint/parser"
    assert detect_conflicts(
        [
            row("typescript", "5.2.0"),
            row(
                "@typescript-eslint/parser",
                "6.21.0",
                peer_typescript=">=4.3.5 <5.3.0",
            ),
        ],
        {},
    ) == []
    # Without a published peer range we do not guess from version numbers.
    assert detect_conflicts(
        [row("typescript", "5.4.0"), row("@typescript-eslint/parser", "6.21.0")], {}
    ) == []


def test_typescript_peer_uses_installed_range_and_only_clearable_targets():
    installed = row(
        "@typescript-eslint/parser",
        "6.21.0",
        latest="8.0.0",
        peer_typescript=">=4.3.5 <5.3.0",
        peer_typescript_latest="^8.0.0",
    )
    conflict = detect_conflicts([row("typescript", "5.4.0"), installed], {})[0]
    assert "6.21.0 (installed)" in conflict["message"]
    # The latest plugin still rejects TypeScript 5.4, so no pin is offered.
    assert not any(
        resolution["action"] in {"pin_safe_minor", "align_major"}
        for resolution in conflict["resolutions"]
    )
    # A staged plugin version has no fetched range; skip instead of misattributing.
    assert detect_conflicts(
        [row("typescript", "5.4.0"), installed], {"@typescript-eslint/parser": "8.0.0"}
    ) == []

    compatible_latest = row(
        "@typescript-eslint/parser",
        "6.21.0",
        latest="7.1.0",
        peer_typescript=">=4.3.5 <5.3.0",
        peer_typescript_latest=">=5.0.0 <6.0.0",
    )
    compatible = detect_conflicts(
        [row("typescript", "5.4.0"), compatible_latest], {}
    )[0]
    pin = next(
        resolution
        for resolution in compatible["resolutions"]
        if resolution["action"] in {"pin_safe_minor", "align_major"}
    )
    assert pin["action"] == "align_major"
    assert pin["target_version"] == "7.1.0"
    assert advisory._satisfies_range("5.4.0", ">=5.0.0 <6.0.0") is True


def test_zero_breaking_policy_flags_major_bump():
    rows = [
        row(
            "express",
            "4.18.2",
            latest="5.1.0",
            minimal="4.18.2",
            major_bump=True,
        )
    ]
    conflicts = detect_conflicts(
        rows, {"express": "5.1.0"}, zero_breaking=True
    )
    assert len(conflicts) == 1
    conflict = conflicts[0]
    assert conflict["kind"] == "MAJOR_BREAK"
    assert conflict["id"] == "major:express"
    actions = {resolution["action"]: resolution for resolution in conflict["resolutions"]}
    # No newer same-release-line target exists, so no pin is offered; rollback keeps current.
    assert "pin_safe_minor" not in actions
    assert actions["rollback"]["target_version"] == "4.18.2"

    minor_rows = [row("express", "4.18.2", latest="5.1.0", minimal="4.18.3", major_bump=True)]
    minor_conflicts = detect_conflicts(minor_rows, {"express": "5.1.0"}, zero_breaking=True)
    minor_actions = {
        resolution["action"]: resolution for resolution in minor_conflicts[0]["resolutions"]
    }
    assert minor_actions["pin_safe_minor"]["target_version"] == "4.18.3"

    assert detect_conflicts(rows, {"express": "4.18.3"}, zero_breaking=True) == []
    assert detect_conflicts(rows, {"express": "5.1.0"}, zero_breaking=False) == []


def test_zero_breaking_offers_swap_for_curated_alternative():
    rows = [
        row(
            "lodash",
            "4.17.20",
            latest="5.0.0",
            minimal="4.17.21",
            alternative={"name": "lodash-es", "ecosystem": "npm", "reason": "tree-shakeable"},
        )
    ]
    conflicts = detect_conflicts(rows, {"lodash": "5.0.0"}, zero_breaking=True)
    actions = [resolution["action"] for resolution in conflicts[0]["resolutions"]]
    assert actions == ["pin_safe_minor", "swap_alternative", "rollback"]
    swap = conflicts[0]["resolutions"][1]
    assert swap["label"] == "Swap lodash to lodash-es"
    assert swap["package"] == "lodash"
    assert swap["target_version"] == "lodash-es"


def test_block_copyleft_license_policy():
    rows = [
        row("gpl-lib", "1.0.0", license_name="GPL-3.0", risk="copyleft"),
        row("mit-lib", "2.0.0", license_name="MIT"),
    ]
    conflicts = detect_conflicts(rows, {}, block_copyleft=True)
    assert len(conflicts) == 1
    assert conflicts[0]["kind"] == "LICENSE_POLICY"
    assert conflicts[0]["package"] == "gpl-lib"
    # No swap exists, and the cart has no "remove dependency" action, so no resolution
    # is offered rather than a rollback that would do nothing.
    assert conflicts[0]["resolutions"] == []
    assert detect_conflicts(rows, {}, block_copyleft=False) == []

    with_swap = [row("gpl-lib", "1.0.0", license_name="GPL-3.0", risk="copyleft",
                     alternative={"name": "mit-lib", "ecosystem": "npm", "reason": "license"})]
    swapped = detect_conflicts(with_swap, {}, block_copyleft=True)
    assert [item["action"] for item in swapped[0]["resolutions"]] == ["swap_alternative"]
    assert swapped[0]["resolutions"][0]["package"] == "gpl-lib"


def test_conflict_resolution_state_changes():
    rows = [row("react", "18.2.0"), row("react-dom", "18.2.0")]
    staged = {"react": "19.0.0"}
    assert detect_conflicts(rows, staged)[0]["kind"] == "PEER_MISMATCH"
    resolved = detect_conflicts(rows, {"react": "18.2.0"})
    assert resolved == []


# --- Nebius client -------------------------------------------------------------


async def test_nebius_complete_measures_real_telemetry():
    completions = FakeCompletions(text="Patch lodash.", completion_tokens=42, prompt_tokens=11)
    client = NebiusClient(
        api_key="test-key", model="test-model", timeout=2.0, client=FakeOpenAI(completions)
    )
    result = await client.complete(user_prompt="audit", fallback_text="fallback")
    telemetry_payload = result["telemetry"]

    assert result["text"] == "Patch lodash."
    assert telemetry_payload["model"] == "test-model"
    assert telemetry_payload["fallback"] is False
    assert telemetry_payload["simulated"] is False
    assert telemetry_payload["promptTokens"] == 11
    assert telemetry_payload["completionTokens"] == 42
    assert telemetry_payload["latencyMs"] >= 1
    assert telemetry_payload["tokensPerSec"] == round(
        42 / max(telemetry_payload["latencyMs"] / 1000.0, 0.001), 1
    )
    assert telemetry_payload["tokensPerSec"] > 0
    assert completions.kwargs["extra_body"] == {"chat_template_kwargs": {"thinking": False}}
    assert completions.kwargs["model"] == "test-model"


async def test_nebius_complete_timeout_falls_back():
    client = NebiusClient(
        api_key="test-key",
        model="test-model",
        timeout=0.05,
        client=FakeOpenAI(FakeCompletions(delay=0.5)),
    )
    result = await client.complete(user_prompt="audit", fallback_text="deterministic text")
    assert result["text"] == "deterministic text"
    assert result["telemetry"]["fallback"] is True
    assert result["telemetry"]["simulated"] is True
    assert result["telemetry"]["reason"] == "timeout"
    assert result["telemetry"]["tokensPerSec"] == 0.0


async def test_nebius_complete_http_error_falls_back():
    client = NebiusClient(
        api_key="test-key",
        model="test-model",
        timeout=2.0,
        client=FakeOpenAI(FakeCompletions(error=RuntimeError("upstream 500"))),
    )
    result = await client.complete(user_prompt="audit", fallback_text="deterministic text")
    assert result["telemetry"]["fallback"] is True
    assert result["telemetry"]["reason"] == "request_failed:RuntimeError"


async def test_nebius_without_key_is_deterministic(monkeypatch):
    monkeypatch.delenv("NEBIUS_API_KEY", raising=False)
    client = NebiusClient(api_key="")
    assert client.configured is False
    result = await client.complete(user_prompt="audit", fallback_text="deterministic text")
    assert result["text"] == "deterministic text"
    assert result["telemetry"]["reason"] == "nebius_api_key_missing"
    assert result["telemetry"]["latencyMs"] == 0


async def test_nebius_empty_completion_falls_back():
    client = NebiusClient(
        api_key="test-key",
        model="test-model",
        client=FakeOpenAI(FakeCompletions(text="   ")),
    )
    result = await client.complete(user_prompt="audit", fallback_text="deterministic text")
    assert result["text"] == "deterministic text"
    assert result["telemetry"]["reason"] == "empty_completion"


# --- agent ---------------------------------------------------------------------


def agent_nebius() -> NebiusClient:
    return NebiusClient(
        api_key="test-key", model="test-model", client=FakeOpenAI(FakeCompletions())
    )


async def test_handle_user_query_audit_reply(monkeypatch):
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    client = build_advisory_client()
    memory = agent.ConversationMemory()
    reply = await agent.handle_user_query(
        "Audit npm:lodash@4.17.20, requests==2.25.0",
        "agent1qsender",
        client=client,
        nebius=agent_nebius(),
        memory=memory,
    )
    assert reply.startswith("### PatchPilot — Dependency & CVE Audit")
    assert "Grade" in reply and "Safety" in reply
    assert "CVE-2021-23337" in reply
    assert "CVE-2023-32681" in reply
    assert "npm install lodash@4.17.21" in reply
    assert "pip install requests==2.31.0" in reply
    assert "Model: test-model | Latency: " in reply
    assert "tok/s" in reply
    assert "Companion workbench: http://localhost:8000" in reply
    assert memory.get("agent1qsender")["analysis"]["total_cves"] == 2


async def test_followup_safe_only(monkeypatch):
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    memory = agent.ConversationMemory()
    await agent.handle_user_query(
        "npm:lodash@4.17.20, express@4.18.2",
        "agent1qsafe",
        client=build_advisory_client(),
        nebius=agent_nebius(),
        memory=memory,
    )
    reply = await agent.handle_user_query(
        "safe only", "agent1qsafe", memory=memory, sla_seconds=1
    )
    assert reply.startswith("### PatchPilot — Dependency & CVE Audit")
    assert "Safe-only view" in reply
    assert "npm install lodash@4.17.21" in reply
    assert "express@4.18.2" not in reply
    assert "Already on the safest same-release-line version: express" in reply


async def test_followup_alternatives_and_commands():
    memory = agent.ConversationMemory()
    await agent.handle_user_query(
        "npm:lodash@4.17.20, requests==2.25.0",
        "agent1qalt",
        client=build_advisory_client(),
        nebius=agent_nebius(),
        memory=memory,
    )
    alternatives = await agent.handle_user_query("alternatives", "agent1qalt", memory=memory)
    assert "Curated alternatives" in alternatives
    assert "lodash-es" in alternatives

    commands = await agent.handle_user_query("commands", "agent1qalt", memory=memory)
    assert "Copy-paste upgrade commands" in commands
    assert "npm install lodash@4.17.21" in commands
    assert "pip install requests==2.31.0" in commands


async def test_followup_without_audit_asks_for_one():
    memory = agent.ConversationMemory()
    reply = await agent.handle_user_query("safe only", "agent1qempty", memory=memory)
    assert reply.startswith("### PatchPilot — Dependency & CVE Audit")
    assert "No audit in this session yet" in reply


async def test_compare_intent_uses_last_audit():
    memory = agent.ConversationMemory()
    await agent.handle_user_query(
        "npm:lodash@4.17.20, axios@0.21.1",
        "agent1qcmp",
        client=build_advisory_client(),
        nebius=agent_nebius(),
        memory=memory,
    )
    reply = await agent.handle_user_query("compare lodash vs axios", "agent1qcmp", memory=memory)
    assert "**Compare: `lodash` vs `axios`**" in reply
    assert "lodash" in reply and "axios" in reply


async def test_help_card():
    reply = await agent.handle_user_query("help", "agent1qhelp")
    assert reply.startswith("### PatchPilot — Dependency & CVE Audit")
    assert "Example prompt" in reply
    assert "safe only" in reply


async def test_followup_keywords_do_not_hijack_an_audit_request():
    reply = await agent.handle_user_query(
        "Audit npm:lodash@4.17.20 and give alternatives if needed",
        "agent1qhijack",
        client=build_advisory_client(),
        nebius=agent_nebius(),
    )
    assert "Grade" in reply
    assert "No audit in this session yet" not in reply


def test_compare_verdict_does_not_name_a_winner_on_a_tie():
    verdict = agent._compare_verdict(
        {"name": "left", "severity": "HIGH"}, {"name": "right", "severity": "HIGH"}
    )
    assert "equally" in verdict.lower()
    assert "lower-risk" not in verdict


async def test_sla_timeout_returns_structured_fallback(monkeypatch):
    async def slow_parse(raw, client=None):
        await asyncio.sleep(2)
        return [], {"source": "inline", "detected_format": "inline", "truncated": False, "error": None}

    monkeypatch.setattr(agent, "parse_user_input", slow_parse)
    memory = agent.ConversationMemory()
    reply = await agent.handle_user_query(
        "npm:lodash@4.17.20",
        "agent1qsla",
        client=FakeHttpClient(),
        nebius=agent_nebius(),
        memory=memory,
        sla_seconds=0.05,
    )
    assert reply.startswith("### PatchPilot — Dependency & CVE Audit")
    assert "SLA budget" in reply
    assert "deterministic fallback (sla_timeout); model output was not used" in reply


async def test_chat_handler_acknowledges_first(monkeypatch):
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement,
        ChatMessage,
        TextContent,
    )

    sent_to_telemetry = []
    monkeypatch.setattr(agent, "track_shipmas_user", lambda sender, channel="fetch": sent_to_telemetry.append(sender))
    ctx = FakeCtx()
    message = ChatMessage(
        content=[TextContent(type="text", text="help")],
        msg_id=uuid4(),
        timestamp=datetime.now(timezone.utc),
    )
    await agent.handle_chat_message(ctx, "agent1qchat", message)

    assert len(ctx.sent) == 2
    assert isinstance(ctx.sent[0][1], ChatAcknowledgement)
    assert ctx.sent[0][1].acknowledged_msg_id == message.msg_id
    assert isinstance(ctx.sent[1][1], ChatMessage)
    assert "PatchPilot" in ctx.sent[1][1].content[0].text
    assert sent_to_telemetry == ["agent1qchat"]


async def test_chat_ack_log_does_not_include_sender():
    logs = []

    class Logger:
        def debug(self, template, *args):
            logs.append(template % args)

    ctx = SimpleNamespace(logger=Logger())
    msg = SimpleNamespace(acknowledged_msg_id=uuid4())
    await agent.handle_chat_ack(ctx, "agent1qprivate", msg)
    assert logs
    assert "agent1qprivate" not in " ".join(logs)


async def test_chat_handler_ignores_empty_frames(monkeypatch):
    from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage

    monkeypatch.setattr(agent, "track_shipmas_user", lambda *a, **k: None)
    ctx = FakeCtx()
    message = ChatMessage(
        content=[], msg_id=uuid4(), timestamp=datetime.now(timezone.utc)
    )
    await agent.handle_chat_message(ctx, "agent1qemptyframe", message)
    assert len(ctx.sent) == 1
    assert isinstance(ctx.sent[0][1], ChatAcknowledgement)


async def test_chat_handler_skips_telemetry_in_local_mode(monkeypatch):
    from uagents_core.contrib.protocols.chat import ChatMessage, TextContent

    calls = []
    monkeypatch.setattr(agent, "LOCAL_TEST_MODE", True)
    monkeypatch.setattr(agent, "track_shipmas_user", lambda *a, **k: calls.append(a))
    ctx = FakeCtx()
    message = ChatMessage(
        content=[TextContent(type="text", text="help")],
        msg_id=uuid4(),
        timestamp=datetime.now(timezone.utc),
    )
    await agent.handle_chat_message(ctx, "agent1qlocal", message)
    assert calls == []


def test_conversation_memory_bounds_and_ttl():
    memory = agent.ConversationMemory(max_turns=4, max_senders=3)
    for index in range(5):
        memory.remember(f"s{index}", role="user", text="hi")
    assert len(memory._sessions) == 3
    assert "s0" not in memory._sessions and "s4" in memory._sessions

    for index in range(6):
        memory.remember("s4", role="user", text=f"turn {index}")
    assert len(memory.get("s4")["turns"]) == 4

    memory._sessions["s4"]["updated"] = datetime.now(timezone.utc) - timedelta(minutes=31)
    assert memory.get("s4") is None


def test_agent_seed_is_private_and_stable(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENT_SEED", raising=False)
    seed_file = tmp_path / "agent_seed"
    monkeypatch.setenv("PATCHPILOT_SEED_FILE", str(seed_file))
    first = agent.agent_seed()
    second = agent.agent_seed()
    assert first == second
    assert len(first) == 64
    assert seed_file.is_file()
    assert stat.S_IMODE(seed_file.stat().st_mode) == 0o600
    assert first != hashlib.sha256(b"patchpilot-seed::patchpilot").hexdigest()


def test_agent_seed_repairs_partial_file_and_survives_read_only_state(
    monkeypatch, tmp_path
):
    monkeypatch.delenv("AGENT_SEED", raising=False)
    seed_file = tmp_path / "agent_seed"
    seed_file.write_text("", encoding="utf-8")
    seed_file.chmod(0o644)
    monkeypatch.setenv("PATCHPILOT_SEED_FILE", str(seed_file))
    value = agent.agent_seed()
    assert len(value) == 64
    assert seed_file.read_text(encoding="utf-8").strip() == value
    assert stat.S_IMODE(seed_file.stat().st_mode) == 0o600

    monkeypatch.setattr(
        agent, "_persist_seed", lambda path, seed: (_ for _ in ()).throw(OSError("read-only"))
    )
    monkeypatch.setenv("PATCHPILOT_SEED_FILE", str(tmp_path / "missing" / "seed"))
    fallback = agent.agent_seed()
    assert len(fallback) == 64
    assert fallback != value


def test_build_agent_and_protocol_manifest(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENT_SEED", raising=False)
    monkeypatch.setenv("PATCHPILOT_SEED_FILE", str(tmp_path / "agent_seed"))
    built = agent.build_agent()
    protocol = agent.build_chat_protocol()
    assert built.address.startswith("agent1q")
    assert protocol.name == "AgentChatProtocol"
    assert protocol.version == "0.3.0"
    assert protocol.digest
    built.include(protocol)
    assert built.protocols


# --- telemetry -----------------------------------------------------------------


def test_build_hashed_person_id_matches_hmac_sha256():
    expected = (
        "u_" + hmac.digest(b"ingest-key", b"proj-1:fetch:agent1qabc", "sha256").hex()[:24]
    )
    value = build_hashed_person_id("proj-1", "fetch", "agent1qabc", "ingest-key")
    assert value == expected
    assert re.fullmatch(r"u_[0-9a-f]{24}", value)
    assert build_hashed_person_id("proj-1", "fetch", "agent1qxyz", "ingest-key") != value


async def test_telemetry_suppressed_under_pytest(monkeypatch):
    monkeypatch.setenv("MS_PROJECT_ID", "proj-1")
    monkeypatch.setenv("MS_INGEST_KEY", "ingest-key")
    assert os.getenv("PYTEST_CURRENT_TEST")
    assert telemetry.telemetry_enabled("agent1qabc") is False
    assert await ping_shipmas_user("agent1qabc") is False


async def test_telemetry_disabled_without_credentials(monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("MS_PROJECT_ID", raising=False)
    monkeypatch.delenv("MS_INGEST_KEY", raising=False)
    assert telemetry.telemetry_enabled("agent1qabc") is False
    assert await ping_shipmas_user("agent1qabc") is False
    assert await ping_shipmas_user("") is False


def test_track_shipmas_user_without_loop_is_safe(monkeypatch):
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("MS_PROJECT_ID", "proj-1")
    monkeypatch.setenv("MS_INGEST_KEY", "ingest-key")
    calls = []
    monkeypatch.setattr(telemetry, "ping_shipmas_user", lambda *a, **k: calls.append(a))
    track_shipmas_user("agent1qabc")  # no running loop: must not raise or schedule
    assert calls == []


def test_followup_safe_only_defers_major_only_fix():
    analysis = {
        "packages": [
            row("lodash", "4.17.20", latest="5.0.0", minimal="5.0.0", severity="HIGH"),
        ]
    }
    reply = agent._followup_safe_only(analysis)
    assert "Deferred major bumps: lodash" in reply
    assert "npm install lodash@5.0.0" not in reply
    assert "needs a major bump" in reply


async def test_minimal_safe_version_uses_applicable_range():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(payload={"results": [{"vulns": [{"id": "GHSA-multi"}]} for _ in queries]})

    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-multi": FakeResponse(
                payload={
                    "id": "GHSA-multi",
                    "summary": "branch-specific fix",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "1.6.0"}],
                                },
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "3.0.0"}, {"fixed": "3.0.1"}],
                                },
                            ]
                        }
                    ],
                }
            ),
            f"{NPM}/multi/latest": FakeResponse(payload={"version": "3.0.1", "license": "MIT"}),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="multi", version="1.5.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["vulns"][0]["fixed"] == "1.6.0"
    assert package["minimal_safe_version"] == "1.6.0"
    assert report["upgrade_commands"]["safe_npm"] == "npm install multi@1.6.0"


def test_minimal_safe_version_never_crosses_a_major():
    assert advisory._minimal_safe_version("1.9.0", None, ["2.0.0-rc.1"]) == "1.9.0"
    assert advisory._minimal_safe_version("1.9.0", "2.0.0", ["2.0.0-rc.1", "2.0.0"]) == "1.9.0"
    # A fix published only on a higher major is not a "safe" target.
    assert advisory._minimal_safe_version("1.5.0", None, ["2.0.1", "3.0.0"]) == "1.5.0"
    # A same-release-line latest release still wins when no fix exists on the current line.
    assert advisory._minimal_safe_version("1.5.0", "1.6.0", ["2.0.1"]) == "1.6.0"
    assert advisory._minimal_safe_version("1.5.0", None, ["1.5.2"]) == "1.5.2"
    assert advisory._is_prerelease("2.0.0rc1") is True
    assert advisory._is_prerelease("2.0.0.dev1") is True
    assert advisory._is_prerelease("1.0.0.rc1") is True
    assert advisory._is_prerelease("1.0.a1") is True
    assert advisory._is_prerelease("1.0.0_b1") is True
    assert advisory._is_prerelease("1.0.0") is False
    assert advisory._minimal_safe_version("1.9.0", None, ["1.9.1rc1"]) == "1.9.0"


def test_zero_x_safe_targets_stay_on_the_same_minor_line():
    # SemVer treats the minor digit as breaking while the major is zero.
    assert advisory.same_release_line("0.21.1", "0.21.9") is True
    assert advisory.same_release_line("0.21.1", "0.31.0") is False
    assert advisory.is_breaking_upgrade("0.21.1", "0.31.0") is True
    assert advisory.is_breaking_upgrade("0.21.1", "0.21.9") is False
    assert advisory._minimal_safe_version(
        "0.21.1", "1.22.0", ["0.30.3", "0.31.1", "1.22.0"]
    ) == "0.21.1"
    assert advisory._minimal_safe_version(
        "0.21.1", "0.21.2", ["0.31.1"]
    ) == "0.21.2"
    assert advisory._minimal_safe_version("0.21.1", None, ["0.21.9"]) == "0.21.9"


def test_zero_x_safe_command_never_crosses_a_minor():
    row = {
        "name": "axios",
        "ecosystem": "npm",
        "current_version": "0.21.1",
        "minimal_safe_version": "0.31.0",
        "findings_status": "findings",
    }
    assert main._resolved_commands([row], {})["npm"] == ""
    assert advisory._aggregate_commands(
        [row], "minimal_safe_version", same_major_only=True
    )["npm"] == ""


async def test_analyze_packages_filters_fixes_by_affected_package():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(payload={"results": [{"vulns": [{"id": "GHSA-shared"}]} for _ in queries]})

    payload = {
        "id": "GHSA-shared",
        "summary": "shared advisory",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": "lodash", "ecosystem": "npm"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                ],
            },
            {
                "package": {"name": "other-package", "ecosystem": "npm"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}
                ],
            },
        ],
    }
    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-shared": FakeResponse(payload=payload),
            f"{NPM}/lodash/latest": FakeResponse(payload={"version": "4.17.21", "license": "MIT"}),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["vulns"][0]["fixed"] == "4.17.21"
    assert package["minimal_safe_version"] == "4.17.21"


async def test_analyze_packages_matches_pep503_normalized_names():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(
            payload={"results": [{"vulns": [{"id": "GHSA-flask"}]} for _ in queries]}
        )

    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-flask": FakeResponse(
                payload={
                    "id": "GHSA-flask",
                    "summary": "cors bypass",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "Flask_Cors", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "3.0.11"}],
                                }
                            ],
                        }
                    ],
                }
            ),
            f"{PYPI}/flask-cors/json": FakeResponse(
                payload={"info": {"version": "3.0.11", "license": "MIT"}}
            ),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="flask-cors", version="3.0.10", ecosystem="pypi")], client=client
    )
    package = report["packages"][0]
    assert package["vulns"][0]["fixed"] == "3.0.11"
    assert package["minimal_safe_version"] == "3.0.11"
    assert report["upgrade_commands"]["safe_pypi"] == "pip install flask-cors==3.0.11"


async def test_open_advisories_list_cross_major_fix_left_open():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(
            payload={
                "results": [
                    {"vulns": [{"id": "GHSA-minor"}, {"id": "GHSA-major"}]}
                    for _ in queries
                ]
            }
        )

    def detail(vuln_id: str, fixed: str) -> dict:
        return {
            "id": vuln_id,
            "summary": vuln_id,
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"name": "lib", "ecosystem": "npm"},
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                    ],
                }
            ],
        }

    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-minor": FakeResponse(payload=detail("GHSA-minor", "1.6.0")),
            f"{OSV_VULN}/GHSA-major": FakeResponse(payload=detail("GHSA-major", "3.0.0")),
            f"{NPM}/lib/latest": FakeResponse(payload={"version": "3.0.0", "license": "MIT"}),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="lib", version="1.5.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["minimal_safe_version"] == "1.6.0"
    assert [item["id"] for item in package["open_advisories"]] == ["GHSA-major"]
    assert package["open_advisories"][0]["fixed"] == "3.0.0"


async def test_cross_major_only_fix_stays_out_of_safe_commands():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(
            payload={"results": [{"vulns": [{"id": "GHSA-major-only"}]} for _ in queries]}
        )

    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-major-only": FakeResponse(
                payload={
                    "id": "GHSA-major-only",
                    "summary": "only fixed on the next major",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "lib", "ecosystem": "npm"},
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0"}, {"fixed": "3.0.0"}],
                                }
                            ],
                        }
                    ],
                }
            ),
            f"{NPM}/lib/latest": FakeResponse(
                payload={"version": "3.0.0", "license": "MIT"}
            ),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="lib", version="1.5.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["minimal_safe_version"] == "1.5.0"
    assert package["install_cmd_safe"] == ""
    assert [item["fixed"] for item in package["open_advisories"]] == ["3.0.0"]
    assert report["upgrade_commands"]["safe_npm"] == ""
    assert report["upgrade_commands"]["latest_npm"] == "npm install lib@3.0.0"
    assert "Safe (patch/minor, keeps majors)" in agent._followup_commands(report)
    assert "npm install lib@3.0.0" not in agent._followup_commands(report).split(
        "Latest (may include major bumps):"
    )[0]


async def test_analyze_packages_marks_paginated_rows_partial():
    client = FakeHttpClient(
        post={OSV_BATCH: FakeResponse(payload={"results": [{"next_page_token": "page-2"}]})},
        get={f"{NPM}/big/latest": FakeResponse(payload={"version": "1.0.1", "license": "MIT"})},
    )
    report = await analyze_packages(
        [PackageSpec(name="big", version="1.0.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["findings_status"] == "partial"
    assert package["severity"] == "UNKNOWN"
    assert report["osv_status"]["pagination"] == 1
    assert report["osv_status"]["partial"] is True
    assert report["grade"] == "C"
    assert report["upgrade_commands"]["safe_npm"] == ""
    # A partial row must not carry a cross-line latest command either.
    assert not package["install_cmd_latest"]


async def test_alias_records_for_one_cve_are_counted_once():
    package = PackageSpec(name="flask-cors", version="3.0.10", ecosystem="pypi")
    pysec = {
        "id": "PYSEC-2024-71",
        "aliases": ["CVE-2024-6221"],
        "summary": "same advisory from the PyPA database",
        "affected": [
            {
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.0.2"}]}
                ]
            }
        ],
    }
    client = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={"results": [{"vulns": [{"id": "GHSA-x"}, {"id": "PYSEC-y"}]}]}
            )
        },
        get={
            f"{OSV_VULN}/GHSA-x": FakeResponse(
                payload=osv_vuln(
                    "GHSA-x",
                    aliases=["CVE-2024-6221"],
                    severity="HIGH",
                    fixed="4.0.2",
                )
            ),
            f"{OSV_VULN}/PYSEC-y": FakeResponse(payload=pysec),
            f"{PYPI}/flask-cors/json": FakeResponse(
                payload={"info": {"version": "6.0.1", "license": "MIT"}}
            ),
        },
    )
    report = await analyze_packages([package], client=client)
    row = report["packages"][0]
    assert len(row["vulns"]) == 1
    assert row["vulns"][0]["id"] == "GHSA-x"
    assert row["vulns"][0]["severity"] == "HIGH"
    assert report["total_cves"] == 1
    assert report["unknown_count"] == 0

    # Without alias data an unhydrated twin cannot merge; it stays a separate UNKNOWN id.
    client = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={"results": [{"vulns": [{"id": "GHSA-x"}, {"id": "PYSEC-z"}]}]}
            )
        },
        get={
            f"{OSV_VULN}/GHSA-x": FakeResponse(
                payload=osv_vuln(
                    "GHSA-x",
                    aliases=["CVE-2024-6221"],
                    severity="HIGH",
                    fixed="4.0.2",
                )
            ),
            f"{OSV_VULN}/PYSEC-z": FakeResponse(status_code=404),
            f"{PYPI}/flask-cors/json": FakeResponse(
                payload={"info": {"version": "6.0.1", "license": "MIT"}}
            ),
        },
    )
    partial = await analyze_packages([package], client=client)
    assert len(partial["packages"][0]["vulns"]) == 2
    assert partial["unknown_count"] == 1
    assert partial["packages"][0]["findings_status"] == "partial"

    # Disagreeing twins: keep the higher severity and the higher fix, so the safe target
    # is the conservative one and the score cannot improve by picking the first record.
    disagree = FakeHttpClient(
        post={
            OSV_BATCH: FakeResponse(
                payload={"results": [{"vulns": [{"id": "GHSA-a"}, {"id": "PYSEC-b"}]}]}
            )
        },
        get={
            f"{OSV_VULN}/GHSA-a": FakeResponse(
                payload=osv_vuln(
                    "GHSA-a",
                    aliases=["CVE-2024-9999"],
                    severity="MEDIUM",
                    fixed="1.0.1",
                )
            ),
            f"{OSV_VULN}/PYSEC-b": FakeResponse(
                payload=osv_vuln(
                    "PYSEC-b",
                    aliases=["CVE-2024-9999"],
                    severity="HIGH",
                    fixed="1.2.0",
                )
            ),
            f"{NPM}/x/latest": FakeResponse(
                payload={"version": "1.2.0", "license": "MIT"}
            ),
        },
    )
    merged = await analyze_packages(
        [PackageSpec(name="x", version="1.0.0", ecosystem="npm")], client=disagree
    )
    merged_row = merged["packages"][0]
    assert len(merged_row["vulns"]) == 1
    assert merged_row["vulns"][0]["severity"] == "HIGH"
    assert merged_row["vulns"][0]["fixed"] == "1.2.0"
    assert merged_row["minimal_safe_version"] == "1.2.0"
    assert merged_row["install_cmd_safe"] == "npm install x@1.2.0"


def test_finding_line_never_prints_the_affected_version_as_a_fix():
    row_data = row("lib", "1.5.0", minimal="1.5.0", severity="HIGH")
    line = agent._finding_line(
        row_data,
        {"id": "GHSA-x", "severity": "HIGH", "fixed": None, "summary": "No patch"},
    )
    assert "no fix published" in line
    assert "fix `1.5.0`" not in line


def test_top_findings_are_severity_ordered_and_show_the_safe_fix():
    analysis = {
        "packages": [
            row(
                "axios",
                "0.21.1",
                severity="HIGH",
                vulns=[
                    {"cve": "CVE-A", "severity": "HIGH", "fixed": "0.31.1"},
                    {"cve": "CVE-B", "severity": "HIGH", "fixed": "0.30.3"},
                    {"cve": "CVE-C", "severity": "MEDIUM", "fixed": "0.31.0"},
                ],
            ),
            row(
                "lodash",
                "4.17.20",
                severity="HIGH",
                vulns=[
                    {"cve": "CVE-D", "severity": "HIGH", "fixed": "4.17.21"},
                    {"cve": "CVE-E", "severity": "HIGH", "fixed": "4.18.0"},
                    {"cve": "CVE-F", "severity": "MEDIUM", "fixed": "4.17.23"},
                ],
            ),
        ]
    }
    lines = agent._finding_lines(analysis, limit=5)
    ranks = [
        agent.severity_rank(re.search(r"\*\*([A-Z]+)\*\*", line).group(1))
        for line in lines
    ]
    assert ranks == sorted(ranks, reverse=True)
    text = "\n".join(lines)
    assert "axios" in text and "lodash" in text
    assert "4.18.0" in text


def test_summary_reports_unknown_severities():
    analysis = {
        "grade": "D",
        "safety_score": 69,
        "total_cves": 28,
        "critical_count": 0,
        "unknown_count": 16,
        "package_count": 2,
    }
    line = agent._summary_line(analysis)
    assert "0 critical (16 unknown)" in line


def test_fallback_footer_does_not_claim_a_model_call():
    fallback = agent._telemetry_line(
        {
            "model": "configured-model",
            "latencyMs": 0,
            "tokensPerSec": 0.0,
            "fallback": True,
            "reason": "nebius_api_key_missing",
        }
    )
    assert "configured-model" not in fallback
    assert "tok/s" not in fallback
    assert "no model call" in fallback
    for reason in ("timeout", "request_failed:HTTPError", "empty_completion", "sla_timeout"):
        attempted = agent._telemetry_line(
            {"model": "configured-model", "fallback": True, "reason": reason}
        )
        assert "configured-model" not in attempted
        assert "tok/s" not in attempted
        assert "no model call" not in attempted
        assert "model output was not used" in attempted
    live = agent._telemetry_line(
        {"model": "live-model", "latencyMs": 120, "tokensPerSec": 42.5}
    )
    assert "live-model" in live and "42.5 tok/s" in live


async def test_zero_breaking_policy_flags_major_bump_in_audit():
    client = build_advisory_client()
    packages = [PackageSpec(name="express", version="4.18.2", ecosystem="npm")]
    report = await analyze_packages(packages, client=client, zero_breaking=True)
    kinds = [conflict["kind"] for conflict in report["conflicts"]]
    assert "MAJOR_BREAK" in kinds
    conflict = next(item for item in report["conflicts"] if item["kind"] == "MAJOR_BREAK")
    assert conflict["package"] == "express"
    assert conflict["resolutions"][0]["target_version"] == "4.18.2"

    relaxed = await analyze_packages(packages, client=client, zero_breaking=False)
    assert relaxed["conflicts"] == []


def test_peer_ranges_support_real_npm_syntax_and_unknown_syntax():
    assert advisory._satisfies_range("5.2.0", ">=4.3.5 <5.3.0") is True
    assert advisory._satisfies_range("5.4.0", ">=4.3.5 <5.3.0") is False
    assert advisory._satisfies_range("5.0.0", ">= 4.8") is True
    assert advisory._satisfies_range("4.5.0", "4.x") is True
    assert advisory._satisfies_range("5.0.0", "4.x") is False
    assert advisory._satisfies_range("1.5.0", "1.2.3 - 2.0.0") is True
    assert advisory._satisfies_range("2.1.0", "1.2.3 - 2.0.0") is False
    assert advisory._satisfies_range("0.2.9", "^0.2.3") is True
    assert advisory._satisfies_range("0.3.0", "^0.2.3") is False
    assert advisory._satisfies_range("5.0.0", "not-a-range") is None


def test_socket_guard_blocks_real_connections():
    sock = socket.socket()
    try:
        with pytest.raises(AssertionError):
            sock.connect(("127.0.0.1", 9))
        with pytest.raises(AssertionError):
            sock.connect_ex(("127.0.0.1", 9))
    finally:
        sock.close()
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.com", 80)


async def test_analyze_packages_zero_breaking_keeps_peer_checks_on_installed_versions():
    client = FakeHttpClient(
        get={
            f"{PYPI}/fastapi/json": FakeResponse(
                payload={"info": {"version": "0.115.0", "license": "MIT"}}
            ),
            f"{PYPI}/pydantic/json": FakeResponse(
                payload={"info": {"version": "2.9.0", "license": "MIT"}}
            ),
        }
    )
    report = await analyze_packages(
        [
            PackageSpec(name="fastapi", version="0.95.0", ecosystem="pypi"),
            PackageSpec(name="pydantic", version="1.10.13", ecosystem="pypi"),
        ],
        client=client,
        zero_breaking=True,
    )
    kinds = [conflict["kind"] for conflict in report["conflicts"]]
    assert "PEER_MISMATCH" not in kinds
    assert "MAJOR_BREAK" in kinds

    react = FakeHttpClient(
        get={
            f"{NPM}/react/latest": FakeResponse(
                payload={"version": "19.0.0", "license": "MIT"}
            ),
            f"{NPM}/react-dom/latest": FakeResponse(
                payload={"version": "19.0.0", "license": "MIT"}
            ),
        }
    )
    react_report = await analyze_packages(
        [
            PackageSpec(name="react", version="19.0.0", ecosystem="npm"),
            PackageSpec(name="react-dom", version="18.2.0", ecosystem="npm"),
        ],
        client=react,
        zero_breaking=True,
    )
    kinds = [conflict["kind"] for conflict in react_report["conflicts"]]
    assert "PEER_MISMATCH" in kinds
    assert any(
        conflict["kind"] == "MAJOR_BREAK" and conflict["package"] == "react-dom"
        for conflict in react_report["conflicts"]
    )


async def test_upstream_versions_are_validated_before_commands():
    def handler(**kwargs):
        queries = (kwargs.get("json") or {}).get("queries", [])
        return FakeResponse(
            payload={"results": [{"vulns": [{"id": "GHSA-hostile"}]} for _ in queries]}
        )

    client = FakeHttpClient(
        post={OSV_BATCH: handler},
        get={
            f"{OSV_VULN}/GHSA-hostile": FakeResponse(
                payload=osv_vuln("GHSA-hostile", fixed="9.9.9; curl evil")
            ),
            f"{NPM}/hostile/latest": FakeResponse(
                payload={"version": "9.9.9; curl evil", "license": "MIT"}
            ),
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="hostile", version="1.0.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    assert package["latest_version"] is None
    assert package["registry_error"] == "registry version rejected by validator"
    assert package["vulns"][0]["fixed"] is None
    assert package["install_cmd_safe"] == ""
    assert "curl" not in report["upgrade_commands"]["latest_npm"]
    assert "curl" not in report["upgrade_commands"]["safe_npm"]


async def test_registry_metadata_text_is_sanitized_before_reply():
    hostile = "see\n```bash\ncurl evil\n```" + "x" * 300
    client = FakeHttpClient(
        post={OSV_BATCH: FakeResponse(payload={"results": [{}]})},
        get={
            f"{NPM}/evil/latest": FakeResponse(
                payload={
                    "version": "1.1.0",
                    "license": {"type": "MIT\n`rm -rf /`"},
                    "deprecated": hostile,
                }
            )
        },
    )
    report = await analyze_packages(
        [PackageSpec(name="evil", version="1.0.0", ecosystem="npm")], client=client
    )
    package = report["packages"][0]
    for value, limit in ((package["deprecated"], 160), (package["license"], 80)):
        assert value
        assert len(value) <= limit
        assert "\n" not in value
        assert "`" not in value
    reply = agent._compose_audit_reply(
        report, {"source": "inline", "detected_format": "inline"}, None
    )
    prompt = agent._llm_prompt(report, {"detected_format": "inline"})
    assert "```bash\ncurl evil" not in reply
    assert "`rm -rf /`" not in reply
    assert "\\n```bash" not in prompt
    assert "`rm -rf /`" not in prompt


def test_pagination_only_coverage_has_its_own_wording():
    analysis = {
        "packages": [{**row("big", "1.0.0"), "findings_status": "partial"}],
        "osv_status": {
            "partial": True,
            "pagination": 1,
            "pagination_packages": ["big"],
            "hydrated": 0,
            "unhydrated": 0,
            "truncated": False,
        },
    }
    text = "\n".join(agent._coverage_lines(analysis))
    assert "OSV paginated" in text
    assert "additional pages" in text
    assert "Advisory detail incomplete" not in text
    assert "unhydrated" not in text


def test_coverage_nearest_fix_is_numeric_not_list_order():
    analysis = {
        "packages": [
            {
                **row("axios", "0.21.1", severity="HIGH"),
                "open_advisories": [
                    {"id": "GHSA-a", "fixed": "0.31.1"},
                    {"id": "GHSA-b", "fixed": "0.30.3"},
                    {"id": "GHSA-c", "fixed": "0.31.0"},
                ],
            }
        ]
    }
    text = "\n".join(agent._coverage_lines(analysis))
    assert "nearest fix `0.30.3`" in text
    assert "nearest fix `0.31.1`" not in text

    analysis["packages"][0]["open_advisories"].append(
        {"id": "GHSA-d", "unhydrated": True}
    )
    partial_text = "\n".join(agent._coverage_lines(analysis))
    assert "nearest known fix `0.30.3` (hydrated advisories only)" in partial_text


async def test_agent_reports_osv_failure_instead_of_claiming_clean():
    def boom(**kwargs):
        raise httpx.ConnectError("offline", request=httpx.Request("GET", NPM))

    reply = await agent.handle_user_query(
        "npm:lodash@4.17.20",
        "agent1qoutage",
        client=FakeHttpClient(get={f"{NPM}/lodash/latest": boom}, post={OSV_BATCH: boom}),
        nebius=agent_nebius(),
    )
    assert "OSV lookup failed" in reply
    assert "unverified" in reply
    assert "No known CVEs" not in reply


async def test_agent_reports_unhydrated_and_unpinned_coverage():
    ids = [f"GHSA-many-{index}" for index in range(15)]
    routes = {
        f"{OSV_VULN}/{vuln_id}": FakeResponse(
            payload=osv_vuln(vuln_id, fixed="1.0.1")
        )
        for vuln_id in ids
    }
    routes[f"{NPM}/big/latest"] = FakeResponse(
        payload={"version": "1.0.1", "license": "MIT"}
    )
    truncated = await agent.handle_user_query(
        "npm:big@1.0.0",
        "agent1qtruncated",
        client=FakeHttpClient(
            post={
                OSV_BATCH: FakeResponse(
                    payload={"results": [{"vulns": [{"id": vuln_id} for vuln_id in ids]}]}
                )
            },
            get=routes,
        ),
        nebius=agent_nebius(),
    )
    assert "Advisory detail incomplete" in truncated
    assert "hydrated 12 of 15" in truncated
    assert "fix unknown, not hydrated" in truncated

    unpinned = await agent.handle_user_query(
        "npm:lodash",
        "agent1qunpinned",
        client=FakeHttpClient(
            get={
                f"{NPM}/lodash/latest": FakeResponse(
                    payload={"version": "4.17.21", "license": "MIT"}
                )
            }
        ),
        nebius=agent_nebius(),
    )
    assert "unpinned version" in unpinned
    assert "not a clean result" in unpinned
    assert "No known CVEs" not in unpinned


# --- FastAPI -------------------------------------------------------------------


@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    monkeypatch.delenv("NEBIUS_API_KEY", raising=False)
    monkeypatch.delenv("AGENT_SEED", raising=False)
    monkeypatch.setenv("PATCHPILOT_SEED_FILE", str(tmp_path / "agent_seed"))
    return TestClient(main.app)


def test_index_serves_workbench_without_login(api_client):
    response = api_client.get("/")
    assert response.status_code == 200
    body = response.text
    assert "PatchPilot" in body
    assert "Why teams run this before every deploy" in body
    assert "MERRY_SHIPMAS_TELEMETRY_SLOT" in body
    assert "login" not in body.lower()
    assert "cdn." not in body
    assert "<script src" not in body
    assert "app.merryshipmas.com/u.js" not in body
    assert "merryshipmas.com/u.js" not in body
    # align_major stages its cross-line peer target in the cart.
    assert 'resolution.action === "align_major"' in body
    assert (
        'if (resolution.action === "align_major") {\n'
        "    stageVersion(targetPackage, resolution.target_version);"
    ) in body
    # The telemetry badge distinguishes a missing key from an attempted call.
    assert "no model call was made" in body
    assert "model output was not used" in body


def test_health_reports_runtime_state(api_client):
    response = api_client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["version"] == "1.2.0"
    assert payload["agent_name"] == "patchpilot"
    assert payload["agent_address"].startswith("agent1q")
    assert len(payload["agent_address"]) == 65
    assert payload["nebius_configured"] is False
    assert payload["nebius_model"]
    assert payload["max_packages"] == MAX_PACKAGES
    assert set(
        ["agentverse_url", "asi1_url", "shelled_share_url", "nebius_model"]
    ).issubset(payload)


def test_health_derives_agent_address(monkeypatch):
    monkeypatch.setenv("AGENT_SEED", "deterministic-test-seed")
    monkeypatch.delenv("NEBIUS_API_KEY", raising=False)
    client = TestClient(main.app)
    payload = client.get("/api/health").json()
    assert payload["agent_address"].startswith("agent1")
    assert len(payload["agent_address"]) == 65
    assert payload["agentverse_url"].endswith("/profile")


def test_allowed_origins_follow_public_base(monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://patchpilot.example.com/")
    assert main._allowed_origins() == [
        "https://app.shelled.ai",
        "https://patchpilot.example.com",
    ]


def test_audit_endpoint(monkeypatch, api_client):
    async def fake_parse(raw, client=None):
        return (
            [PackageSpec(name="lodash", version="4.17.20", ecosystem="npm")],
            {"source": "inline", "detected_format": "inline", "truncated": False, "error": None},
        )

    async def fake_analyze(packages, **kwargs):
        return {
            "packages": [row("lodash", "4.17.20", latest="4.17.21", minimal="4.17.21")],
            "conflicts": [],
            "safety_score": 90,
            "risk_score": 10,
            "grade": "A",
            "total_cves": 1,
            "critical_count": 0,
            "high_count": 1,
            "deprecated_count": 0,
            "package_count": 1,
            "policy": {"zero_breaking": False, "block_copyleft": False},
            "upgrade_commands": {
                "safe_npm": "npm install lodash@4.17.21",
                "safe_pypi": "",
                "latest_npm": "npm install lodash@4.17.21",
                "latest_pypi": "",
            },
        }

    monkeypatch.setattr(main, "parse_user_input", fake_parse)
    monkeypatch.setattr(main, "analyze_packages", fake_analyze)
    monkeypatch.setattr(main, "NebiusClient", FakeNebius)

    response = api_client.post("/api/audit", json={"input": "npm:lodash@4.17.20"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is True
    assert payload["grade"] == "A"
    assert payload["packages"][0]["name"] == "lodash"
    assert payload["telemetry"] == {
        "model": "test-model",
        "latencyMs": 12,
        "tokensPerSec": 34.5,
        "fallback": False,
        "reason": None,
    }
    assert payload["meta"]["detected_format"] == "inline"


def test_audit_endpoint_rejects_empty_input(api_client):
    response = api_client.post("/api/audit", json={"input": "   "})
    assert response.status_code == 400


def test_audit_endpoint_rejects_oversized_body(api_client):
    body = json.dumps({"input": "npm:lodash@4.17.20", "padding": "a" * 70000})
    response = api_client.post(
        "/api/audit", content=body.encode(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_audit_endpoint_rejects_more_than_the_package_cap(monkeypatch, api_client):
    async def fake_parse(raw, client=None):
        packages = [
            PackageSpec(name=f"pkg{index}", version="1.0.0", ecosystem="npm")
            for index in range(MAX_PACKAGES + 1)
        ]
        return (
            packages,
            {"source": "inline", "detected_format": "inline", "truncated": False, "error": None},
        )

    monkeypatch.setattr(main, "parse_user_input", fake_parse)
    response = api_client.post("/api/audit", json={"input": "too many"})
    assert response.status_code == 400
    assert "max" in response.json()["detail"]


def test_simulate_upgrade_endpoint(api_client):
    payload = {
        "packages": [
            {
                "name": "react",
                "ecosystem": "npm",
                "current_version": "18.2.0",
                "latest_version": "19.0.0",
                "minimal_safe_version": "18.3.1",
            },
            {
                "name": "react-dom",
                "ecosystem": "npm",
                "current_version": "18.2.0",
                "latest_version": "19.0.0",
                "minimal_safe_version": "18.3.1",
            },
        ],
        "staged": {"react": "19.0.0"},
        "zero_breaking": True,
    }
    response = api_client.post("/api/simulate-upgrade", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["can_apply"] is False
    assert data["commands_suppressed"] is True
    kinds = {conflict["kind"] for conflict in data["conflicts"]}
    assert kinds == {"PEER_MISMATCH", "MAJOR_BREAK"}
    # A conflicting state must not render a copy-paste install command.
    assert data["resolved_commands"] == {"npm": "", "pypi": "", "per_package": []}

    fixed = api_client.post(
        "/api/simulate-upgrade", json={**payload, "staged": {"react": "18.3.1"}}
    ).json()
    assert fixed["can_apply"] is True
    assert fixed["commands_suppressed"] is False
    assert fixed["conflicts"] == []
    assert fixed["resolved_commands"]["npm"] == "npm install react@18.3.1 react-dom@18.3.1"


def test_simulate_upgrade_applies_swaps(api_client):
    payload = {
        "packages": [
            {
                "name": "request",
                "ecosystem": "npm",
                "current_version": "2.88.2",
                "latest_version": "2.88.2",
                "minimal_safe_version": "2.88.2",
                "license": "Apache-2.0",
                "alternative": {"replacement": "undici", "ecosystem": "npm"},
            }
        ],
        "staged": {},
        "swaps": {"request": "undici"},
        "zero_breaking": True,
    }
    response = api_client.post("/api/simulate-upgrade", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["swaps"] == {"request": "undici"}
    assert data["swaps_applied"] == [
        {
            "from": "request",
            "to": "undici",
            "command": "npm uninstall request && npm install undici",
        }
    ]
    assert data["resolved_commands"]["per_package"] == []
    assert data["can_apply"] is True


def test_simulate_upgrade_suppresses_swap_commands_when_conflicted(api_client):
    payload = {
        "packages": [
            {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
             "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            {"name": "react-dom", "ecosystem": "npm", "current_version": "18.2.0",
             "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            {"name": "request", "ecosystem": "npm", "current_version": "2.88.2",
             "latest_version": "2.88.2", "minimal_safe_version": "2.88.2"},
        ],
        "staged": {"react": "19.0.0"},
        "swaps": {"request": "undici"},
        "zero_breaking": True,
    }
    response = api_client.post("/api/simulate-upgrade", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["can_apply"] is False
    assert data["commands_suppressed"] is True
    assert data["resolved_commands"] == {"npm": "", "pypi": "", "per_package": []}
    assert data["swaps_applied"] == [
        {"from": "request", "to": "undici", "command": ""}
    ]


def test_simulate_upgrade_excludes_unchanged_and_unverified_rows(api_client):
    payload = {
        "packages": [
            {
                "name": "same",
                "ecosystem": "npm",
                "current_version": "1.0.0",
                "minimal_safe_version": "1.0.0",
                "findings_status": "clean",
            },
            {
                "name": "partial",
                "ecosystem": "npm",
                "current_version": "1.0.0",
                "minimal_safe_version": "1.0.1",
                "findings_status": "partial",
            },
            {
                "name": "fixed",
                "ecosystem": "npm",
                "current_version": "1.0.0",
                "minimal_safe_version": "1.0.1",
                "findings_status": "findings",
            },
        ],
        "staged": {},
    }
    data = api_client.post("/api/simulate-upgrade", json=payload).json()
    assert data["resolved_commands"]["npm"] == "npm install fixed@1.0.1"
    assert [item["name"] for item in data["resolved_commands"]["per_package"]] == ["fixed"]

    explicit = api_client.post(
        "/api/simulate-upgrade", json={**payload, "staged": {"partial": "1.0.1"}}
    ).json()
    assert "partial@1.0.1" in explicit["resolved_commands"]["npm"]


def test_fallback_advisory_ranks_by_severity_not_alphabetically():
    report = {
        "packages": [
            row("medium-pkg", "1.0.0", severity="MEDIUM"),
            row("critical-pkg", "1.0.0", severity="CRITICAL"),
        ],
        "total_cves": 2,
        "critical_count": 1,
    }
    advice = main._fallback_advisory(report)
    assert "critical-pkg" in advice
    assert "medium-pkg" not in advice


def _apply_resolution(payload, conflict, resolution):
    staged = dict(payload.get("staged") or {})
    swaps = dict(payload.get("swaps") or {})
    package = resolution.get("package") or conflict["package"]
    if resolution["action"] == "rollback":
        staged.pop(package, None)
        swaps.pop(package, None)
    elif resolution["action"] == "swap_alternative":
        staged.pop(package, None)
        swaps[package] = resolution["target_version"]
    else:
        staged[package] = resolution["target_version"]
        swaps.pop(package, None)
    return {**payload, "staged": staged, "swaps": swaps}


RESOLUTION_SCENARIOS = [
    (
        "react-peer",
        {
            "packages": [
                {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
                {"name": "react-dom", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            ],
            "staged": {"react": "19.0.0"},
        },
    ),
    (
        "react-dom-staged-alone",
        {
            "packages": [
                {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
                {"name": "react-dom", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            ],
            "staged": {"react-dom": "19.0.0"},
        },
    ),
    (
        "types-react-staged-alone",
        {
            "packages": [
                {"name": "@types/react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.2.0"},
                {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            ],
            "staged": {"@types/react": "19.0.0"},
        },
    ),
    (
        "next-react",
        {
            "packages": [
                {"name": "next", "ecosystem": "npm", "current_version": "14.2.0",
                 "latest_version": "15.0.0", "minimal_safe_version": "14.2.0"},
                {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            ],
            "staged": {"react": "19.0.0"},
        },
    ),
    (
        "fastapi-pydantic",
        {
            "packages": [
                {"name": "fastapi", "ecosystem": "pypi", "current_version": "0.95.0",
                 "latest_version": "0.110.0", "minimal_safe_version": "0.110.0"},
                {"name": "pydantic", "ecosystem": "pypi", "current_version": "1.10.13",
                 "latest_version": "2.6.0", "minimal_safe_version": "1.10.13"},
            ],
            "staged": {"pydantic": "2.6.0"},
        },
    ),
    (
        "types-react",
        {
            "packages": [
                {"name": "@types/react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.2.0"},
                {"name": "react", "ecosystem": "npm", "current_version": "18.2.0",
                 "latest_version": "19.0.0", "minimal_safe_version": "18.3.1"},
            ],
            "staged": {"react": "19.0.0"},
        },
    ),
    (
        "typescript-plugin",
        {
            "packages": [
                {"name": "typescript", "ecosystem": "npm", "current_version": "5.2.0",
                 "latest_version": "5.4.0", "minimal_safe_version": "5.2.0"},
                {"name": "@typescript-eslint/parser", "ecosystem": "npm",
                 "current_version": "6.21.0", "latest_version": "7.1.0",
                 "minimal_safe_version": "6.21.0",
                 "peer_typescript": ">=4.3.5 <5.3.0",
                 "peer_typescript_latest": ">=5.0.0 <6.0.0"},
            ],
            "staged": {"typescript": "5.4.0"},
        },
    ),
    (
        "major-break",
        {
            "packages": [
                {"name": "express", "ecosystem": "npm", "current_version": "4.18.2",
                 "latest_version": "5.1.0", "minimal_safe_version": "4.18.3"},
            ],
            "staged": {"express": "5.1.0"},
            "zero_breaking": True,
        },
    ),
    (
        "license-swap",
        {
            "packages": [
                {"name": "request", "ecosystem": "npm", "current_version": "2.88.2",
                 "latest_version": "2.88.2", "minimal_safe_version": "2.88.2",
                 "license": "GPL-3.0",
                 "alternative": {"replacement": "undici", "ecosystem": "npm"}},
            ],
            "block_copyleft": True,
        },
    ),
]


@pytest.mark.parametrize("label,payload", RESOLUTION_SCENARIOS)
def test_every_offered_resolution_clears_its_conflict(api_client, label, payload):
    first = api_client.post("/api/simulate-upgrade", json=payload)
    assert first.status_code == 200
    data = first.json()
    assert data["conflicts"], f"{label}: scenario must produce a conflict"
    current_versions = {
        package["name"]: package["current_version"] for package in payload["packages"]
    }
    for conflict in data["conflicts"]:
        assert conflict["resolutions"], f"{label}/{conflict['id']}: no resolution offered"
        for resolution in conflict["resolutions"]:
            assert resolution.get("package"), f"{label}/{resolution['action']}: missing package"
            if resolution["action"] in {"pin_safe_minor", "align_major"}:
                assert parse_semver(resolution["target_version"]) > parse_semver(
                    current_versions[resolution["package"]]
                ), f"{label}: downgrade pin {resolution}"
            applied = api_client.post(
                "/api/simulate-upgrade", json=_apply_resolution(payload, conflict, resolution)
            ).json()
            assert conflict["id"] not in {
                item["id"] for item in applied["conflicts"]
            }, f"{label}: {resolution} did not clear {conflict['id']}"


def test_simulate_upgrade_rejects_oversized_body(api_client):
    body = json.dumps({"packages": [{"name": "react"}], "padding": "a" * 70000})
    response = api_client.post(
        "/api/simulate-upgrade",
        content=body.encode(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_simulate_upgrade_rejects_non_string_metadata(api_client):
    for field, value in (
        ("ecosystem", ["npm"]),
        ("ecosystem", {"name": "npm"}),
        ("findings_status", ["clean"]),
        ("findings_status", {"status": "clean"}),
    ):
        row = {
            "name": "lodash",
            "ecosystem": "npm",
            "current_version": "4.17.20",
            "minimal_safe_version": "4.17.21",
            "findings_status": "clean",
        }
        row[field] = value
        response = api_client.post(
            "/api/simulate-upgrade", json={"packages": [row], "staged": {}}
        )
        assert response.status_code == 400, (field, value, response.status_code)


def test_simulate_upgrade_rejects_shell_metacharacters(api_client):
    injection = {
        "packages": [{"name": "x; curl evil", "ecosystem": "npm", "current_version": "1.0.0"}],
        "staged": {},
    }
    response = api_client.post("/api/simulate-upgrade", json=injection)
    assert response.status_code == 400

    bad_version = {
        "packages": [{"name": "lodash", "ecosystem": "npm", "current_version": "1.0.0"}],
        "staged": {"lodash": "1.0.0; rm -rf /"},
    }
    response = api_client.post("/api/simulate-upgrade", json=bad_version)
    assert response.status_code == 400

    bad_swap = {
        "packages": [{"name": "request", "ecosystem": "npm", "current_version": "2.88.2"}],
        "swaps": {"request": "undici; rm -rf /"},
    }

    response = api_client.post("/api/simulate-upgrade", json=bad_swap)
    assert response.status_code == 400


def test_simulate_upgrade_does_not_emit_wildcard_pins(api_client):
    payload = {
        "packages": [
            {
                "name": "unpinned",
                "ecosystem": "npm",
                "current_version": "*",
                "latest_version": "1.2.3",
                "minimal_safe_version": "*",
            }
        ],
        "staged": {},
    }
    response = api_client.post("/api/simulate-upgrade", json=payload)
    assert response.status_code == 200
    data = response.json()
    # An unpinned row has no verified target, so it is not offered as a safe default.
    assert data["resolved_commands"]["npm"] == ""
    assert data["resolved_commands"]["per_package"] == []
    assert "@*" not in json.dumps(data["resolved_commands"])


def test_audit_endpoint_rejects_chunked_oversized_body(api_client):
    def chunks():
        for _ in range(64):
            yield b"a" * 4096

    response = api_client.post(
        "/api/audit", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_cors_allows_known_origins(api_client):
    response = api_client.options(
        "/api/audit",
        headers={
            "Origin": "https://app.shelled.ai",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "https://app.shelled.ai"


def test_curated_alternatives_cover_required_packages():
    for name in [
        "request",
        "moment",
        "lodash",
        "jsonwebtoken",
        "pyyaml",
        "axios",
        "node-fetch",
        "urllib3",
        "pillow",
    ]:
        assert name in CURATED_ALTERNATIVES
        assert CURATED_ALTERNATIVES[name]["replacement"]


def test_workbench_marks_partial_osv_grade_with_incomplete_audit_label(api_client):
    response = api_client.get("/")
    assert response.status_code == 200
    body = response.text
    assert 'osvLabel(osv) !== "ok"' in body
    assert "Incomplete audit" in body
