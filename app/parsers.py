"""Input parsing for dependency manifests, inline text and GitHub repositories."""

from __future__ import annotations

import json
import re
from typing import Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, model_validator

MAX_PACKAGES = 20
MAX_FETCH_BYTES = 65536
FETCH_TIMEOUT = 4.0
GITHUB_RAW_BASE = "https://raw.githubusercontent.com"
GITHUB_BRANCHES = ("main", "master")
GITHUB_MANIFESTS = ("package.json", "requirements.txt")

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SAFE_NPM_NAME_RE = re.compile(
    r"^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$"
)
_SAFE_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SAFE_VERSION_RE = re.compile(r"^(?:\*|[0-9A-Za-z][0-9A-Za-z.+_~-]*)$")
_GITHUB_URL_RE = re.compile(r"https?://[^\s,;\"'<>)\]]+", re.IGNORECASE)
_VERSION_PREFIX_RE = re.compile(r"^\s*(?:\^|~=|~|>=|<=|==|!=|>|<|=)\s*")
_REQ_LINE_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<op>==|>=|<=|~=|!=|>|<|=)?\s*(?P<version>[0-9][0-9A-Za-z.*+\-]*)?\s*$"
)
_PACKAGE_TOKEN_RE = re.compile(
    r"(?P<name>@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z][A-Za-z0-9._-]*)"
    r"(?:(?:\s*(?P<op>@|==|>=|<=|~=|!=|>|<|=)\s*|\s+)"
    r"(?P<version>[0-9][0-9A-Za-z.*+\-]*))?"
)
_ECOSYSTEM_PREFIX_RE = re.compile(r"\b(?P<eco>npm|pypi|pip|python|node)\s*:\s*", re.IGNORECASE)

# Words that look like package names in prose but never are.
_STOP_WORDS = frozenset(
    {
        "audit", "check", "scan", "please", "packages", "package", "deps", "dependency",
        "dependencies", "for", "the", "and", "with", "my", "our", "this", "that", "all",
        "vulnerabilities", "vulnerability", "cves", "cve", "licenses", "license", "latest",
        "safe", "only", "help", "compare", "versus", "vs", "commands", "alternatives",
        "node", "python", "pypi", "npm", "project", "repo", "repository", "github", "com",
        "https", "http", "stack", "upgrade", "upgrades", "version", "versions", "on", "in",
        "of", "to", "is", "are", "be", "from", "list", "show", "me", "it", "its", "up",
    }
)

# Curated ecosystem hints so natural-language input resolves without a prefix.
_KNOWN_PACKAGES: dict[str, Literal["npm", "pypi"]] = {
    # npm
    "lodash": "npm", "lodash-es": "npm", "axios": "npm", "express": "npm", "react": "npm",
    "react-dom": "npm", "next": "npm", "moment": "npm", "request": "npm",
    "jsonwebtoken": "npm", "node-fetch": "npm", "typescript": "npm",
    "@types/react": "npm", "@types/node": "npm", "@typescript-eslint/parser": "npm",
    "@typescript-eslint/eslint-plugin": "npm", "@typescript-eslint/utils": "npm",
    "webpack": "npm", "jquery": "npm", "vue": "npm", "chalk": "npm", "debug": "npm",
    "minimist": "npm", "node-sass": "npm", "sass": "npm", "ejs": "npm", "handlebars": "npm",
    "serialize-javascript": "npm", "dot-prop": "npm", "tar": "npm", "ws": "npm",
    "socket.io": "npm", "mongoose": "npm", "pg": "npm", "mysql": "npm", "sequelize": "npm",
    "body-parser": "npm", "cors": "npm", "helmet": "npm", "dotenv": "npm",
    "core-js": "npm", "event-stream": "npm", "yargs-parser": "npm", "glob-parent": "npm",
    "ansi-regex": "npm", "set-value": "npm", "mixin-deep": "npm", "kind-of": "npm",
    "braces": "npm", "micromatch": "npm", "ua-parser-js": "npm", "nanoid": "npm",
    "json5": "npm", "loader-utils": "npm", "shell-quote": "npm", "tslib": "npm",
    "rxjs": "npm", "express-session": "npm", "passport": "npm", "bcrypt": "npm",
    "uuid": "npm", "validator": "npm", "marked": "npm", "undici": "npm", "form-data": "npm",
    "qs": "npm", "path-to-regexp": "npm", "semver": "npm", "tough-cookie": "npm",
    "follow-redirects": "npm", "nth-check": "npm", "postcss": "npm", "jose": "npm",
    "dayjs": "npm", "ofetch": "npm", "cross-env": "npm", "eslint": "npm", "vitest": "npm",
    # pypi
    "requests": "pypi", "flask": "pypi", "django": "pypi", "fastapi": "pypi",
    "pydantic": "pypi", "pyyaml": "pypi", "urllib3": "pypi", "pillow": "pypi",
    "numpy": "pypi", "pandas": "pypi", "cryptography": "pypi", "jinja2": "pypi",
    "werkzeug": "pypi", "setuptools": "pypi", "certifi": "pypi", "idna": "pypi",
    "boto3": "pypi", "sqlalchemy": "pypi", "aiohttp": "pypi", "starlette": "pypi",
    "uvicorn": "pypi", "httpx": "pypi", "openai": "pypi", "paramiko": "pypi",
    "pycrypto": "pypi", "pyopenssl": "pypi", "lxml": "pypi", "tornado": "pypi",
    "celery": "pypi", "redis": "pypi", "pyjwt": "pypi", "python-dateutil": "pypi",
    "six": "pypi", "ipython": "pypi", "scipy": "pypi", "matplotlib": "pypi",
    "scikit-learn": "pypi", "djangorestframework": "pypi", "gunicorn": "pypi",
    "click": "pypi", "markupsafe": "pypi", "pygments": "pypi", "ansible": "pypi",
    "twisted": "pypi", "bleach": "pypi", "mistune": "pypi", "psycopg2": "pypi",
    "pymongo": "pypi", "pip": "pypi", "pyvips": "pypi", "ruamel.yaml": "pypi",
}


def is_safe_package_name(name: str, ecosystem: str) -> bool:
    """Reject names that are not a single npm/PyPI package token.

    Package names reach shell commands, so this is the boundary that keeps a hostile
    manifest key such as ``x; curl evil`` out of ``npm install`` / ``pip install``.
    """
    if not isinstance(name, str) or not name or len(name) > 214:
        return False
    pattern = _SAFE_PYPI_NAME_RE if ecosystem == "pypi" else _SAFE_NPM_NAME_RE
    return bool(pattern.fullmatch(name))


def is_safe_version(version: str) -> bool:
    """Accept only a plain version or ``*``; no spaces, quotes, or shell operators."""
    if not isinstance(version, str) or not version or len(version) > 128:
        return False
    return bool(_SAFE_VERSION_RE.fullmatch(version))


class PackageSpec(BaseModel):
    """One dependency mention, normalised for registry and OSV lookups."""

    name: str
    version: str
    ecosystem: Literal["npm", "pypi"]
    raw_spec: str = ""

    @model_validator(mode="after")
    def _validate_tokens(self) -> "PackageSpec":
        if not is_safe_package_name(self.name, self.ecosystem):
            raise ValueError("unsafe package name")
        if not is_safe_version(self.version):
            raise ValueError("unsafe package version")
        return self


def clean_version(spec: str) -> str:
    """Strip range operators from a version spec.

    Returns ``"*"`` for empty input or wildcards, otherwise a normalised version.
    Ranges are reduced to their first clause (``">=1.2.3 <2.0.0"`` -> ``"1.2.3"``).
    """
    if spec is None:
        return "*"
    value = str(spec).strip()
    if not value:
        return "*"
    previous = None
    while previous != value:
        previous = value
        value = _VERSION_PREFIX_RE.sub("", value).strip()
    if "||" in value:
        value = value.split("||", 1)[0].strip()
    # Path/URL/git specs are not comparable versions.
    if any(token in value for token in ("://", "git+", "file:", "link:", "workspace:")):
        return "*"
    for separator in (" ", ","):
        if separator in value:
            value = value.split(separator, 1)[0].strip()
    if value.startswith("."):
        value = value.lstrip(".")
    normalized = value.strip()
    if not normalized or normalized in {"*", "x", "X", "latest", "any", "-"}:
        return "*"
    # A tag such as ``next``/``beta``/``canary`` is not a comparable version. Treat it
    # as unpinned so OSV is not queried with a tag and the row cannot look CLEAN.
    if not normalized[0].isdigit():
        return "*"
    # Trailing wildcards resolve to zero so the version stays queryable.
    normalized = re.sub(r"(?:\.(?:\*|x|X))+$", ".0", normalized)
    return normalized


def _cap(specs: list[PackageSpec]) -> list[PackageSpec]:
    return specs[:MAX_PACKAGES]


def parse_package_json(text: str) -> list[PackageSpec]:
    """Parse ``dependencies`` and ``devDependencies`` blocks of a package.json."""
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return []
    if not isinstance(payload, dict):
        return []
    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        block = payload.get(section)
        if not isinstance(block, dict):
            continue
        for name, raw_value in block.items():
            if len(specs) >= MAX_PACKAGES:
                return specs
            if not isinstance(name, str):
                continue
            package_name = name.strip()
            if not package_name or package_name in seen:
                continue
            if not is_safe_package_name(package_name, "npm"):
                continue
            seen.add(package_name)
            raw_spec = raw_value if isinstance(raw_value, str) else ""
            version = clean_version(raw_spec)
            if not is_safe_version(version):
                version = "*"
            specs.append(
                PackageSpec(
                    name=package_name,
                    version=version,
                    ecosystem="npm",
                    raw_spec=raw_spec,
                )
            )
    return _cap(specs)


def _requirements_lines(text: str) -> list[str]:
    """Join pip line continuations, then return each logical line."""
    lines: list[str] = []
    pending = ""
    for raw_line in str(text).splitlines():
        stripped = raw_line.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1].strip() + " "
            continue
        lines.append(pending + stripped)
        pending = ""
    if pending.strip():
        lines.append(pending)
    return lines


def _normalize_requirement_line(raw_line: str) -> str:
    """Strip comments, environment markers and comma clauses like pip does."""
    line = str(raw_line).split("#", 1)[0].strip()
    line = line.split(";", 1)[0].strip()
    return line.split(",", 1)[0].strip()


def parse_requirements_txt(text: str) -> list[PackageSpec]:
    """Parse pip requirements lines, skipping comments, options and includes."""
    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for raw_line in _requirements_lines(text):
        if len(specs) >= MAX_PACKAGES:
            break
        line = _normalize_requirement_line(raw_line)
        if not line:
            continue
        if line.startswith(("-", "--")) or "://" in line or line.startswith(("git+", "file:")):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        if name.lower() in _STOP_WORDS:
            continue
        if not is_safe_package_name(name, "pypi"):
            continue
        if name in seen:
            continue
        seen.add(name)
        version_source = match.group("version") or ""
        version = clean_version(version_source)
        if not is_safe_version(version):
            version = "*"
        specs.append(
            PackageSpec(
                name=name,
                version=version,
                ecosystem="pypi",
                raw_spec=line,
            )
        )
    return _cap(specs)


def _split_segments(text: str) -> list[str]:
    normalized = re.sub(r"\band\b", ",", text, flags=re.IGNORECASE)
    normalized = re.sub(r"[\n;]+", ",", normalized)
    return [segment.strip() for segment in normalized.split(",") if segment.strip()]


def _infer_ecosystem(name: str, operator: str | None, prefix: Literal["npm", "pypi"] | None) -> Literal["npm", "pypi"]:
    # `==` / `~=` are unambiguous pip pins, even inside an `npm:` list.
    if operator in {"==", "~="}:
        return "pypi"
    if prefix:
        return prefix
    if operator == "@":
        return "npm"
    known = _KNOWN_PACKAGES.get(name.lower())
    if known:
        return known
    return "npm"


def parse_inline_query(text: str) -> list[PackageSpec]:
    """Parse prefixed or natural-language dependency mentions."""
    if not text or not text.strip():
        return []
    specs: list[PackageSpec] = []
    seen: set[str] = set()
    active_prefix: Literal["npm", "pypi"] | None = None
    for segment in _split_segments(text):
        prefix_match = _ECOSYSTEM_PREFIX_RE.search(segment)
        if prefix_match:
            raw_prefix = prefix_match.group("eco").lower()
            active_prefix = "npm" if raw_prefix in {"npm", "node"} else "pypi"
            segment = segment[: prefix_match.start()] + " " + segment[prefix_match.end() :]
        for match in _PACKAGE_TOKEN_RE.finditer(segment):
            if len(specs) >= MAX_PACKAGES:
                return specs
            name = match.group("name").strip().rstrip(".")
            lowered = name.lower()
            if not name or lowered in _STOP_WORDS:
                continue
            operator = match.group("op")
            raw_version = match.group("version")
            ecosystem = _infer_ecosystem(name, operator, active_prefix)
            if raw_version is None and lowered not in _KNOWN_PACKAGES:
                # Prose word, not a dependency mention.
                continue
            if not is_safe_package_name(name, ecosystem):
                continue
            if name in seen:
                continue
            seen.add(name)
            raw_spec = f"{name}{operator or ' '}{raw_version or ''}"
            version = clean_version(raw_version or "*")
            if not is_safe_version(version):
                version = "*"
            specs.append(
                PackageSpec(
                    name=name,
                    version=version,
                    ecosystem=ecosystem,
                    raw_spec=raw_spec,
                )
            )
    return _cap(specs)


def parse_github_repo_url(url: str) -> tuple[str, str] | None:
    """Validate ``https://github.com/<owner>/<repo>`` and return ``(owner, repo)``.

    Rejects non-GitHub hosts, query strings, fragments, credentials, ports and any
    ``..`` path traversal so the value can never be used for SSRF.
    """
    if not isinstance(url, str):
        return None
    candidate = url.strip()
    if not candidate:
        return None
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme != "https":
        return None
    # The bare host is intentional: no `www.` alias, no port, no userinfo.
    if parsed.netloc.lower() != "github.com":
        return None
    if parsed.query or parsed.fragment or parsed.username or parsed.password or parsed.port:
        return None
    segments = [segment for segment in parsed.path.split("/") if segment]
    if len(segments) != 2:
        return None
    owner, repo = segments
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    for value in (owner, repo):
        if not _SAFE_SEGMENT_RE.fullmatch(value):
            return None
        if ".." in value:
            return None
    return owner, repo


def _empty_metadata(source: str, detected_format: str, error: str | None) -> dict:
    return {
        "source": source,
        "detected_format": detected_format,
        "truncated": False,
        "error": error,
    }


async def _fetch_manifest_text(
    client: httpx.AsyncClient, url: str
) -> tuple[str | None, bool, str | None]:
    """Fetch at most ``MAX_FETCH_BYTES`` from a raw manifest URL, no redirects."""
    try:
        async with client.stream(
            "GET", url, follow_redirects=False, timeout=FETCH_TIMEOUT
        ) as response:
            if response.status_code != 200:
                return None, False, None
            buffer = bytearray()
            truncated = False
            async for chunk in response.aiter_bytes():
                if not chunk:
                    continue
                remaining = MAX_FETCH_BYTES - len(buffer)
                if remaining <= 0:
                    truncated = True
                    break
                buffer.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated = True
                    break
            return bytes(buffer).decode("utf-8", errors="replace"), truncated, None
    except httpx.TimeoutException:
        return None, False, "timeout fetching manifest"
    except httpx.HTTPError as exc:
        return None, False, f"network error fetching manifest ({type(exc).__name__})"
    except Exception as exc:  # pragma: no cover - defensive, fake clients raise odd types
        return None, False, f"unexpected fetch failure ({type(exc).__name__})"


async def _parse_github_repo(
    owner: str, repo: str, client: httpx.AsyncClient
) -> tuple[list[PackageSpec], dict]:
    metadata = _empty_metadata(f"https://github.com/{owner}/{repo}", "github", None)
    saw_manifest = False
    for branch in GITHUB_BRANCHES:
        for filename in GITHUB_MANIFESTS:
            url = f"{GITHUB_RAW_BASE}/{owner}/{repo}/{branch}/{filename}"
            text, truncated, error = await _fetch_manifest_text(client, url)
            if text is None:
                if error and metadata["error"] is None:
                    metadata["error"] = error
                continue
            saw_manifest = True
            metadata["source"] = url
            metadata["detected_format"] = filename
            metadata["truncated"] = truncated
            if truncated:
                metadata["error"] = "manifest exceeded 64KB and was truncated"
            specs = (
                parse_package_json(text)
                if filename == "package.json"
                else parse_requirements_txt(text)
            )
            if specs:
                return specs, metadata
            if truncated:
                return [], metadata
    if metadata["error"] is None:
        metadata["error"] = (
            "no packages parsed from the repository manifests"
            if saw_manifest
            else "no package.json or requirements.txt on main or master"
        )
    return [], metadata


def _requirements_like(text: str) -> bool:
    lines = [
        _normalize_requirement_line(line)
        for line in _requirements_lines(text)
        if line.strip() and not line.strip().startswith("#")
    ]
    lines = [line for line in lines if line]
    if not lines:
        return False
    if "@" in text or _ECOSYSTEM_PREFIX_RE.search(text):
        return False
    matched = 0
    for line in lines:
        if line.startswith(("-", "--")):
            matched += 1
            continue
        if _REQ_LINE_RE.match(line):
            matched += 1
    return matched == len(lines) and any(
        re.search(r"(==|>=|<=|~=|!=|>|<)", line) for line in lines
    )


async def parse_user_input(
    raw: str, client: httpx.AsyncClient | None = None
) -> tuple[list[PackageSpec], dict]:
    """Detect the input shape and return normalised packages plus metadata."""
    text = (raw or "").strip()
    metadata = _empty_metadata("inline", "inline", None)
    if not text:
        metadata.update(detected_format="empty", error="empty input")
        return [], metadata

    if text.lstrip().startswith("{"):
        specs = parse_package_json(text)
        if specs:
            metadata.update(source="inline", detected_format="package.json")
            return specs, metadata
        metadata.update(detected_format="package.json", error="could not parse package.json")
        return [], metadata

    if _requirements_like(text):
        specs = parse_requirements_txt(text)
        if specs:
            metadata.update(detected_format="requirements.txt")
            return specs, metadata

    url_tokens = [token.rstrip(".,;)") for token in _GITHUB_URL_RE.findall(text)]
    github_tokens = [token for token in url_tokens if "github.com" in token.lower()]
    if github_tokens or url_tokens:
        candidate = github_tokens[0] if github_tokens else url_tokens[0]
        repo = parse_github_repo_url(candidate) if github_tokens else None
        if repo is None:
            metadata.update(
                source=candidate,
                detected_format="url",
                error="unsupported or unsafe repository URL",
            )
            return [], metadata
        owns_client = client is None
        active_client = client
        try:
            if active_client is None:
                active_client = httpx.AsyncClient(follow_redirects=False, timeout=FETCH_TIMEOUT)
            return await _parse_github_repo(repo[0], repo[1], active_client)
        finally:
            if owns_client and active_client is not None:
                await active_client.aclose()

    specs = parse_inline_query(text)
    if specs:
        return specs, metadata
    metadata.update(detected_format="unknown", error="no dependencies detected in input")
    return [], metadata
