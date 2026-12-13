"""OSV.dev + registry lookups, risk scoring and the deterministic conflict engine."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import quote

import httpx

from app.parsers import (
    PackageSpec,
    clean_version,
    is_safe_package_name,
    is_safe_version,
)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
NPM_REGISTRY_URL = "https://registry.npmjs.org"
PYPI_REGISTRY_URL = "https://pypi.org/pypi"

OSV_BATCH_TIMEOUT = 4.0
OSV_DETAIL_TIMEOUT = 3.0
REGISTRY_TIMEOUT = 3.5
MAX_VULN_DETAILS = 12

SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "UNKNOWN": 2,
    "LOW": 1,
    "CLEAN": 0,
}
SEVERITY_LABELS = {
    5: "CRITICAL",
    4: "HIGH",
    3: "MEDIUM",
    2: "UNKNOWN",
    1: "LOW",
    0: "CLEAN",
}

CURATED_ALTERNATIVES: dict[str, dict] = {
    "request": {
        "replacement": "undici",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "Deprecated since 2020; undici is the maintained fetch/HTTP client.",
        "deprecated": True,
    },
    "moment": {
        "replacement": "dayjs",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "Moment is in maintenance mode; dayjs keeps the same API at a fraction of the size.",
        "deprecated": True,
    },
    "lodash": {
        "replacement": "lodash-es",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "Per-method ESM imports remove prototype-pollution surface from the monolithic build.",
        "deprecated": False,
    },
    "jsonwebtoken": {
        "replacement": "jose",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "jose is audited, ESM-native and avoids the legacy crypto fallbacks.",
        "deprecated": False,
    },
    "pyyaml": {
        "replacement": "ruamel.yaml",
        "ecosystem": "pypi",
        "license": "MIT",
        "reason": "ruamel.yaml keeps YAML 1.2 semantics and safe loading defaults.",
        "deprecated": False,
    },
    "axios": {
        "replacement": "ofetch",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "ofetch is fetch-based and avoids the axios adapter CVEs of the 0.x line.",
        "deprecated": False,
    },
    "node-fetch": {
        "replacement": "undici",
        "ecosystem": "npm",
        "license": "MIT",
        "reason": "Native fetch/undici removes a third-party HTTP stack from the tree.",
        "deprecated": False,
    },
    "urllib3": {
        "replacement": "httpx",
        "ecosystem": "pypi",
        "license": "BSD-3-Clause",
        "reason": "httpx offers a maintained HTTP/2-capable client with explicit timeouts.",
        "deprecated": False,
    },
    "pillow": {
        "replacement": "pyvips",
        "ecosystem": "pypi",
        "license": "MIT",
        "reason": "pyvips streams large images with far lower memory and fewer decoder CVEs.",
        "deprecated": False,
    },
}

_COPYLEFT_MARKERS = ("gpl", "mpl", "cddl", "epl")
_PERMISSIVE_MARKERS = (
    "mit", "apache", "bsd", "isc", "unlicense", "cc0", "0bsd", "zlib", "psf",
    "python software foundation", "boost", "wtfpl", "afl", "artistic",
)
_DEPRECATED_CLASSIFIER_MARKERS = ("7 - inactive", "deprecated")


def parse_semver(version: str) -> tuple[int, int, int]:
    """Extract a comparable ``(major, minor, patch)`` triple, defaulting to zeros."""
    if not version or version == "*":
        return (0, 0, 0)
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(version))
    if not match:
        return (0, 0, 0)
    parts = [int(group) if group is not None else 0 for group in match.groups()]
    return (parts[0], parts[1], parts[2])


def same_release_line(current: str, target: str) -> bool:
    """Whether ``target`` stays on the non-breaking release line of ``current``.

    SemVer treats the minor digit as breaking while the major is zero, so
    ``0.21.1 -> 0.21.9`` is a safe patch move while ``0.21.1 -> 0.31.0`` is a
    breaking move. Above zero the major digit is the boundary.
    """
    current_triple = parse_semver(current)
    target_triple = parse_semver(target)
    if current_triple[0] != target_triple[0]:
        return False
    if current_triple[0] == 0:
        return current_triple[1] == target_triple[1]
    return True


def is_breaking_upgrade(current: str, target: str) -> bool:
    """A strictly newer target that leaves the current release line."""
    return parse_semver(target) > parse_semver(current) and not same_release_line(
        current, target
    )


def _sanitize_registry_text(raw: object, limit: int) -> str | None:
    """Neutralise publisher-controlled text before it reaches markdown or an LLM."""
    if not isinstance(raw, str):
        return None
    text = raw.replace("`", "")
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = " ".join(text.split())
    if not text:
        return None
    return text[:limit]


def _normalize_license(raw: object) -> str | None:
    if isinstance(raw, dict):
        for key in ("type", "name", "license"):
            value = _sanitize_registry_text(raw.get(key), 80)
            if value:
                return value
        return None
    if isinstance(raw, str):
        value = _sanitize_registry_text(raw, 80)
        if not value or value.upper() in {"UNKNOWN", "NONE", "NOASSERTION"}:
            return None
        return value
    return None


def _classifier_license(classifiers: list[str]) -> str | None:
    for classifier in classifiers:
        if isinstance(classifier, str) and classifier.startswith("License ::"):
            tail = _sanitize_registry_text(classifier.split("::")[-1], 80)
            if tail and tail.lower() not in {"osi approved", "other/proprietary license"}:
                return tail
    return None


def license_risk(license_name: str | None) -> str:
    """Classify a license string as ``permissive``, ``copyleft`` or ``unknown``."""
    if not license_name:
        return "unknown"
    lowered = license_name.lower()
    # "UNLICENSED" contains "unlicense" but means proprietary, not public domain.
    if any(marker in lowered for marker in ("unlicensed", "proprietary", "all rights reserved")):
        return "unknown"
    if any(marker in lowered for marker in _COPYLEFT_MARKERS):
        return "copyleft"
    if any(marker in lowered for marker in _PERMISSIVE_MARKERS):
        return "permissive"
    return "unknown"


def _severity_label(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip().upper()
    if not value:
        return None
    if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return value
    if value in {"IMPORTANT", "SEVERE"}:
        return "HIGH"
    if value in {"MODERATE", "MEDIUM"}:
        return "MEDIUM"
    if value in {"MINOR"}:
        return "LOW"
    return None


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_severity(payload: dict) -> str:
    """Derive a severity label from database_specific, ecosystem_specific or CVSS."""
    for key in ("database_specific", "ecosystem_specific"):
        block = payload.get(key)
        if not isinstance(block, dict):
            continue
        for field in ("severity", "level", "cvss_severity"):
            label = _severity_label(block.get(field))
            if label:
                return label
            nested = block.get(field)
            if isinstance(nested, dict):
                label = _severity_label(nested.get("severity") or nested.get("level"))
                if label:
                    return label
    for affected in payload.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for key in ("database_specific", "ecosystem_specific"):
            block = affected.get(key)
            if isinstance(block, dict):
                label = _severity_label(block.get("severity"))
                if label:
                    return label
    for entry in payload.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if isinstance(score, (int, float)):
            return _severity_from_score(float(score))
        if isinstance(score, str):
            stripped = score.strip()
            if re.fullmatch(r"\d+(?:\.\d+)?", stripped):
                return _severity_from_score(float(stripped))
    return "UNKNOWN"


def _affected_ranges(payload: dict) -> list[dict]:
    """Flatten SEMVER/ECOSYSTEM ranges into ``{introduced, fixed, last_affected}`` records.

    Each record keeps the ``affected[].package`` name/ecosystem so a shared advisory
    cannot leak another package's fixed version into this row.
    """
    ranges: list[dict] = []
    for affected in payload.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package_block = affected.get("package") if isinstance(affected.get("package"), dict) else {}
        package_name = str(package_block.get("name") or "").lower()
        package_ecosystem = str(package_block.get("ecosystem") or "").lower()

        def record(**values: object) -> dict:
            return {
                "introduced": "0",
                "fixed": None,
                "last_affected": None,
                "package_name": package_name,
                "ecosystem": package_ecosystem,
                **values,
            }

        for range_entry in affected.get("ranges") or []:
            if not isinstance(range_entry, dict):
                continue
            if str(range_entry.get("type") or "").upper() not in {"SEMVER", "ECOSYSTEM"}:
                # GIT ranges expose commit hashes, which are not comparable versions.
                continue
            pending: dict | None = None
            for event in range_entry.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event:
                    if pending:
                        ranges.append(pending)
                    pending = record(introduced=str(event["introduced"]))
                elif "fixed" in event:
                    pending = pending or record()
                    pending["fixed"] = str(event["fixed"])
                    ranges.append(pending)
                    pending = None
                elif "last_affected" in event:
                    pending = pending or record()
                    pending["last_affected"] = str(event["last_affected"])
                    ranges.append(pending)
                    pending = None
            if pending:
                ranges.append(pending)
    return ranges


def _range_applies(record: dict, current: tuple[int, int, int]) -> bool:
    introduced = str(record.get("introduced") or "0")
    if introduced not in {"0", ""} and parse_semver(introduced) > current:
        return False
    last_affected = record.get("last_affected")
    if last_affected and current > parse_semver(str(last_affected)):
        return False
    return True


def _normalized_package_name(name: str, ecosystem: str) -> str:
    """PEP 503 normalization for PyPI names; npm names are only case-folded."""
    text = str(name or "").strip().lower()
    if str(ecosystem or "").lower() == "pypi":
        return re.sub(r"[-_.]+", "-", text)
    return text


def _package_matches(record: dict, package_name: str, ecosystem: str) -> bool:
    record_ecosystem = str(record.get("ecosystem") or ecosystem or "").lower()
    record_name = _normalized_package_name(record.get("package_name") or "", record_ecosystem)
    wanted = _normalized_package_name(package_name, record_ecosystem)
    if record_name and record_name != wanted:
        return False
    if record_ecosystem and ecosystem and record_ecosystem != ecosystem.lower():
        return False
    return True


def _applicable_fix(
    ranges: list[dict],
    version: str,
    package_name: str = "",
    ecosystem: str = "",
) -> str | None:
    """Fix published for the range that actually covers ``version`` and this package."""
    if not version or version == "*" or not ranges:
        return None
    if package_name:
        scoped = [record for record in ranges if _package_matches(record, package_name, ecosystem)]
        if not scoped:
            return None
        ranges = scoped
    current = parse_semver(version)
    fixes = [
        clean_version(str(record["fixed"]))
        for record in ranges
        if record.get("fixed") and _range_applies(record, current)
    ]
    candidates = [
        value
        for value in fixes
        if value
        and value != "*"
        and is_safe_version(value)
        and parse_semver(value) > current
    ]
    if not candidates:
        return None
    return max(candidates, key=parse_semver)


def _extract_fixed_versions(payload: dict) -> list[str]:
    fixed = [
        clean_version(str(record["fixed"]))
        for record in _affected_ranges(payload)
        if record.get("fixed")
    ]
    return sorted(
        {value for value in fixed if value and value != "*" and is_safe_version(value)},
        key=parse_semver,
    )


def _summarize_vuln(payload: dict, fallback_id: str) -> dict:
    vuln_id = str(payload.get("id") or fallback_id)
    aliases = [alias for alias in (payload.get("aliases") or []) if isinstance(alias, str)]
    cve = next((alias for alias in aliases if alias.startswith("CVE-")), None)
    if cve is None and vuln_id.startswith("CVE-"):
        cve = vuln_id
    summary = payload.get("summary") or payload.get("details") or ""
    fixed = _extract_fixed_versions(payload)
    return {
        "id": vuln_id,
        "cve": cve,
        "severity": _extract_severity(payload),
        "summary": " ".join(str(summary).split())[:280],
        "fixed": fixed[-1] if fixed else None,
        "ranges": _affected_ranges(payload),
    }


async def _fetch_vuln_detail(client: httpx.AsyncClient, vuln_id: str) -> dict | None:
    try:
        response = await client.get(
            f"{OSV_VULN_URL}/{quote(vuln_id, safe='')}", timeout=OSV_DETAIL_TIMEOUT
        )
        if response.status_code != 200:
            return None
        payload = response.json()
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    return _summarize_vuln(payload, vuln_id)


def _unhydrated_finding(vuln_id: str) -> dict:
    """Keep an advisory visible when the top-12 detail budget is exhausted."""
    return {
        "id": vuln_id,
        "cve": None,
        "severity": "UNKNOWN",
        "summary": (
            "Advisory detail not hydrated (detail-fetch budget or failed detail call); "
            "treat as unverified, not clean."
        ),
        "fixed": None,
        "ranges": [],
        "unhydrated": True,
    }


async def query_osv_batch(
    packages: list[PackageSpec],
    client: httpx.AsyncClient,
    status: dict | None = None,
) -> dict[tuple[str, str], list[dict]]:
    """Query OSV for every pinned package and hydrate the top vuln details fairly.

    The mapping key is ``(package_name, ecosystem)``. Every id returned by the batch is
    preserved: ids outside the 12-detail budget become ``unhydrated`` findings instead
    of silently disappearing (which previously made later packages look CLEAN).
    ``status``, when supplied, is filled with an explicit lookup/truncation report.
    """
    results: dict[tuple[str, str], list[dict]] = {
        (pkg.name, pkg.ecosystem): [] for pkg in packages
    }
    defaults: dict = {
        "ok": True,
        "error": None,
        "queried": 0,
        "skipped": 0,
        "hydrated": 0,
        "unhydrated": 0,
        "truncated": False,
        "partial": False,
        "pagination": 0,
        "pagination_packages": [],
        "mismatched": False,
        "detail_limit": MAX_VULN_DETAILS,
    }
    # Mutate the caller's dict in place: early returns below must leave the lookup
    # report visible to the caller instead of only updating the initial defaults.
    if status is not None:
        status.update(defaults)
        stats = status
    else:
        stats = dict(defaults)

    queried = [pkg for pkg in packages if pkg.version and pkg.version != "*"]
    stats["queried"] = len(queried)
    stats["skipped"] = len(packages) - len(queried)
    if not queried:
        return results

    body = {
        "queries": [
            {
                "package": {
                    "name": pkg.name,
                    "ecosystem": "npm" if pkg.ecosystem == "npm" else "PyPI",
                },
                "version": pkg.version,
            }
            for pkg in queried
        ]
    }
    try:
        response = await client.post(OSV_BATCH_URL, json=body, timeout=OSV_BATCH_TIMEOUT)
    except Exception as exc:
        stats["ok"] = False
        stats["error"] = f"OSV batch failed ({type(exc).__name__})"
        return results
    if response.status_code != 200:
        stats["ok"] = False
        stats["error"] = f"OSV batch returned HTTP {response.status_code}"
        return results
    try:
        payload = response.json()
    except Exception as exc:
        stats["ok"] = False
        stats["error"] = f"OSV batch returned invalid JSON ({type(exc).__name__})"
        return results
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        stats["ok"] = False
        stats["error"] = "OSV batch returned a malformed response"
        return results

    batch_results = payload["results"]
    if len(batch_results) < len(queried):
        stats["ok"] = False
        stats["mismatched"] = True
        stats["error"] = (
            f"OSV batch returned {len(batch_results)} results for {len(queried)} queries"
        )

    per_package_ids: dict[tuple[str, str], list[str]] = {
        (pkg.name, pkg.ecosystem): [] for pkg in queried
    }
    paginated: list[str] = []
    for pkg, entry in zip(queried, batch_results):
        ids: list[str] = []
        if isinstance(entry, dict):
            if entry.get("next_page_token"):
                # OSV returned only the first page; treat the coverage as partial
                # instead of presenting the page as the complete advisory set.
                if pkg.name not in paginated:
                    paginated.append(pkg.name)
            for vuln in entry.get("vulns") or []:
                if isinstance(vuln, dict):
                    vuln_id = vuln.get("id")
                    if isinstance(vuln_id, str) and vuln_id and vuln_id not in ids:
                        ids.append(vuln_id)
        per_package_ids[(pkg.name, pkg.ecosystem)] = ids
    stats["pagination"] = len(paginated)
    stats["pagination_packages"] = list(paginated)

    # Round-robin so one noisy package cannot consume the whole detail budget.
    ordered_ids: list[str] = []
    seen: set[str] = set()
    keys = [(pkg.name, pkg.ecosystem) for pkg in queried]
    max_ids = max((len(per_package_ids[key]) for key in keys), default=0)
    for index in range(max_ids):
        for key in keys:
            ids = per_package_ids.get(key, [])
            if index >= len(ids):
                continue
            vuln_id = ids[index]
            if vuln_id not in seen:
                seen.add(vuln_id)
                ordered_ids.append(vuln_id)

    top_ids = ordered_ids[:MAX_VULN_DETAILS]
    hydrated: dict[str, dict] = {}
    if top_ids:
        details = await asyncio.gather(
            *(_fetch_vuln_detail(client, vuln_id) for vuln_id in top_ids),
            return_exceptions=True,
        )
        for vuln_id, detail in zip(top_ids, details):
            if isinstance(detail, dict):
                hydrated[vuln_id] = detail

    stats["hydrated"] = len(hydrated)
    stats["unhydrated"] = len(ordered_ids) - len(hydrated)
    stats["truncated"] = len(ordered_ids) > MAX_VULN_DETAILS
    stats["partial"] = stats["unhydrated"] > 0 or stats["pagination"] > 0

    for key, ids in per_package_ids.items():
        results[key] = [
            hydrated[vuln_id] if vuln_id in hydrated else _unhydrated_finding(vuln_id)
            for vuln_id in ids
        ]
    return results


def _registry_fallback(pkg: PackageSpec, error: str | None = None) -> dict:
    return {
        "name": pkg.name,
        "ecosystem": pkg.ecosystem,
        "latest_version": None,
        "license": None,
        "deprecated": None,
        "peer_typescript": None,
        "error": error,
    }


async def fetch_registry_meta(pkg: PackageSpec, client: httpx.AsyncClient) -> dict:
    """Read latest version, license and deprecation state from the public registry."""
    try:
        if pkg.ecosystem == "npm":
            url = f"{NPM_REGISTRY_URL}/{quote(pkg.name, safe='@')}/latest"
            response = await client.get(url, timeout=REGISTRY_TIMEOUT)
            if response.status_code != 200:
                return _registry_fallback(pkg, f"registry returned {response.status_code}")
            data = response.json()
            if not isinstance(data, dict):
                return _registry_fallback(pkg, "malformed registry response")
            raw_deprecated = data.get("deprecated")
            if raw_deprecated is True:
                deprecated = "deprecated"
            else:
                deprecated = _sanitize_registry_text(raw_deprecated, 160)
            peer_typescript = None
            latest_peer_typescript = None
            latest_peer_block = data.get("peerDependencies")
            if isinstance(latest_peer_block, dict) and isinstance(
                latest_peer_block.get("typescript"), str
            ):
                latest_peer_typescript = (
                    _sanitize_registry_text(latest_peer_block["typescript"], 80)
                )
            if pkg.name.startswith("@typescript-eslint/") and pkg.version not in {"", "*"}:
                # Peer ranges belong to the installed plugin, not to /latest.
                version_url = (
                    f"{NPM_REGISTRY_URL}/{quote(pkg.name, safe='@')}/"
                    f"{quote(pkg.version, safe='')}"
                )
                try:
                    version_response = await client.get(version_url, timeout=REGISTRY_TIMEOUT)
                    if version_response.status_code == 200:
                        version_data = version_response.json()
                        if isinstance(version_data, dict):
                            peer_block = version_data.get("peerDependencies")
                            if isinstance(peer_block, dict) and isinstance(
                                peer_block.get("typescript"), str
                            ):
                                peer_typescript = _sanitize_registry_text(
                                    peer_block["typescript"], 80
                                )
                except Exception:
                    peer_typescript = None
            else:
                peer_typescript = latest_peer_typescript
            meta = {
                "name": pkg.name,
                "ecosystem": "npm",
                "latest_version": data.get("version"),
                "license": _normalize_license(data.get("license")),
                "deprecated": deprecated,
                "error": None,
            }
            if peer_typescript:
                meta["peer_typescript"] = peer_typescript
            if latest_peer_typescript:
                meta["peer_typescript_latest"] = latest_peer_typescript
            return meta

        # PyPI's JSON API redirects non-canonical names; use the PEP 503 form so the
        # no-redirect client still reaches the package.
        pypi_name = _normalized_package_name(pkg.name, "pypi")
        url = f"{PYPI_REGISTRY_URL}/{quote(pypi_name, safe='')}/json"
        response = await client.get(url, timeout=REGISTRY_TIMEOUT)
        if response.status_code != 200:
            return _registry_fallback(pkg, f"registry returned {response.status_code}")
        data = response.json()
        if not isinstance(data, dict):
            return _registry_fallback(pkg, "malformed registry response")
        info = data.get("info") if isinstance(data.get("info"), dict) else {}
        classifiers = [item for item in (info.get("classifiers") or []) if isinstance(item, str)]
        license_name = _normalize_license(info.get("license")) or _normalize_license(
            info.get("license_expression")
        )
        if license_name is None:
            license_name = _classifier_license(classifiers)
        deprecated: str | None = None
        if info.get("yanked"):
            deprecated = "release yanked on PyPI"
        for classifier in classifiers:
            if any(marker in classifier.lower() for marker in _DEPRECATED_CLASSIFIER_MARKERS):
                deprecated = (
                    _sanitize_registry_text(classifier.split("::")[-1], 160) or "deprecated"
                )
                break
        return {
            "name": pkg.name,
            "ecosystem": "pypi",
            "latest_version": info.get("version"),
            "license": license_name,
            "deprecated": deprecated,
            "peer_typescript": None,
            "error": None,
        }
    except Exception as exc:
        return _registry_fallback(pkg, f"registry lookup failed ({type(exc).__name__})")


def _install_command(ecosystem: str, name: str, version: str | None) -> str:
    if not is_safe_package_name(name, ecosystem):
        return ""
    if version and version != "*" and not is_safe_version(str(version)):
        return ""
    if not version or version == "*":
        return f"npm install {name}" if ecosystem == "npm" else f"pip install {name}"
    if ecosystem == "npm":
        return f"npm install {name}@{version}"
    return f"pip install {name}=={version}"


def _is_prerelease(version: str | None) -> bool:
    """Detect SemVer (``-rc.1``) and PEP 440 (``2.0.0rc1`` / ``2.0.0.rc1``) pre-releases."""
    text = str(version or "")
    if re.search(r"-[0-9A-Za-z]", text):
        return True
    return bool(
        re.search(
            r"(?:^|[0-9._-])(?:a|b|rc|alpha|beta|pre|preview|dev)[0-9]*$",
            text,
            re.IGNORECASE,
        )
    )


def _minimal_safe_version(current: str, latest: str | None, fixed: list[str]) -> str:
    """Pick the preferred stable target on the current release line.

    A fix published on a higher major (or, for ``0.x``, a higher minor) is
    deliberately *not* returned here: a "safe" command must never cross a breaking
    boundary. Those fixes remain visible through ``open_advisories`` and the
    ``latest_*`` commands. With no same-line advisory fix, the latest release on the
    current line wins; otherwise the installed version stays.
    """
    if latest and not is_safe_version(str(latest)):
        latest = None
    fixed = [value for value in fixed if value and is_safe_version(str(value))]
    if not current or current == "*":
        return latest or "*"
    current_triple = parse_semver(current)
    stable = [value for value in fixed if value and not _is_prerelease(value)]
    same_line = [
        value
        for value in stable
        if parse_semver(value) > current_triple
        and same_release_line(current, value)
    ]
    if same_line:
        return max(same_line, key=parse_semver)
    if latest and not _is_prerelease(latest):
        latest_triple = parse_semver(latest)
        if latest_triple > current_triple and same_release_line(current, latest):
            return latest
    return current


def _same_major_target(row: dict | None) -> str | None:
    """A verified target strictly above ``current_version`` on the same release line."""
    if not row:
        return None
    target = str(row.get("minimal_safe_version") or "").strip()
    current = str(row.get("current_version") or "").strip()
    if not target or target == "*" or not current or current == "*":
        return None
    if not is_safe_version(target) or not is_safe_version(current):
        return None
    target_triple = parse_semver(target)
    current_triple = parse_semver(current)
    if not same_release_line(current, target) or target_triple <= current_triple:
        return None
    return target


def _aggregate_commands(
    rows: list[dict], key: str, *, same_major_only: bool = False
) -> dict[str, str]:
    npm: list[str] = []
    pypi: list[str] = []
    for row in sorted(rows, key=lambda item: item["name"]):
        version = str(row.get(key) or "").strip()
        if not version or version == "*" or not is_safe_version(version):
            continue
        if not is_safe_package_name(row["name"], row["ecosystem"]):
            continue
        current = str(row.get("current_version") or "").strip()
        if current and current != "*" and parse_semver(version) <= parse_semver(current):
            continue
        if (
            same_major_only
            and current
            and current != "*"
            and not same_release_line(current, version)
        ):
            continue
        # Unpinned, failed or partially hydrated rows are unverified: do not put them
        # under a "safe upgrade" command.
        status = row.get("findings_status")
        if status and status not in {"clean", "findings"}:
            continue
        if row["ecosystem"] == "npm":
            npm.append(f"{row['name']}@{version}")
        else:
            pypi.append(f"{row['name']}=={version}")
    return {
        "npm": f"npm install {' '.join(npm)}" if npm else "",
        "pypi": f"pip install {' '.join(pypi)}" if pypi else "",
    }


# --- Conflict engine -------------------------------------------------------------


def _version_map(
    packages_analysis: list[dict], staged_upgrades: dict[str, str]
) -> tuple[dict[str, str], dict[str, str]]:
    current = {
        row["name"]: row.get("current_version") or "*" for row in packages_analysis
    }
    effective = dict(current)
    for name, version in (staged_upgrades or {}).items():
        if isinstance(name, str) and isinstance(version, str) and version.strip():
            effective[name] = clean_version(version)
    return current, effective


def _analysis_by_name(packages_analysis: list[dict]) -> dict[str, dict]:
    return {
        str(row["name"]).lower(): row
        for row in packages_analysis
        if isinstance(row, dict) and row.get("name")
    }


def _pin_resolution(package: str, target: str) -> dict:
    return {
        "action": "pin_safe_minor",
        "package": package,
        "label": f"Pin {package} to {target or 'the current version'}",
        "target_version": target or "*",
    }


def _rollback_resolution(current: str, package: str) -> dict:
    return {
        "action": "rollback",
        "package": package,
        "label": f"Keep {package} at {current}" if current and current != "*" else f"Keep {package}",
        "target_version": current or "*",
    }


def _swap_resolution(row: dict) -> dict | None:
    alternative = row.get("alternative")
    if not alternative:
        return None
    replacement = alternative.get("name")
    if not replacement:
        return None
    return {
        "action": "swap_alternative",
        "package": row.get("name"),
        "label": f"Swap {row.get('name')} to {replacement}",
        "target_version": replacement,
    }


def _exact_major_target(row: dict | None, major: int) -> str:
    """Latest version on ``major``, else the installed version on that major."""
    latest = (row or {}).get("latest_version")
    if latest and parse_semver(latest)[0] == major:
        return latest
    current = (row or {}).get("current_version")
    if current and current != "*" and parse_semver(current)[0] == major:
        return current
    return f"{major}.0.0"


def _peer_pin_resolution(package: str, target: str, current: str) -> dict:
    """Peer alignment may cross a release line; label it so it is never called safe."""
    if not same_release_line(current, target):
        return {
            "action": "align_major",
            "package": package,
            "label": f"Align {package} to {target} for peer compatibility",
            "target_version": target,
        }
    return _pin_resolution(package, target)


def _at_least_target(row: dict | None, minimum_major: int) -> str:
    """Latest version at or above ``minimum_major``, otherwise a floor version."""
    latest = (row or {}).get("latest_version")
    if latest and parse_semver(latest)[0] >= minimum_major:
        return latest
    return f"{minimum_major}.0.0"


def _at_least_version_target(row: dict | None, minimum: tuple[int, int, int]) -> str:
    """Latest version at or above an explicit triple, otherwise the floor triple."""
    latest = (row or {}).get("latest_version")
    if latest and parse_semver(latest) >= minimum:
        return latest
    return ".".join(str(part) for part in minimum)


def _parse_peer_clauses(spec: str) -> list[tuple[str, tuple[int, int, int], int, bool]] | None:
    """Parse one conjunctive npm range into ``(operator, base, precision, wildcard)``.

    Returns ``None`` when the syntax is not understood. This is deliberately strict:
    callers skip a conflict on ``None`` rather than guessing from unrelated majors.
    """
    text = spec.strip()
    if not text:
        return None
    hyphen = re.fullmatch(r"v?(\d[\w.*+-]*)\s+-\s+v?(\d[\w.*+-]*)", text)
    if hyphen:
        lower = _parse_peer_version(hyphen.group(1))
        upper = _parse_peer_version(hyphen.group(2))
        if lower is None or upper is None:
            return None
        return [(">=", lower[0], lower[1], lower[2]), ("<=", upper[0], upper[1], upper[2])]
    clause_re = re.compile(
        r"(>=|<=|>|<|=|\^|~)?\s*v?(\d+(?:\.(?:\d+|[xX*])){0,2}(?:-[0-9A-Za-z.-]+)?)"
    )
    clauses: list[tuple[str, tuple[int, int, int], int, bool]] = []
    position = 0
    while position < len(text):
        while position < len(text) and text[position] in " ,":
            position += 1
        if position >= len(text):
            break
        match = clause_re.match(text, position)
        if match is None:
            return None
        parsed = _parse_peer_version(match.group(2))
        if parsed is None:
            return None
        clauses.append(((match.group(1) or "="), parsed[0], parsed[1], parsed[2]))
        position = match.end()
    return clauses or None


def _parse_peer_version(raw: str) -> tuple[tuple[int, int, int], int, bool] | None:
    core = raw.split("-", 1)[0]
    if core.startswith("v"):
        core = core[1:]
    parts = core.split(".")
    if len(parts) > 3 or not parts:
        return None
    numbers: list[int] = []
    wildcard = False
    precision = len(parts)
    for index, part in enumerate(parts):
        if part in {"x", "X", "*"}:
            numbers.append(0)
            if not wildcard:
                wildcard = True
                precision = index
        elif part.isdigit():
            numbers.append(int(part))
        else:
            return None
    precision = max(1, precision)
    while len(numbers) < 3:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2]), precision, wildcard


def _satisfies_range(version: str, spec: str) -> bool | None:
    """Evaluate a simple npm peer range (``>=4.3 <5.3``, ``^4.8 || ^5.0``).

    Returns ``None`` when the range uses syntax this deterministic checker does not
    understand, so the caller can skip rather than guess a conflict.
    """
    if not spec or not spec.strip():
        return None
    current = parse_semver(version)
    alternatives = [part.strip() for part in spec.split("||") if part.strip()]
    if not alternatives:
        return None
    unknown = False
    for alternative in alternatives:
        if alternative in {"*", "x", "X", "latest"}:
            return True
        clauses = _parse_peer_clauses(alternative)
        if clauses is None:
            unknown = True
            continue
        if all(_clause_holds(current, *clause) for clause in clauses):
            return True
    return None if unknown else False


def _clause_holds(
    current: tuple[int, int, int],
    operator: str,
    base: tuple[int, int, int],
    precision: int,
    wildcard: bool,
) -> bool:
    if operator == ">=":
        return current >= base
    if operator == ">":
        return current > base
    if operator == "<=":
        return current <= base
    if operator == "<":
        return current < base
    if operator == "^":
        if base[0] > 0:
            upper = (base[0] + 1, 0, 0)
        elif precision == 1:
            upper = (1, 0, 0)
        elif base[1] > 0:
            upper = (0, base[1] + 1, 0)
        elif precision >= 3:
            upper = (0, 0, base[2] + 1)
        else:
            upper = (0, 1, 0)
        return base <= current < upper
    if operator == "~":
        upper = (base[0] + 1, 0, 0) if precision == 1 else (base[0], base[1] + 1, 0)
        return base <= current < upper
    # "=" and bare versions: a partial or wildcard version means the whole prefix.
    if wildcard or precision < 3:
        if precision == 1:
            upper = (base[0] + 1, 0, 0)
        else:
            upper = (base[0], base[1] + 1, 0)
        return base <= current < upper
    return current == base


def _peer_conflict(
    conflict_id: str,
    package: str,
    message: str,
    current: str,
    target: str,
    row: dict | None = None,
    rollback: tuple[str, str] | None = None,
) -> dict:
    resolutions: list[dict] = []
    # Never emit a pin at or below the version that is already installed.
    if (
        target
        and target != "*"
        and current
        and current != "*"
        and parse_semver(target) > parse_semver(current)
    ):
        resolutions.append(_peer_pin_resolution(package, target, current))
    if row is not None:
        swap = _swap_resolution(row)
        if swap:
            resolutions.append(swap)
    if rollback is not None:
        rollback_package, rollback_current = rollback
        if rollback_current and rollback_current != "*":
            resolutions.append(_rollback_resolution(rollback_current, rollback_package))
    return {
        "id": conflict_id,
        "package": package,
        "kind": "PEER_MISMATCH",
        "message": message,
        "resolutions": resolutions,
    }


def detect_conflicts(
    packages_analysis: list[dict],
    staged_upgrades: dict[str, str],
    zero_breaking: bool = False,
    block_copyleft: bool = False,
    major_targets: dict[str, str] | None = None,
) -> list[dict]:
    """Deterministic peer-dependency and policy conflict detection.

    ``staged_upgrades`` are versions the user actually staged, so they participate in
    peer checks. ``major_targets`` are the versions checked by the zero-breaking policy;
    callers that are evaluating hypothetical latest releases pass them here separately so
    those releases cannot manufacture a peer conflict.
    """
    current, effective = _version_map(packages_analysis, staged_upgrades)
    policy_targets = major_targets if major_targets is not None else staged_upgrades
    current_lower = {key.lower(): value for key, value in current.items()}
    effective_lower = {key.lower(): value for key, value in effective.items()}
    lookup = _analysis_by_name(packages_analysis)
    conflicts: list[dict] = []

    def current_version(name: str) -> str:
        return current.get(name) or current_lower.get(name.lower()) or "*"

    def version(name: str) -> str | None:
        value = effective.get(name) or effective_lower.get(name.lower())
        return value if value and value != "*" else None

    staged_lower = {key.lower(): key for key in (staged_upgrades or {})}

    def staged_rollback(*names: str) -> tuple[str, str] | None:
        """Roll back the staged package that actually caused this conflict."""
        for name in names:
            if name in (staged_upgrades or {}) or name.lower() in staged_lower:
                return name, current_version(name)
        return None

    react = version("react")
    react_dom = version("react-dom")
    if react and react_dom:
        react_major = parse_semver(react)[0]
        dom_major = parse_semver(react_dom)[0]
        if react_major != dom_major:
            current_dom = current_version("react-dom")
            conflicts.append(
                _peer_conflict(
                    "peer:react:react-dom",
                    "react-dom",
                    f"react {react} needs a matching react-dom; react-dom {react_dom} "
                    f"targets major {dom_major}.",
                    current_dom,
                    _exact_major_target(lookup.get("react-dom"), react_major),
                    lookup.get("react-dom"),
                    staged_rollback("react", "react-dom"),
                )
            )

    next_version = version("next")
    if next_version and react:
        next_major = parse_semver(next_version)[0]
        react_major = parse_semver(react)[0]
        if next_major >= 15 and parse_semver(react) < (18, 2, 0):
            conflicts.append(
                _peer_conflict(
                    "peer:next:react",
                    "react",
                    f"next {next_version} requires react >=18.2 (or 19); react {react} "
                    "is below the peer floor.",
                    current_version("react"),
                    _at_least_version_target(lookup.get("react"), (18, 2, 0)),
                    lookup.get("react"),
                    staged_rollback("next", "react"),
                )
            )
        elif next_major == 14 and react_major >= 19:
            latest_next = (lookup.get("next") or {}).get("latest_version")
            target_next = (
                latest_next
                if latest_next and parse_semver(latest_next)[0] <= 14
                else current_version("next")
            )
            conflicts.append(
                _peer_conflict(
                    "peer:next:react",
                    "next",
                    f"next {next_version} does not support react {react}; pin next 14.x or "
                    "upgrade next with react 19.",
                    current_version("next"),
                    target_next,
                    lookup.get("next"),
                    staged_rollback("next", "react"),
                )
            )

    fastapi_version = version("fastapi")
    pydantic_version = version("pydantic")
    if fastapi_version and pydantic_version:
        fastapi_minor = parse_semver(fastapi_version)[:2]
        pydantic_major = parse_semver(pydantic_version)[0]
        # FastAPI 0.100+ supports both pydantic v1 and v2. Only the old-FastAPI + v2
        # combination is a real incompatibility.
        if pydantic_major >= 2 and fastapi_minor < (0, 100):
            latest_fastapi = (lookup.get("fastapi") or {}).get("latest_version")
            target_fastapi = (
                latest_fastapi
                if latest_fastapi and parse_semver(latest_fastapi)[:2] >= (0, 100)
                else "0.100.0"
            )
            conflicts.append(
                _peer_conflict(
                    "peer:fastapi:pydantic",
                    "fastapi",
                    f"pydantic {pydantic_version} requires fastapi >= 0.100.0; fastapi "
                    f"{fastapi_version} is incompatible.",
                    current_version("fastapi"),
                    target_fastapi,
                    lookup.get("fastapi"),
                    staged_rollback("fastapi", "pydantic"),
                )
            )

    types_react = version("@types/react")
    if types_react and react:
        react_major = parse_semver(react)[0]
        if parse_semver(types_react)[0] != react_major:
            conflicts.append(
                _peer_conflict(
                    "peer:@types/react:react",
                    "@types/react",
                    f"@types/react {types_react} does not match react {react} major version.",
                    current_version("@types/react"),
                    _exact_major_target(lookup.get("@types/react"), react_major),
                    lookup.get("@types/react"),
                    staged_rollback("@types/react", "react"),
                )
            )

    typescript = version("typescript")
    if typescript:
        for name, value in effective_lower.items():
            if not name.startswith("@typescript-eslint/") or not value or value == "*":
                continue
            row = lookup.get(name)
            installed_plugin = current_version(name)
            if (
                installed_plugin in {"", "*"}
                or clean_version(value) != clean_version(installed_plugin)
            ):
                # The stored peer range belongs to the installed plugin. The registry
                # range for a staged or hypothetical version is unknown here, so we
                # skip rather than attribute the installed range to another version.
                continue
            peer_range = (row or {}).get("peer_typescript")
            if not peer_range:
                # Version majors are unrelated; without the published peer range, do
                # not manufacture a conflict.
                continue
            satisfies = _satisfies_range(typescript, str(peer_range))
            if satisfies is False:
                # Only offer resolutions that can actually clear the conflict: a
                # plugin latest whose published range still accepts this TypeScript
                # version, or a rollback to the installed TypeScript.
                resolutions: list[dict] = []
                latest_plugin = (row or {}).get("latest_version")
                latest_peer = (row or {}).get("peer_typescript_latest")
                if (
                    latest_plugin
                    and parse_semver(latest_plugin) > parse_semver(installed_plugin)
                    and latest_peer
                    and _satisfies_range(typescript, str(latest_peer)) is True
                ):
                    resolutions.append(
                        _peer_pin_resolution(
                            name, str(latest_plugin), installed_plugin
                        )
                    )
                swap = _swap_resolution(row or {})
                if swap:
                    resolutions.append(swap)
                installed_typescript = current_version("typescript")
                if (
                    installed_typescript not in {"", "*"}
                    and clean_version(typescript) != clean_version(installed_typescript)
                ):
                    resolutions.append(_rollback_resolution(installed_typescript, "typescript"))
                # If nothing verifiable clears it, return the conflict with no
                # resolution rather than offering a target that would re-trigger it.
                conflicts.append(
                    {
                        "id": f"peer:typescript:{name}",
                        "package": name,
                        "kind": "PEER_MISMATCH",
                        "message": (
                            f"{name} {installed_plugin} (installed) declares typescript "
                            f"peer '{peer_range}', which does not accept typescript "
                            f"{typescript}."
                        ),
                        "resolutions": resolutions,
                    }
                )

    if zero_breaking:
        for name, staged_version in (policy_targets or {}).items():
            if not isinstance(name, str) or not isinstance(staged_version, str):
                continue
            if not staged_version.strip():
                continue
            row = lookup.get(name.lower())
            if row is None:
                continue
            installed_version = row.get("current_version") or "*"
            if installed_version == "*":
                continue
            target = clean_version(staged_version)
            if not is_breaking_upgrade(installed_version, target):
                continue
            # Only a strictly newer same-line target is a valid "safe minor" pin.
            safe_version = _same_major_target(row)
            resolutions: list[dict] = []
            if safe_version:
                resolutions.append(_pin_resolution(name, safe_version))
            swap = _swap_resolution(row)
            if swap:
                resolutions.append(swap)
            resolutions.append(_rollback_resolution(installed_version, name))
            conflicts.append(
                {
                    "id": f"major:{name}",
                    "package": name,
                    "kind": "MAJOR_BREAK",
                    "message": (
                        f"Upgrading {name} to {target} crosses a breaking release "
                        f"boundary from {installed_version} while 'Zero Breaking "
                        "Changes' is on."
                    ),
                    "resolutions": resolutions,
                }
            )

    if block_copyleft:
        for row in packages_analysis:
            if row.get("license_risk") != "copyleft":
                continue
            resolutions = []
            swap = _swap_resolution(row)
            if swap:
                resolutions.append(swap)
            # There is no "remove this dependency" action in the staging cart, so do not
            # offer a rollback that would be a no-op. Only a real swap is actionable.
            conflicts.append(
                {
                    "id": f"license:{row['name']}",
                    "package": row["name"],
                    "kind": "LICENSE_POLICY",
                    "message": (
                        f"{row['name']} is licensed {row.get('license') or 'copyleft'}, "
                        f"blocked by the 'Block Copyleft' policy."
                    ),
                    "resolutions": resolutions,
                }
            )

    return conflicts


def _safety_score(rows: list[dict], conflicts: list[dict]) -> int:
    score = 100
    for row in rows:
        severity = row.get("severity") or "CLEAN"
        if severity == "CRITICAL":
            score -= 25
        elif severity == "HIGH":
            score -= 14
        elif severity == "MEDIUM":
            score -= 8
        elif severity == "LOW":
            score -= 3
        if row.get("deprecated"):
            score -= 8
        if row.get("license_risk") == "copyleft":
            score -= 6
        elif row.get("license_risk") == "unknown":
            score -= 2
        if row.get("major_bump"):
            score -= 3
        if severity == "UNKNOWN":
            # An unqueried or failed OSV lookup is not evidence of safety.
            score -= 6
    score -= min(len(conflicts), 5) * 4
    return max(0, min(100, score))


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _dedupe_vulns(vulns: list[dict]) -> list[dict]:
    """Collapse GHSA/PYSEC records that describe the same CVE.

    OSV returns one record per advisory source, so a single CVE can arrive as a hydrated
    GHSA plus a hydrated PYSEC. Records that expose the same CVE alias merge; the first
    record keeps its position, while the higher severity and the higher fix win, and both
    records' ranges are retained so the safe-target logic sees every fix. A record without
    alias data (typically an unhydrated id) keys by its own id, so it cannot merge until it
    is hydrated; truncated audits can therefore still count alias duplicates.
    """
    merged: dict[str, dict] = {}
    order: list[str] = []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        key = str(vuln.get("cve") or vuln.get("id") or "").strip().upper()
        if not key:
            continue
        if key not in merged:
            merged[key] = dict(vuln)
            order.append(key)
            continue
        current = merged[key]
        severity = vuln.get("severity")
        if SEVERITY_ORDER.get(str(severity or "").upper(), 0) > SEVERITY_ORDER.get(
            str(current.get("severity") or "").upper(), 0
        ):
            current["severity"] = severity
        fixed = vuln.get("fixed")
        if fixed and is_safe_version(str(fixed)):
            if not current.get("fixed") or parse_semver(str(fixed)) > parse_semver(
                str(current["fixed"])
            ):
                current["fixed"] = fixed
        if vuln.get("ranges"):
            current["ranges"] = list(current.get("ranges") or []) + list(vuln["ranges"])
        if not vuln.get("unhydrated"):
            current["unhydrated"] = False
        aliases = {str(item) for item in (current.get("aliases") or []) if item} | {
            str(item) for item in (vuln.get("aliases") or []) if item
        }
        if aliases:
            current["aliases"] = sorted(aliases)
    return [merged[key] for key in order]


def _build_rows(
    packages: list[PackageSpec],
    osv_map: dict[tuple[str, str], list[dict]],
    registry: dict[str, dict],
    osv_status: dict | None = None,
) -> list[dict]:
    rows: list[dict] = []
    osv_failed = bool(osv_status is not None and not osv_status.get("ok", True))
    paginated = set((osv_status or {}).get("pagination_packages") or [])
    for pkg in packages:
        meta = registry.get(pkg.name) or _registry_fallback(pkg)
        vulns = _dedupe_vulns(list(osv_map.get((pkg.name, pkg.ecosystem)) or []))
        raw_latest = meta.get("latest_version")
        latest = str(raw_latest).strip() if raw_latest is not None else None
        if latest and not is_safe_version(latest):
            latest = None
        current = pkg.version
        pinned = bool(current and current != "*")
        row_vulns: list[dict] = []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            ranges = vuln.get("ranges") or []
            fix = (
                _applicable_fix(ranges, current, pkg.name, pkg.ecosystem)
                if ranges
                else vuln.get("fixed")
            )
            if fix is not None and not is_safe_version(str(fix)):
                fix = None
            row_vulns.append(
                {
                    "id": vuln.get("id"),
                    "cve": vuln.get("cve"),
                    "severity": vuln.get("severity"),
                    "summary": _sanitize_registry_text(vuln.get("summary"), 240),
                    "fixed": fix,
                    "unhydrated": bool(vuln.get("unhydrated")),
                }
            )
        if not pinned:
            findings_status = "skipped_unpinned"
        elif not row_vulns and osv_failed:
            findings_status = "lookup_failed"
        elif pkg.name in paginated:
            findings_status = "partial"
        elif any(vuln["unhydrated"] for vuln in row_vulns):
            findings_status = "partial"
        elif row_vulns:
            findings_status = "findings"
        else:
            findings_status = "clean"

        fixed_versions = sorted(
            {vuln["fixed"] for vuln in row_vulns if vuln["fixed"]}, key=parse_semver
        )
        minimal_safe = _minimal_safe_version(current, latest, fixed_versions)
        if not is_safe_version(str(minimal_safe)):
            minimal_safe = current if is_safe_version(str(current)) else "*"
        minimal_tuple = parse_semver(minimal_safe)
        open_advisories = [
            vuln
            for vuln in row_vulns
            if not vuln.get("fixed") or parse_semver(str(vuln["fixed"])) > minimal_tuple
        ]

        if findings_status in {"skipped_unpinned", "lookup_failed"} or (
            findings_status == "partial" and not row_vulns
        ):
            severity = "UNKNOWN"
        else:
            severity_rank = 0
            for vuln in vulns:
                severity_rank = max(
                    severity_rank,
                    SEVERITY_ORDER.get(
                        str(vuln.get("severity") or "").upper(), SEVERITY_ORDER["HIGH"]
                    ),
                )
            severity = SEVERITY_LABELS[severity_rank]

        alternative_map = CURATED_ALTERNATIVES.get(pkg.name.lower())
        alternative = (
            {
                "name": alternative_map["replacement"],
                "ecosystem": alternative_map.get("ecosystem", pkg.ecosystem),
                "reason": alternative_map.get("reason", ""),
                "license": alternative_map.get("license"),
            }
            if alternative_map
            else None
        )
        major_bump = bool(
            latest
            and current != "*"
            and is_breaking_upgrade(current, latest)
        )
        license_name = meta.get("license")
        registry_error = meta.get("error")
        if raw_latest and not latest and not registry_error:
            registry_error = "registry version rejected by validator"
        # Only a verified, strictly newer same-release-line target is safe to install.
        install_safe = ""
        if findings_status in {"clean", "findings"} and current not in {"", "*"}:
            safe_target = str(minimal_safe)
            if (
                safe_target not in {"", "*"}
                and is_safe_version(safe_target)
                and parse_semver(safe_target) > parse_semver(current)
                and same_release_line(current, safe_target)
            ):
                install_safe = _install_command(pkg.ecosystem, pkg.name, safe_target)
        rows.append(
            {
                "name": pkg.name,
                "ecosystem": pkg.ecosystem,
                "current_version": current,
                "latest_version": latest,
                "minimal_safe_version": minimal_safe,
                "major_bump": major_bump,
                "license": license_name,
                "license_risk": license_risk(license_name),
                "deprecated": meta.get("deprecated")
                or (alternative_map.get("deprecated") if alternative_map else None),
                "vulns": row_vulns,
                "open_advisories": open_advisories,
                "severity": severity,
                "findings_status": findings_status,
                "alternative": alternative,
                "peer_typescript": meta.get("peer_typescript"),
                "peer_typescript_latest": meta.get("peer_typescript_latest"),
                "install_cmd_safe": install_safe,
                "install_cmd_latest": (
                    _install_command(pkg.ecosystem, pkg.name, latest)
                    if findings_status in {"clean", "findings"} and latest
                    else None
                ),
                "registry_error": registry_error,
            }
        )
    return rows


async def analyze_packages(
    packages: list[PackageSpec],
    *,
    client: httpx.AsyncClient | None = None,
    zero_breaking: bool = False,
    block_copyleft: bool = False,
) -> dict:
    """Run OSV and registry lookups concurrently and score the dependency set."""
    owns_client = client is None
    active_client = client
    osv_status: dict = {}
    try:
        if active_client is None:
            active_client = httpx.AsyncClient(follow_redirects=False)
        osv_map, registry_results = await asyncio.gather(
            query_osv_batch(packages, active_client, status=osv_status),
            asyncio.gather(
                *(fetch_registry_meta(pkg, active_client) for pkg in packages),
                return_exceptions=True,
            ),
        )
    finally:
        if owns_client and active_client is not None:
            await active_client.aclose()

    registry: dict[str, dict] = {}
    for pkg, result in zip(packages, registry_results):
        registry[pkg.name] = (
            result if isinstance(result, dict) else _registry_fallback(pkg, "registry lookup failed")
        )

    rows = _build_rows(packages, osv_map, registry, osv_status)
    # Peer checks run against the versions actually installed. Latest versions are
    # only treated as staged upgrades for the explicit zero-breaking audit policy.
    proposed_upgrades = (
        {
            row["name"]: row["latest_version"]
            for row in rows
            if row.get("major_bump") and row.get("latest_version")
        }
        if zero_breaking
        else {}
    )
    conflicts = detect_conflicts(
        rows,
        {},
        zero_breaking,
        block_copyleft,
        major_targets=proposed_upgrades,
    )
    safety = _safety_score(rows, conflicts)
    coverage_incomplete = bool(
        not osv_status.get("ok", True)
        or osv_status.get("partial")
        or osv_status.get("truncated")
        or osv_status.get("pagination")
        or osv_status.get("skipped")
        or any(
            row.get("findings_status") in {"partial", "lookup_failed", "skipped_unpinned"}
            for row in rows
        )
    )
    grade = _grade(safety)
    if coverage_incomplete and grade in {"A", "B"}:
        # Unverified coverage cannot earn an A/B safety grade.
        grade = "C"
    total_cves = sum(len(row["vulns"]) for row in rows)
    critical_count = sum(
        1
        for row in rows
        for vuln in row["vulns"]
        if str(vuln.get("severity") or "").upper() == "CRITICAL"
    )
    unknown_count = sum(
        1
        for row in rows
        for vuln in row["vulns"]
        if str(vuln.get("severity") or "").upper() == "UNKNOWN"
    )
    high_count = sum(
        1
        for row in rows
        for vuln in row["vulns"]
        if str(vuln.get("severity") or "").upper() == "HIGH"
    )
    safe_commands = _aggregate_commands(rows, "minimal_safe_version", same_major_only=True)
    latest_commands = _aggregate_commands(rows, "latest_version")

    return {
        "packages": rows,
        "conflicts": conflicts,
        "safety_score": safety,
        "risk_score": 100 - safety,
        "grade": grade,
        "total_cves": total_cves,
        "critical_count": critical_count,
        "unknown_count": unknown_count,
        "high_count": high_count,
        "deprecated_count": sum(1 for row in rows if row.get("deprecated")),
        "package_count": len(rows),
        "osv_status": osv_status,
        "policy": {"zero_breaking": zero_breaking, "block_copyleft": block_copyleft},
        "upgrade_commands": {
            "safe_npm": safe_commands["npm"],
            "safe_pypi": safe_commands["pypi"],
            "latest_npm": latest_commands["npm"],
            "latest_pypi": latest_commands["pypi"],
        },
    }
