"""OSV.dev + registry lookups, risk scoring and the deterministic conflict engine."""

from __future__ import annotations

import asyncio
import re
from urllib.parse import quote

import httpx

from app.parsers import PackageSpec, clean_version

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


def _normalize_license(raw: object) -> str | None:
    if isinstance(raw, dict):
        for key in ("type", "name", "license"):
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None
    if isinstance(raw, str):
        value = raw.strip()
        if not value or value.upper() in {"UNKNOWN", "NONE", "NOASSERTION"}:
            return None
        return value.splitlines()[0].strip()[:80]
    return None


def _classifier_license(classifiers: list[str]) -> str | None:
    for classifier in classifiers:
        if isinstance(classifier, str) and classifier.startswith("License ::"):
            tail = classifier.split("::")[-1].strip()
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
    return "HIGH"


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


def _package_matches(record: dict, package_name: str, ecosystem: str) -> bool:
    record_name = str(record.get("package_name") or "").lower()
    record_ecosystem = str(record.get("ecosystem") or "").lower()
    if record_name and record_name != package_name.lower():
        return False
    if record_ecosystem and record_ecosystem != ecosystem.lower():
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
    candidates = [value for value in fixes if value and value != "*" and parse_semver(value) > current]
    if not candidates:
        return None
    return max(candidates, key=parse_semver)


def _extract_fixed_versions(payload: dict) -> list[str]:
    fixed = [
        clean_version(str(record["fixed"]))
        for record in _affected_ranges(payload)
        if record.get("fixed")
    ]
    return sorted({value for value in fixed if value and value != "*"}, key=parse_semver)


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


async def query_osv_batch(
    packages: list[PackageSpec], client: httpx.AsyncClient
) -> dict[tuple[str, str], list[dict]]:
    """Query OSV for every pinned package and hydrate the top vuln details.

    The mapping key is ``(package_name, ecosystem)``.
    """
    results: dict[tuple[str, str], list[dict]] = {
        (pkg.name, pkg.ecosystem): [] for pkg in packages
    }
    queried = [pkg for pkg in packages if pkg.version and pkg.version != "*"]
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
        if response.status_code != 200:
            return results
        payload = response.json()
    except Exception:
        return results
    if not isinstance(payload, dict):
        return results

    per_package_ids: dict[tuple[str, str], list[str]] = {}
    ordered_ids: list[str] = []
    batch_results = payload.get("results") or []
    for pkg, entry in zip(queried, batch_results):
        ids: list[str] = []
        if isinstance(entry, dict):
            for vuln in entry.get("vulns") or []:
                if isinstance(vuln, dict):
                    vuln_id = vuln.get("id")
                    if isinstance(vuln_id, str) and vuln_id and vuln_id not in ids:
                        ids.append(vuln_id)
        per_package_ids[(pkg.name, pkg.ecosystem)] = ids
        for vuln_id in ids:
            if vuln_id not in ordered_ids:
                ordered_ids.append(vuln_id)

    top_ids = ordered_ids[:MAX_VULN_DETAILS]
    if not top_ids:
        return results
    details = await asyncio.gather(
        *(_fetch_vuln_detail(client, vuln_id) for vuln_id in top_ids),
        return_exceptions=True,
    )
    hydrated: dict[str, dict] = {}
    for vuln_id, detail in zip(top_ids, details):
        if isinstance(detail, dict):
            hydrated[vuln_id] = detail
    for key, ids in per_package_ids.items():
        results[key] = [hydrated[vuln_id] for vuln_id in ids if vuln_id in hydrated]
    return results


def _registry_fallback(pkg: PackageSpec, error: str | None = None) -> dict:
    return {
        "name": pkg.name,
        "ecosystem": pkg.ecosystem,
        "latest_version": None,
        "license": None,
        "deprecated": None,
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
            deprecated = data.get("deprecated")
            return {
                "name": pkg.name,
                "ecosystem": "npm",
                "latest_version": data.get("version"),
                "license": _normalize_license(data.get("license")),
                "deprecated": deprecated.strip() if isinstance(deprecated, str) and deprecated.strip() else (
                    "deprecated" if deprecated is True else None
                ),
                "error": None,
            }

        url = f"{PYPI_REGISTRY_URL}/{quote(pkg.name, safe='')}/json"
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
                deprecated = classifier.split("::")[-1].strip() or "deprecated"
                break
        return {
            "name": pkg.name,
            "ecosystem": "pypi",
            "latest_version": info.get("version"),
            "license": license_name,
            "deprecated": deprecated,
            "error": None,
        }
    except Exception as exc:
        return _registry_fallback(pkg, f"registry lookup failed ({type(exc).__name__})")


def _install_command(ecosystem: str, name: str, version: str | None) -> str:
    if not version or version == "*":
        return f"npm install {name}" if ecosystem == "npm" else f"pip install {name}"
    if ecosystem == "npm":
        return f"npm install {name}@{version}"
    return f"pip install {name}=={version}"


def _is_prerelease(version: str | None) -> bool:
    return bool(version and re.search(r"-[0-9A-Za-z]", str(version)))


def _minimal_safe_version(current: str, latest: str | None, fixed: list[str]) -> str:
    """Earliest stable release that clears every applicable advisory.

    Prefers the highest fix on the current major so a security patch does not become a
    major upgrade; a cross-major fix is used only when nothing on the current major
    clears the finding. With no advisory, the latest release on the current major wins.
    """
    if not current or current == "*":
        return latest or "*"
    current_triple = parse_semver(current)
    stable = [value for value in fixed if value and not _is_prerelease(value)]
    candidates = [value for value in stable if parse_semver(value) > current_triple]
    same_major = [
        value for value in candidates if parse_semver(value)[0] == current_triple[0]
    ]
    if same_major:
        return max(same_major, key=parse_semver)
    if candidates:
        return min(candidates, key=parse_semver)
    if latest and not _is_prerelease(latest):
        latest_triple = parse_semver(latest)
        if latest_triple > current_triple and latest_triple[0] == current_triple[0]:
            return latest
    return current


def _aggregate_commands(rows: list[dict], key: str) -> dict[str, str]:
    npm: list[str] = []
    pypi: list[str] = []
    for row in sorted(rows, key=lambda item: item["name"]):
        version = row.get(key)
        if not version or version == "*":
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
        row["name"]: row for row in packages_analysis if isinstance(row, dict) and row.get("name")
    }


def _pin_resolution(package: str, target: str) -> dict:
    return {
        "action": "pin_safe_minor",
        "label": f"Pin {package} to {target or 'the current version'}",
        "target_version": target or "*",
    }


def _rollback_resolution(current: str) -> dict:
    return {
        "action": "rollback",
        "label": f"Keep {current}" if current and current != "*" else "Keep the current version",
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
        "label": f"Swap to {replacement}",
        "target_version": replacement,
    }


def _exact_major_target(row: dict | None, major: int) -> str:
    """Latest version on ``major``, otherwise ``<major>.0.0``."""
    latest = (row or {}).get("latest_version")
    if latest and parse_semver(latest)[0] == major:
        return latest
    return f"{major}.0.0"


def _at_least_target(row: dict | None, minimum_major: int) -> str:
    """Latest version at or above ``minimum_major``, otherwise a floor version."""
    latest = (row or {}).get("latest_version")
    if latest and parse_semver(latest)[0] >= minimum_major:
        return latest
    return f"{minimum_major}.0.0"


def _peer_conflict(
    conflict_id: str,
    package: str,
    message: str,
    current: str,
    target: str,
    row: dict | None = None,
) -> dict:
    resolutions = [_pin_resolution(package, target or current)]
    if row is not None:
        swap = _swap_resolution(row)
        if swap:
            resolutions.append(swap)
    resolutions.append(_rollback_resolution(current))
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
) -> list[dict]:
    """Deterministic peer-dependency and policy conflict detection."""
    current, effective = _version_map(packages_analysis, staged_upgrades)
    lookup = _analysis_by_name(packages_analysis)
    conflicts: list[dict] = []

    def version(name: str) -> str | None:
        value = effective.get(name)
        return value if value and value != "*" else None

    react = version("react")
    react_dom = version("react-dom")
    if react and react_dom:
        react_major = parse_semver(react)[0]
        dom_major = parse_semver(react_dom)[0]
        if react_major != dom_major:
            current_dom = current.get("react-dom", "*")
            conflicts.append(
                _peer_conflict(
                    "peer:react:react-dom",
                    "react-dom",
                    f"react {react} needs a matching react-dom; react-dom {react_dom} "
                    f"targets major {dom_major}.",
                    current_dom,
                    _exact_major_target(lookup.get("react-dom"), react_major),
                    lookup.get("react-dom"),
                )
            )

    next_version = version("next")
    if next_version and react:
        next_major = parse_semver(next_version)[0]
        react_major = parse_semver(react)[0]
        if next_major >= 15 and react_major and react_major < 19:
            conflicts.append(
                _peer_conflict(
                    "peer:next:react",
                    "react",
                    f"next {next_version} requires react 19 or newer; react {react} is pinned lower.",
                    current.get("react", "*"),
                    _at_least_target(lookup.get("react"), 19),
                    lookup.get("react"),
                )
            )
        elif next_major == 14 and react_major >= 19:
            latest_next = (lookup.get("next") or {}).get("latest_version")
            target_next = (
                latest_next
                if latest_next and parse_semver(latest_next)[0] <= 14
                else current.get("next", "*")
            )
            conflicts.append(
                _peer_conflict(
                    "peer:next:react",
                    "next",
                    f"next {next_version} does not support react {react}; pin next 14.x or "
                    "upgrade next with react 19.",
                    current.get("next", "*"),
                    target_next,
                    lookup.get("next"),
                )
            )

    fastapi_version = version("fastapi")
    pydantic_version = version("pydantic")
    if fastapi_version and pydantic_version:
        fastapi_minor = parse_semver(fastapi_version)[:2]
        pydantic_major = parse_semver(pydantic_version)[0]
        if pydantic_major < 2 and fastapi_minor >= (0, 100):
            conflicts.append(
                _peer_conflict(
                    "peer:fastapi:pydantic",
                    "pydantic",
                    f"fastapi {fastapi_version} requires pydantic 2.x; pydantic "
                    f"{pydantic_version} is legacy.",
                    current.get("pydantic", "*"),
                    _at_least_target(lookup.get("pydantic"), 2),
                    lookup.get("pydantic"),
                )
            )
        elif pydantic_major >= 2 and fastapi_minor < (0, 100):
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
                    current.get("fastapi", "*"),
                    target_fastapi,
                    lookup.get("fastapi"),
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
                    current.get("@types/react", "*"),
                    _exact_major_target(lookup.get("@types/react"), react_major),
                    lookup.get("@types/react"),
                )
            )

    typescript = version("typescript")
    if typescript:
        ts_major = parse_semver(typescript)[0]
        for name, value in effective.items():
            if not name.startswith("@typescript-eslint/") or not value or value == "*":
                continue
            eslint_major = parse_semver(value)[0]
            if ts_major and eslint_major and ts_major != eslint_major:
                latest_plugin = (lookup.get(name) or {}).get("latest_version")
                target_plugin = (
                    latest_plugin
                    if latest_plugin and parse_semver(latest_plugin)[0] >= ts_major
                    else current.get(name, "*")
                )
                conflicts.append(
                    _peer_conflict(
                        f"peer:typescript:{name}",
                        name,
                        f"{name} {value} is on the {eslint_major}.x line while typescript is "
                        f"{typescript}; align the plugin with a release that supports "
                        f"typescript {ts_major}.x.",
                        current.get(name, "*"),
                        target_plugin,
                        lookup.get(name),
                    )
                )

    if zero_breaking:
        for name, staged_version in (staged_upgrades or {}).items():
            if not isinstance(name, str) or not isinstance(staged_version, str):
                continue
            if not staged_version.strip():
                continue
            row = lookup.get(name)
            if row is None:
                continue
            current_version = row.get("current_version") or "*"
            if current_version == "*":
                continue
            target = clean_version(staged_version)
            if parse_semver(target)[0] <= parse_semver(current_version)[0]:
                continue
            safe_version = row.get("minimal_safe_version") or current_version
            resolutions = [
                {
                    "action": "pin_safe_minor",
                    "label": f"Pin {name} to {safe_version}",
                    "target_version": safe_version,
                }
            ]
            swap = _swap_resolution(row)
            if swap:
                resolutions.append(swap)
            resolutions.append(_rollback_resolution(current_version))
            conflicts.append(
                {
                    "id": f"major:{name}",
                    "package": name,
                    "kind": "MAJOR_BREAK",
                    "message": (
                        f"Staged {name} {target} crosses a major boundary from "
                        f"{current_version} while 'Zero Breaking Changes' is on."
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
            resolutions.append(
                {
                    "action": "rollback",
                    "label": f"Drop or replace {row['name']} ({row.get('license') or 'copyleft'})",
                    "target_version": row.get("current_version") or "*",
                }
            )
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


def _build_rows(
    packages: list[PackageSpec],
    osv_map: dict[tuple[str, str], list[dict]],
    registry: dict[str, dict],
) -> list[dict]:
    rows: list[dict] = []
    for pkg in packages:
        meta = registry.get(pkg.name) or _registry_fallback(pkg)
        vulns = list(osv_map.get((pkg.name, pkg.ecosystem)) or [])
        latest = meta.get("latest_version")
        current = pkg.version
        row_vulns: list[dict] = []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            ranges = vuln.get("ranges") or []
            fix = _applicable_fix(ranges, current) if ranges else vuln.get("fixed")
            row_vulns.append(
                {
                    "id": vuln.get("id"),
                    "cve": vuln.get("cve"),
                    "severity": vuln.get("severity"),
                    "summary": vuln.get("summary"),
                    "fixed": fix,
                }
            )
        fixed_versions = sorted(
            {vuln["fixed"] for vuln in row_vulns if vuln["fixed"]}, key=parse_semver
        )
        minimal_safe = _minimal_safe_version(current, latest, fixed_versions)

        severity_rank = 0
        for vuln in vulns:
            severity_rank = max(
                severity_rank,
                SEVERITY_ORDER.get(str(vuln.get("severity") or "").upper(), SEVERITY_ORDER["HIGH"]),
            )
        severity = SEVERITY_LABELS[severity_rank]

        alternative_map = CURATED_ALTERNATIVES.get(pkg.name)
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
            and parse_semver(latest)[0] > parse_semver(current)[0]
            and current != "*"
        )
        license_name = meta.get("license")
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
                "severity": severity,
                "alternative": alternative,
                "install_cmd_safe": _install_command(pkg.ecosystem, pkg.name, minimal_safe),
                "install_cmd_latest": _install_command(pkg.ecosystem, pkg.name, latest),
                "registry_error": meta.get("error"),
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
    try:
        if active_client is None:
            active_client = httpx.AsyncClient(follow_redirects=True)
        osv_map, registry_results = await asyncio.gather(
            query_osv_batch(packages, active_client),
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

    rows = _build_rows(packages, osv_map, registry)
    # With the policy on, the audit itself flags every suggested latest upgrade that
    # would cross a major boundary.
    proposed_upgrades = {
        row["name"]: row["latest_version"]
        for row in rows
        if row.get("major_bump") and row.get("latest_version")
    }
    conflicts = detect_conflicts(rows, proposed_upgrades, zero_breaking, block_copyleft)
    safety = _safety_score(rows, conflicts)
    total_cves = sum(len(row["vulns"]) for row in rows)
    critical_count = sum(
        1
        for row in rows
        for vuln in row["vulns"]
        if str(vuln.get("severity") or "").upper() == "CRITICAL"
    )
    high_count = sum(
        1
        for row in rows
        for vuln in row["vulns"]
        if str(vuln.get("severity") or "").upper() == "HIGH"
    )
    safe_commands = _aggregate_commands(rows, "minimal_safe_version")
    latest_commands = _aggregate_commands(rows, "latest_version")

    return {
        "packages": rows,
        "conflicts": conflicts,
        "safety_score": safety,
        "risk_score": 100 - safety,
        "grade": _grade(safety),
        "total_cves": total_cves,
        "critical_count": critical_count,
        "high_count": high_count,
        "deprecated_count": sum(1 for row in rows if row.get("deprecated")),
        "package_count": len(rows),
        "policy": {"zero_breaking": zero_breaking, "block_copyleft": block_copyleft},
        "upgrade_commands": {
            "safe_npm": safe_commands["npm"],
            "safe_pypi": safe_commands["pypi"],
            "latest_npm": latest_commands["npm"],
            "latest_pypi": latest_commands["pypi"],
        },
    }
