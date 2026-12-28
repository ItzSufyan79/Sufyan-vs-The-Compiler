"""Lightweight public package-registry metadata checks (PyPI + npm).

Free, keyless JSON endpoints with a short timeout and in-memory TTL cache.
Failures and offline mode never produce a false ALLOW: they degrade to a REVIEW
reason (`REGISTRY_OFFLINE`) so the human/sandbox remains the decision point.

Signals: package existence, age since first publication, download/adoption
counts, and presence of a source repository. All reasons are explainable.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from .models import Reason

PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}"

FETCH_TIMEOUT = 1.5
CACHE_TTL = 900.0  # 15 minutes

NOT_FOUND = object()  # Sentinel: registry answered 404 (package truly absent)
Fetcher = Callable[[str], dict | object | None]


@dataclass
class RegistryMeta:
    ecosystem: str
    name: str
    exists: bool
    created_at: str | None = None
    downloads: int = 0
    repository: str | None = None
    offline: bool = False


def default_fetcher(url: str) -> dict | object | None:
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "Caveatix/0.2"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
            return json.loads(resp.read(256_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return NOT_FOUND
        return None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


_CACHE: dict[tuple[str, str], tuple[float, RegistryMeta]] = {}


def _parse(ecosystem: str, name: str, data: dict | object | None) -> RegistryMeta:
    if data is NOT_FOUND:
        return RegistryMeta(ecosystem=ecosystem, name=name, exists=False, offline=False)
    if data is None or not isinstance(data, dict):
        return RegistryMeta(ecosystem=ecosystem, name=name, exists=False, offline=True)
    if ecosystem == "pypi":
        info = data.get("info") or {}
        urls = data.get("urls") or []
        uploads = [u.get("upload_time_iso_8601") or u.get("upload_time") for u in urls]
        created = min([u for u in uploads if isinstance(u, str)], default=None)
        downloads = int((data.get("downloads") or {}).get("last_week") or 0)
        repo = info.get("project_urls") or {}
        repository = next((v for k, v in repo.items() if any(t in k.lower() for t in ("source", "repo", "github", "gitlab"))), None) or info.get("home_page")
        return RegistryMeta("pypi", name, True, created, downloads, repository)
    # npm
    created = (data.get("time") or {}).get("created")
    downloads = 0  # npm download counts require a separate endpoint; avoid extra calls
    repository = data.get("repository")
    if isinstance(repository, dict):
        repository = repository.get("url")
    return RegistryMeta("npm", name, True, created, downloads, repository if isinstance(repository, str) else None)


def check_package(
    name: str,
    ecosystem: str,
    *,
    fetcher: Fetcher | None = None,
    use_cache: bool = True,
) -> tuple[RegistryMeta, list[Reason]]:
    """Return metadata + explainable reasons for a public package name."""
    key = (ecosystem, name.lower())
    now = time.monotonic()
    if use_cache and key in _CACHE and now - _CACHE[key][0] < CACHE_TTL:
        meta = _CACHE[key][1]
    else:
        fn = fetcher or default_fetcher
        url = (PYPI_URL if ecosystem == "pypi" else NPM_URL).format(name=name)
        meta = _parse(ecosystem, name, fn(url))
        if use_cache:
            _CACHE[key] = (now, meta)

    reasons: list[Reason] = []
    if meta.offline:
        reasons.append(Reason(
            code="REGISTRY_OFFLINE",
            category="provenance",
            detail=f"Could not verify {ecosystem} package '{name}' against public registry; review manually",
            weight=35,
        ))
        return meta, reasons

    if not meta.exists:
        reasons.append(Reason(
            code="PKG_NOT_FOUND",
            category="provenance",
            detail=f"Package '{name}' does not exist on {ecosystem} (possible slopsquatting target)",
            weight=70,
        ))
        return meta, reasons

    if meta.created_at:
        try:
            created = datetime.fromisoformat(meta.created_at.replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created).days
            if age_days < 14:
                reasons.append(Reason(
                    code="PKG_VERY_NEW",
                    category="provenance",
                    detail=f"Package '{name}' is only {max(age_days, 0)} days old on {ecosystem}",
                    weight=45,
                ))
            elif age_days < 60:
                reasons.append(Reason(
                    code="PKG_NEW",
                    category="provenance",
                    detail=f"Package '{name}' is {age_days} days old on {ecosystem}",
                    weight=20,
                ))
        except ValueError:
            pass

    if ecosystem == "pypi" and 0 <= meta.downloads < 1000:
        reasons.append(Reason(
            code="PKG_LOW_ADOPTION",
            category="provenance",
            detail=f"Package '{name}' has only {meta.downloads} weekly downloads",
            weight=35,
        ))
    if not meta.repository:
        reasons.append(Reason(
            code="PKG_NO_SOURCE",
            category="provenance",
            detail=f"Package '{name}' lists no public source repository",
            weight=15,
        ))

    return meta, reasons


def ecosystem_for_command(command: str) -> tuple[str, list[str]]:
    """Extract (ecosystem, public package names) from an install command."""
    import re
    low = command.lower()
    ecosystem = "npm" if re.search(r"\b(?:npm|yarn|pnpm)\s+(?:install|add|i)\b", low) else "pypi"
    pattern = r"(?:pip3?|npm|yarn|pnpm|poetry|uv)\s+(?:install|add|i)\s+([^\s;&|]+)"
    names: list[str] = []
    for token in re.findall(pattern, command, re.IGNORECASE):
        # Skip local paths, URLs, and version specifiers for metadata lookup.
        if token.startswith((".", "/", "~", "http", "git+", "-")):
            continue
        clean = token.split("==")[0].split("@")[0].strip()
        if clean and re.fullmatch(r"[A-Za-z0-9_.-]+", clean) and "." not in clean.replace("-", ""):
            names.append(clean)
    return ecosystem, names
