"""Lightweight package provenance and slopsquatting heuristics.

Checks package names surfaced by an AI agent against a curated allowlist of
popular packages using edit distance and confusable substitution patterns.
This is intentionally conservative: it flags *review*, not automatic blocks,
because a legitimate package can resemble a popular one.
"""

from __future__ import annotations

import re

from .models import Reason
from .static_intent import POPULAR_PACKAGES

_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
_SCOPE_PREFIX = re.compile(r"^@[^/]+/")
_VERSION_SUFFIX = re.compile(r"[=<>!~^].*$")


def _distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transposition)."""
    if abs(len(a) - len(b)) > 3:
        return 4
    prev2 = None
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and prev2 is not None and ca == b[j - 2] and a[i - 2] == cb:
                val = min(val, prev2[j - 2] + 1)
            curr.append(val)
        prev2, prev = prev, curr
    return prev[-1]


def normalize_package(raw: str) -> str:
    name = _VERSION_SUFFIX.sub("", raw.strip()).lower()
    name = _SCOPE_PREFIX.sub("", name)
    return name


def check_packages(names: list[str]) -> tuple[list[Reason], list[str]]:
    reasons: list[Reason] = []
    flagged: list[str] = []

    for raw in names:
        name = normalize_package(raw)
        if not name or name in POPULAR_PACKAGES:
            continue
        folded = name.replace("-", "").replace("_", "").replace(".", "")
        best_dist = 4
        best_match = ""
        for popular in POPULAR_PACKAGES:
            d = _distance(folded, popular)
            if d < best_dist:
                best_dist, best_match = d, popular
        confusable = folded.replace("rn", "m").translate(_CONFUSABLES)
        if best_dist <= (2 if len(folded) >= 9 else 1) or confusable in POPULAR_PACKAGES:
            flagged.append(raw)
            reasons.append(
                Reason(
                    code="PKG_TYPOSQUAT_CANDIDATE",
                    category="supply_chain",
                    detail=f"'{raw}' closely resembles popular package '{best_match}' (slopsquatting risk)",
                    weight=45,
                )
            )
        elif confusable != folded and any(
            _distance(confusable, p) <= 1 for p in POPULAR_PACKAGES
        ):
            flagged.append(raw)
            reasons.append(
                Reason(
                    code="PKG_CONFUSABLE_NAME",
                    category="supply_chain",
                    detail=f"'{raw}' uses confusable characters resembling a popular package",
                    weight=50,
                )
            )

    if reasons:
        reasons.append(
            Reason(
                code="PKG_PROVENANCE_VERIFY",
                category="supply_chain",
                detail="Verify publisher identity, package age, and download counts before installation",
                weight=0,
            )
        )
    return reasons, sorted(set(flagged))
