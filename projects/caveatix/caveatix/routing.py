"""Layer 1 routing: choose the lightest defense layer that fits the threat.

Not every request belongs in a sandbox. A poisoned MCP description is text
manipulating an LLM; a slopsquatted package is a registry-metadata problem;
a routine `git status` needs no detonation at all. This module decides the
route *before* any expensive work happens, while Layer 1 rules still run on
every request so the verdict always names the exact signal that fired.
"""

from __future__ import annotations

import re

from .models import ScanKind, ScanRequest
from .policies import BENIGN_COMMAND_PATTERNS, SECRET_PATH_PATTERNS, find_destructive_rules

_COMMAND_CHAIN = re.compile(r"\s*(?:&&|\|\||;)\s*")
_PKG_INSTALL = re.compile(
    r"\b(?:pip3?|npm|yarn|pnpm|poetry|uv)\s+(?:install|add|i)\b",
    re.IGNORECASE,
)
_PKG_MANIFEST = ("package.json", "setup.py", "pyproject.toml", "setup.cfg", "requirements.txt")


class Route(str):
    FAST_ALLOW = "fast_allow"
    POLICY_GATE = "policy_gate"
    STATIC_ONLY = "static_only"
    REGISTRY_CHECK = "registry_check"
    DETONATE = "detonate"
    MCP_TEXT = "mcp_text"


def is_benign_command(command: str) -> bool:
    """True only when every chained segment matches the benign allowlist."""
    segments = [s.strip() for s in _COMMAND_CHAIN.split(command) if s.strip()]
    if not segments or len(segments) > 6:
        return False
    low = command.lower()
    # Never fast-allow secret reads or command-execution flags hidden in benign tools.
    if any(p in low for p in SECRET_PATH_PATTERNS):
        return False
    if re.search(r"-(?:exec|execdir|ok|okdir|delete)\b|\bprintenv\b", low):
        return False
    for seg in segments:
        # Substitutions, redirects, pipes, and backgrounding disqualify fast-path.
        if any(ch in seg for ch in ("$(", "`", "|", ">", "<")):
            return False
        if not any(re.match(pat, seg, re.IGNORECASE) for pat in BENIGN_COMMAND_PATTERNS):
            return False
    return True


def route_request(req: ScanRequest, *, dynamic: bool = True) -> str:
    """Return one of the Route values for this request."""
    if req.kind == ScanKind.MCP_TOOL:
        # Text-only surface: sandboxing cannot evaluate prompt injection.
        return Route.MCP_TEXT

    if req.kind == ScanKind.TRACE:
        return Route.DETONATE if dynamic else Route.STATIC_ONLY

    if req.kind == ScanKind.SOURCE:
        name = (req.name or "").lower()
        if name.endswith(_PKG_MANIFEST) or _PKG_INSTALL.search(req.target):
            return Route.REGISTRY_CHECK
        return Route.STATIC_ONLY

    # ScanKind.COMMAND
    if is_benign_command(req.target) and not find_destructive_rules(req.target):
        return Route.FAST_ALLOW
    if find_destructive_rules(req.target):
        # High-confidence local destruction: decide from rules, no sandbox needed.
        return Route.POLICY_GATE
    if _PKG_INSTALL.search(req.target):
        return Route.REGISTRY_CHECK
    return Route.DETONATE if dynamic else Route.STATIC_ONLY
