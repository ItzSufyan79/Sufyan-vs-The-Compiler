"""Notification payloads for REVIEW verdicts (Tailscale / phone / Hades).

No external service required: the payload contains the exact one-tap approve
and deny commands. Callers (API server, MCP proxy, future MODO bridge) can
forward it via a pluggable notifier callable without changing the gate.
"""

from __future__ import annotations

from typing import Any, Callable

Notifier = Callable[[dict[str, Any]], None]


def build_notification(verdict_id: str, verdict: str, reasons: list[str], *, route: str = "") -> dict[str, Any]:
    return {
        "event": "notification_required",
        "verdict_id": verdict_id,
        "verdict": verdict,
        "route": route,
        "signals": reasons,
        "approve": f"caveatix trust allow {verdict_id}",
        "deny": f"caveatix trust deny {verdict_id}",
        "api_approve": f"POST /approve/{verdict_id}",
        "api_deny": f"POST /deny/{verdict_id}",
    }


def dispatch(payload: dict[str, Any], notifier: Notifier | None = None) -> bool:
    """Call a configured notifier if present; return True when dispatched."""
    if notifier is None:
        return False
    try:
        notifier(payload)
        return True
    except Exception:
        return False
