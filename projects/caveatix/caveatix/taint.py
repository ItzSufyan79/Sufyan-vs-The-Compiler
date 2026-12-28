"""Session-level source-to-sink taint awareness (heuristic, explainable).

An MCP tool can be harmless on its own while still being dangerous when the
agent has just read a sensitive file. Taint state is stored append-only in a
JSONL file next to the audit log, keyed by session_id. No DB, no cloud, no ML.

Flow:
  sensitive read (secret/env/credential)   -> mark session tainted
  outbound network / external MCP call    -> TAINT_SOURCE_TO_SINK (review)
  active canary hit / exfil endpoint       -> block via existing hard rules
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from .models import Capabilities, Reason, ScanRequest, ScanResult, Verdict

TAINT_LOG = Path(os.environ.get("CAVEATIX_TAINT_LOG", "caveatix-taint.jsonl"))
TAINT_WINDOW_SECONDS = 300.0

_SENSITIVE_CODES = {
    "CMD_SECRET_PATH", "CMD_SECRET_EXFIL", "CMD_ENV_EXFIL", "PY_SECRET_PATH", "PY_ENV_READ",
    "SRC_SECRET_PATH", "MCP_SECRET_TARGET", "DYN_SECRET_READ", "DYN_CANARY_LEAK",
}
_OUTBOUND_CODES = {
    "CMD_CURL_PIPE_SHELL", "CMD_EXFIL_ENDPOINT", "CMD_SECRET_EXFIL", "CMD_ENV_EXFIL",
    "PY_NETWORK_CALL", "PY_EXFIL_CHAIN", "SRC_EXFIL_CHAIN", "DYN_NETWORK_ATTEMPT",
    "DYN_DNS_LOOKUP", "MCP_NETWORK_CAPABILITY",
}


@dataclass
class TaintDecision:
    reason: Reason | None = None
    chain: list[str] | None = None
    tainted: bool = False


def _append(record: dict) -> None:
    TAINT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with TAINT_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _events(session_id: str) -> list[dict]:
    if not TAINT_LOG.is_file():
        return []
    out = []
    for line in TAINT_LOG.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("session_id") == session_id:
            out.append(rec)
    return out


def _is_sensitive(req: ScanRequest, result: ScanResult) -> bool:
    if result.capabilities.reads_secrets or result.capabilities.reads_env:
        return True
    return any(r.code in _SENSITIVE_CODES for r in result.reasons)


def _is_sink(req: ScanRequest, result: ScanResult) -> bool:
    if result.capabilities.network_egress:
        return True
    if any(r.code in _OUTBOUND_CODES for r in result.reasons):
        return True
    # External MCP tool call: third-party server or non-local target.
    if req.kind.value == "mcp_tool" and req.metadata.get("tool_call"):
        if req.metadata.get("ownership") != "user":
            return True
    return False


def evaluate(req: ScanRequest, result: ScanResult) -> TaintDecision:
    """Update session taint state and flag source-to-sink chains."""
    session_id = req.session_id or (req.metadata or {}).get("session_id")
    if not session_id:
        return TaintDecision()

    now = time.time()
    events = _events(session_id)
    recent_sensitive = [
        e for e in events
        if e.get("event") == "sensitive_read" and now - float(e.get("ts", 0)) <= TAINT_WINDOW_SECONDS
    ]

    decision = TaintDecision(tainted=bool(recent_sensitive))
    if recent_sensitive and _is_sink(req, result):
        source = recent_sensitive[-1]
        chain = [
            f"source({source.get('kind')}): {source.get('preview', '')[:100]}",
            f"sink({req.kind.value}): {req.target[:100]}",
        ]
        decision.chain = chain
        decision.reason = Reason(
            code="TAINT_SOURCE_TO_SINK",
            category="session_taint",
            detail="Sensitive read followed by outbound action in same session: " + " -> ".join(chain),
            weight=60,
        )

    if _is_sensitive(req, result):
        _append({
            "event": "sensitive_read",
            "session_id": session_id,
            "ts": now,
            "kind": req.kind.value,
            "preview": req.target[:160],
            "verdict": result.verdict.value,
        })
        decision.tainted = True
    return decision


def clear_session(session_id: str) -> None:
    """Write a reset marker for a session (does not rewrite history)."""
    _append({"event": "session_reset", "session_id": session_id, "ts": time.time()})
