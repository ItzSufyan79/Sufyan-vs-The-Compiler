"""Local, append-only trust store: one-time human approval and persistent rules.

A user's own MCP toolkit or framework is unknown to Caveatix on first sight.
Rather than blocking it forever or prompting on every call, Caveatix asks once.
The human's answer becomes a scoped, hash-pinned grant (or deny rule) in a JSONL
store next to the audit log:

  - exact match on server command/path + canonical tool schema hash
    -> auto-ALLOW with reason TRUST_GRANT_MATCH (no further prompts)
  - any schema/capability change -> MCP_SCHEMA_RUGPULL -> one fresh prompt
    showing exactly what changed
  - deny/revoke -> persistent BLOCK until explicitly re-granted

No ML, no cloud, no database; every decision is auditable.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import Capabilities, Reason, ScanKind, ScanRequest, Verdict

TRUST_LOG = Path(os.environ.get("CAVEATIX_TRUST_LOG", "caveatix-trust.jsonl"))


@dataclass
class TrustDecision:
    verdict: Verdict | None = None
    reason: Reason | None = None
    auto_approved: bool = False
    grant: dict | None = None
    subject: str = ""
    detail: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _append(record: dict) -> dict:
    TRUST_LOG.parent.mkdir(parents=True, exist_ok=True)
    with TRUST_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def _read_all() -> list[dict]:
    if not TRUST_LOG.is_file():
        return []
    out = []
    for line in TRUST_LOG.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def subject_key(req: ScanRequest) -> str:
    """Stable identity for an MCP server, user-owned toolkit, or approved command."""
    meta = req.metadata or {}
    cmd = meta.get("server_command") or meta.get("server_path") or meta.get("subject")
    if cmd:
        return " ".join(str(cmd).split()).strip().lower()
    if req.kind == ScanKind.COMMAND:
        # Exact command identity: whitespace-normalized, SHA-256 pinned via canonical_tools().
        return "cmd:" + " ".join(req.target.split()).strip().lower()
    if req.name:
        return f"name:{req.name.strip().lower()}"
    return "target:" + hashlib.sha256(req.target.encode("utf-8")).hexdigest()[:16]


def is_user_owned(req: ScanRequest) -> bool:
    """Heuristic: local path under the user's home or explicit local marker."""
    meta = req.metadata or {}
    if meta.get("ownership") == "user":
        return True
    subject = subject_key(req)
    if any(p in subject for p in ("~/", "/home/", "/Users/", "./", "../", "localhost")):
        return True
    return not any(p in subject for p in ("npx ", "npm ", "uvx ", "pip ", "pypi.org", "registry.npmjs.org"))


def canonical_tools(spec: str) -> dict:
    """Extract canonical tool schemas from an MCP tools/list JSON response or spec."""
    try:
        obj = json.loads(spec)
    except json.JSONDecodeError:
        return {"schema_hash": hashlib.sha256(spec.encode("utf-8")).hexdigest(), "tools": {}}
    tools = []
    if isinstance(obj, dict):
        tools = obj.get("tools") or []
        # Tolerate full JSON-RPC / MCP response envelopes: {"result": {"tools": [...]}}.
        if not tools and isinstance(obj.get("result"), dict):
            tools = obj["result"].get("tools") or []
    if not isinstance(tools, list):
        tools = []
    per_tool: dict[str, str] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", ""))
        canonical = json.dumps({
            "name": name,
            "description": tool.get("description", ""),
            "inputSchema": tool.get("inputSchema", {}),
        }, sort_keys=True, ensure_ascii=False)
        per_tool[name] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    whole = hashlib.sha256(json.dumps(per_tool, sort_keys=True).encode("utf-8")).hexdigest()
    return {"schema_hash": whole, "tools": per_tool}


def latest_record(subject: str) -> dict | None:
    for record in reversed(_read_all()):
        if record.get("subject") == subject:
            return record
    return None


def list_grants() -> list[dict]:
    """Return currently active grants and deny rules (one state per subject)."""
    state: dict[str, dict] = {}
    for record in _read_all():
        sub = record.get("subject")
        if sub:
            state[sub] = record
    return [v for v in state.values() if v.get("action") in {"grant", "deny"}]


def resolve_trust(req: ScanRequest, caps: Capabilities) -> TrustDecision:
    """Compare this request against the active trust record for its subject."""
    subject = subject_key(req)
    schema = canonical_tools(req.target)
    record = latest_record(subject)
    owned = is_user_owned(req)

    if record is None:
        scope = "user-owned local toolkit" if owned else "third-party toolkit"
        return TrustDecision(
            verdict=Verdict.REVIEW,
            reason=Reason(
                code="TRUST_FIRST_USE",
                category="trust",
                detail=(
                    f"Unknown {scope} '{subject}'. Ask the human once to allow & remember "
                    f"or deny & remember (schema {schema['schema_hash'][:12]})."
                ),
                weight=40,
            ),
            subject=subject,
            detail=schema["schema_hash"],
        )

    action = record.get("action")
    if action == "deny":
        return TrustDecision(
            verdict=Verdict.BLOCK,
            reason=Reason(
                code="TRUST_DENIED",
                category="trust",
                detail=f"Previously denied by {record.get('approved_by', 'human')}: {subject}",
                weight=100,
            ),
            subject=subject,
        )
    if action == "revoke":
        return TrustDecision(
            verdict=Verdict.REVIEW,
            reason=Reason(
                code="TRUST_REVOKED",
                category="trust",
                detail=f"Trust grant {record.get('grant_id')} was revoked; approval required again",
                weight=50,
            ),
            subject=subject,
        )

    if action != "grant":
        return TrustDecision(subject=subject)

    if record.get("schema_hash") != schema["schema_hash"]:
        old_tools = record.get("tool_hashes") or {}
        new_tools = schema["tools"]
        added = sorted(set(new_tools) - set(old_tools))
        removed = sorted(set(old_tools) - set(new_tools))
        changed = sorted(k for k in set(new_tools) & set(old_tools) if new_tools[k] != old_tools[k])
        diff = ", ".join(
            part for part in (
                f"added=[{', '.join(added)}]" if added else "",
                f"removed=[{', '.join(removed)}]" if removed else "",
                f"modified=[{', '.join(changed)}]" if changed else "",
            ) if part
        ) or "tool definitions changed"
        return TrustDecision(
            verdict=Verdict.REVIEW,
            reason=Reason(
                code="MCP_SCHEMA_RUGPULL",
                category="trust",
                detail=f"Approved schema for '{subject}' changed ({diff}); re-approval required",
                weight=55,
            ),
            subject=subject,
            detail=diff,
        )

    # Optional capability escalation check.
    granted_caps = record.get("capabilities") or {}
    new_caps = {k for k, v in caps.model_dump().items() if v}
    escalated = sorted(c for c in new_caps if granted_caps.get(c) is False)
    if escalated:
        return TrustDecision(
            verdict=Verdict.REVIEW,
            reason=Reason(
                code="TRUST_CAPABILITY_ESCALATION",
                category="trust",
                detail=f"New capabilities on previously approved toolkit: {', '.join(escalated)}",
                weight=55,
            ),
            subject=subject,
        )

    return TrustDecision(
        verdict=Verdict.ALLOW,
        reason=Reason(
            code="TRUST_GRANT_MATCH",
            category="trust",
            detail=f"Approved once by {record.get('approved_by', 'human')} ({record.get('id')}); schema unchanged",
            weight=0,
        ),
        auto_approved=True,
        subject=subject,
        grant=record,
    )


def grant_trust(req: ScanRequest, caps: Capabilities, *, approved_by: str = "human", note: str = "") -> dict:
    subject = subject_key(req)
    schema = canonical_tools(req.target)
    granted_caps = caps.model_dump()
    return _append({
        "action": "grant",
        "id": uuid4().hex[:12],
        "subject": subject,
        "schema_hash": schema["schema_hash"],
        "tool_hashes": schema["tools"],
        "capabilities": granted_caps,
        "ownership": "user" if is_user_owned(req) else "third_party",
        "approved_by": approved_by,
        "note": note,
        "created_at": _now(),
    })


def deny_trust(subject: str, *, approved_by: str = "human", note: str = "") -> dict:
    return _append({
        "action": "deny",
        "id": uuid4().hex[:12],
        "subject": subject,
        "approved_by": approved_by,
        "note": note,
        "created_at": _now(),
    })


def revoke_trust(grant_id: str, *, approved_by: str = "human") -> dict | None:
    for record in reversed(_read_all()):
        if record.get("id") == grant_id and record.get("action") == "grant":
            return _append({
                "action": "revoke",
                "id": uuid4().hex[:12],
                "grant_id": grant_id,
                "subject": record["subject"],
                "approved_by": approved_by,
                "created_at": _now(),
            })
    return None


def revoke_subject(subject: str, *, approved_by: str = "human") -> dict:
    return _append({
        "action": "revoke",
        "id": uuid4().hex[:12],
        "subject": subject,
        "approved_by": approved_by,
        "created_at": _now(),
    })
