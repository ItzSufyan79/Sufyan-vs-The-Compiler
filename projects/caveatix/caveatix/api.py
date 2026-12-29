"""FastAPI verdict service and append-only JSONL audit log."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from . import __version__
from .engine import GateEngine
from .models import Capabilities, ScanKind, ScanRequest, ScanResult
from . import trust_store

DEFAULT_AUDIT = Path(os.environ.get("CAVEATIX_AUDIT_LOG", "caveatix-audit.jsonl"))

app = FastAPI(title="Caveatix", version=__version__, description="Pre-execution security gate for AI agents, MCP tools, and packages")
engine = GateEngine(dynamic=os.environ.get("CAVEATIX_DYNAMIC", "1") != "0")


class ApprovalRequest(BaseModel):
    approved_by: str
    note: str = ""
    remember: bool = True  # One-time human approval becomes a scoped trust grant.


class AutoDecisionRequest(BaseModel):
    """Decision produced automatically (model auto-reviewer or deterministic policy)."""

    verdict_id: str
    effect: str  # "allow" | "deny"
    reason: str = ""
    model: str = ""
    source: str = "model"
    action: str = ""
    session_id: str = ""


def _append_audit(record: dict) -> None:
    DEFAULT_AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with DEFAULT_AUDIT.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "dynamic": engine.dynamic}


@app.post("/scan", response_model=ScanResult)
def scan(req: ScanRequest) -> ScanResult:
    result = engine.scan(req)
    _append_audit({"event": "scan", "request": req.model_dump(), "result": result.model_dump()})
    return result


@app.post("/auto-decision")
def auto_decision(body: AutoDecisionRequest) -> dict:
    """Record an automated allow/deny decision (used by the OpenCode auto-reviewer)."""
    if body.effect not in {"allow", "deny"}:
        raise HTTPException(status_code=400, detail="effect must be 'allow' or 'deny'")
    record = {
        "event": "auto_decision",
        "verdict_id": body.verdict_id,
        "effect": body.effect,
        "reason": body.reason,
        "model": body.model,
        "source": body.source,
        "action": body.action,
        "session_id": body.session_id,
        "approved_by": "caveatix-auto-model" if body.source in {"model", "local-model"} else f"caveatix-auto-{body.source}",
        "remember": False,
    }
    _append_audit(record)
    return {"status": "recorded", **record}


@app.get("/audit", response_model=list[dict])
def audit(limit: int = 50) -> list[dict]:
    if not DEFAULT_AUDIT.exists():
        return []
    lines = DEFAULT_AUDIT.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines[-max(1, min(limit, 500)):]:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


@app.get("/audit/{verdict_id}")
def get_verdict(verdict_id: str) -> dict:
    for record in reversed(audit(limit=500)):
        res = record.get("result", {})
        if res.get("id") == verdict_id:
            return record
    raise HTTPException(status_code=404, detail="verdict not found")


@app.post("/approve/{verdict_id}")
def approve(verdict_id: str, body: ApprovalRequest) -> dict:
    record = get_verdict(verdict_id)
    if record["result"]["verdict"] != "review":
        raise HTTPException(status_code=409, detail="only review-verdicts can be approved")
    approval = {"event": "approval", "verdict_id": verdict_id, **body.model_dump()}
    req_data = record.get("request") or {}
    grant = None
    if body.remember and req_data.get("kind") in {"mcp_tool", "command"}:
        req = ScanRequest(**req_data)
        caps = Capabilities(**(record["result"].get("capabilities") or {}))
        grant = trust_store.grant_trust(req, caps, approved_by=body.approved_by, note=body.note)
        approval["trust_grant_id"] = grant["id"]
        approval["subject"] = grant["subject"]
    _append_audit(approval)
    return {"status": "approved", **approval}


@app.post("/deny/{verdict_id}")
def deny(verdict_id: str, body: ApprovalRequest) -> dict:
    """Human says 'never allow this toolkit/action' -> persistent deny rule."""
    record = get_verdict(verdict_id)
    if record["result"]["verdict"] != "review":
        raise HTTPException(status_code=409, detail="only review-verdicts can be denied")
    req_data = record.get("request") or {}
    rule = None
    if req_data.get("kind") in {"mcp_tool", "command"}:
        rule = trust_store.deny_trust(
            trust_store.subject_key(ScanRequest(**req_data)),
            approved_by=body.approved_by,
            note=body.note,
        )
    denial = {"event": "denial", "verdict_id": verdict_id, "remember": body.remember,
              "approved_by": body.approved_by, "note": body.note, "rule_id": rule["id"] if rule else None}
    _append_audit(denial)
    return {"status": "denied", **denial}


@app.get("/trust")
def list_trust() -> list[dict]:
    return trust_store.list_grants()


@app.post("/trust/revoke")
def revoke_trust(body: dict) -> dict:
    grant_id = body.get("grant_id")
    subject = body.get("subject")
    revoked = None
    if grant_id:
        revoked = trust_store.revoke_trust(grant_id, approved_by=body.get("approved_by", "human"))
    elif subject:
        revoked = trust_store.revoke_subject(subject, approved_by=body.get("approved_by", "human"))
    else:
        raise HTTPException(status_code=400, detail="grant_id or subject required")
    _append_audit({"event": "trust_revoke", "record": revoked})
    return {"status": "revoked", "record": revoked}


@app.get("/kinds")
def kinds() -> list[str]:
    return [k.value for k in ScanKind]
