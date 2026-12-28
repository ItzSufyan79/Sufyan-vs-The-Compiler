"""FastAPI verdict service and append-only JSONL audit log."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from . import __version__
from .engine import GateEngine
from .models import ScanKind, ScanRequest, ScanResult

DEFAULT_AUDIT = Path(os.environ.get("CAVEATIX_AUDIT_LOG", "caveatix-audit.jsonl"))

app = FastAPI(title="Caveatix", version=__version__, description="Pre-execution security gate for AI agents, MCP tools, and packages")
engine = GateEngine(dynamic=os.environ.get("CAVEATIX_DYNAMIC", "1") != "0")


class ApprovalRequest(BaseModel):
    approved_by: str
    note: str = ""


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
    _append_audit(approval)
    return {"status": "approved", **approval}


@app.get("/kinds")
def kinds() -> list[str]:
    return [k.value for k in ScanKind]
