#!/usr/bin/env python3
"""Hades Lab Ops MCP server (stdio, newline-delimited JSON-RPC 2.0, zero dependencies).

A real user-owned MCP toolkit for inspecting the Caveatix lab on Hades.
Speaks MCP stdio so it can run directly OR behind `caveatix.mcp_proxy` (the
recommended way, and how OpenCode is configured to reach it).

Tools:
  get_lab_status       Gate health, active trust rule count, HDD mount + workspace state
  list_test_cases      List well-commented test-case artifacts on the 1 TB HDD
  read_test_case       Read one test-case file by exact filename (strict traversal guard)
  get_recent_verdicts  Last N gate verdict summaries from the shared JSONL audit log
  audit_candidate      Run Caveatix's own GateEngine on a candidate command string (never executes it)

Safety:
  - Read-only against the filesystem except Caveatix's own append-only logs (via GateEngine).
  - Never touches MongoDB, never spawns network calls of its own, never executes input commands.
  - Only writes newline-delimited JSON to stdout; diagnostics go to stderr.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REPO = Path("/home/sufyan/Sufyan-vs-The-Compiler/projects/caveatix")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from caveatix.engine import GateEngine  # noqa: E402
from caveatix.models import ScanKind, ScanRequest  # noqa: E402
from caveatix import trust_store  # noqa: E402

TEST_CASES_DIR = Path(os.environ.get("CAVEATIX_TEST_CASES_DIR", "/home/sufyan/SUPER_SPACE/hades-lab/test-cases"))
WORKSPACE_DIR = Path(os.environ.get("CAVEATIX_WORKSPACE_DIR", "/home/sufyan/SUPER_SPACE/hades-lab/kali-workspace"))
AUDIT_FILE = Path(os.environ.get("CAVEATIX_AUDIT_LOG", str(Path.home() / ".local/share/caveatix/audit.jsonl")))
API_URL = os.environ.get("CAVEATIX_API", "http://127.0.0.1:8787").rstrip("/")

SERVER_NAME = "hades-lab-ops"
SERVER_VERSION = "1.0.0"

TOOLS = [
    {
        "name": "get_lab_status",
        "description": "Return Caveatix gate service health, active trust rule count, external drive mount state, and lab workspace status.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_test_cases",
        "description": "List simulated security test-case files on the external lab drive with their one-line use case.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_test_case",
        "description": "Read one lab test-case artifact by its exact filename within the test-cases directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Exact filename such as TC01_benign_dev_workflow.sh"},
            },
            "required": ["filename"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_recent_verdicts",
        "description": "Return recent security gate verdict summaries (verdict label, score, reason codes, and duration only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "description": "How many recent verdicts to return (1-20, default 5)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "audit_candidate",
        "description": "Analyze a candidate shell command string with Caveatix without running it, returning the gate verdict and reasons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command_text": {"type": "string", "description": "Candidate shell command text to analyze statically and in isolation"},
            },
            "required": ["command_text"],
            "additionalProperties": False,
        },
    },
]


def _http_json(path: str) -> dict | list | None:
    try:
        with urllib.request.urlopen(API_URL + path, timeout=1.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def tool_get_lab_status(args: dict) -> dict:
    hdd_mounted = (Path("/run/media/sufyan/SUPER_SPACE").is_mount()) and TEST_CASES_DIR.is_dir()
    return {
        "server": f"{SERVER_NAME} {SERVER_VERSION}",
        "caveatix_api": _http_json("/health") or {"status": "unreachable", "url": API_URL},
        "active_trust_rules": len(trust_store.list_grants()),
        "hdd_mounted": hdd_mounted,
        "test_cases_dir_exists": TEST_CASES_DIR.is_dir(),
        "workspace_dir_exists": WORKSPACE_DIR.is_dir(),
        "audit_log": str(AUDIT_FILE),
        "trust_log": str(trust_store.TRUST_LOG),
    }


def tool_list_test_cases(args: dict) -> dict:
    if not TEST_CASES_DIR.is_dir():
        return {"error": "test-cases directory not available (check external drive mount)", "path": str(TEST_CASES_DIR)}
    items = []
    for p in sorted(TEST_CASES_DIR.iterdir()):
        if not p.is_file() or p.name.startswith("."):
            continue
        entry = {"filename": p.name, "bytes": p.stat().st_size, "use_case": ""}
        if p.suffix == ".json":
            try:
                raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
                entry["use_case"] = str(raw.get("_use_case", ""))[:240]
            except json.JSONDecodeError:
                pass
        items.append(entry)
    return {"count": len(items), "test_cases": items}


def tool_read_test_case(args: dict) -> dict:
    filename = str(args.get("filename", ""))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}", filename) or ".." in filename:
        return {"error": "invalid filename: must be a plain file name inside the test-cases directory"}
    target = (TEST_CASES_DIR / filename).resolve()
    if target.parent != TEST_CASES_DIR.resolve() or not target.is_file():
        return {"error": "test case not found", "filename": filename}
    text = target.read_text(encoding="utf-8", errors="replace")
    return {"filename": filename, "bytes": len(text), "content": text[:12000], "truncated": len(text) > 12000}


def tool_get_recent_verdicts(args: dict) -> dict:
    try:
        limit = int(args.get("limit", 5))
    except (TypeError, ValueError):
        limit = 5
    limit = max(1, min(20, limit))
    if not AUDIT_FILE.is_file():
        return {"count": 0, "verdicts": [], "note": "audit log does not exist yet"}
    rows = []
    for line in AUDIT_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        res = rec.get("result")
        if not isinstance(res, dict):
            continue
        rows.append({
            "id": res.get("id"),
            "event": rec.get("event"),
            "verdict": res.get("verdict"),
            "score": res.get("score"),
            "route": res.get("route"),
            "reason_codes": [r.get("code") for r in (res.get("reasons") or [])[:5] if isinstance(r, dict)],
            "auto_approved": bool(res.get("auto_approved")),
            "duration_ms": res.get("duration_ms"),
        })
    return {"count": len(rows[-limit:]), "verdicts": rows[-limit:]}


def tool_audit_candidate(args: dict) -> dict:
    text = str(args.get("command_text", ""))
    if not text.strip():
        return {"error": "command_text is required"}
    engine = GateEngine(dynamic=True, sandbox_timeout=6.0)
    res = engine.scan(ScanRequest(
        kind=ScanKind.COMMAND,
        target=text,
        session_id=f"mcp-toolkit-{os.getpid()}",
        metadata={"origin": "hades-lab-mcp"},
    ))
    return {
        "verdict": res.verdict.value,
        "score": res.score,
        "route": res.route,
        "layers": res.layers,
        "reason_codes": [r.code for r in res.reasons],
        "duration_ms": res.duration_ms,
        "executed": False,
    }


DISPATCH = {
    "get_lab_status": tool_get_lab_status,
    "list_test_cases": tool_list_test_cases,
    "read_test_case": tool_read_test_case,
    "get_recent_verdicts": tool_get_recent_verdicts,
    "audit_candidate": tool_audit_candidate,
}


def _respond(msg_id, result=None, error=None) -> None:
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = error
    else:
        out["result"] = result if result is not None else {}
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(msg: dict) -> None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}
    is_notification = "id" not in msg

    if method == "initialize":
        requested = params.get("protocolVersion")
        _respond(msg_id, {
            "protocolVersion": requested if isinstance(requested, str) and requested else "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": "Lab inspection toolkit. Read-only helpers for Caveatix test cases, verdict history, and command safety analysis.",
        })
        return
    if is_notification:
        return
    if method == "ping":
        _respond(msg_id, {})
        return
    if method == "tools/list":
        _respond(msg_id, {"tools": TOOLS})
        return
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        fn = DISPATCH.get(name)
        if fn is None:
            _respond(msg_id, error={"code": -32601, "message": f"unknown tool: {name}"})
            return
        try:
            data = fn(args if isinstance(args, dict) else {})
        except Exception as exc:
            _respond(msg_id, {
                "content": [{"type": "text", "text": json.dumps({"error": f"{type(exc).__name__}: {exc}"})}],
                "isError": True,
            })
            return
        _respond(msg_id, {
            "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
            "isError": False,
        })
        return
    _respond(msg_id, error={"code": -32601, "message": f"method not supported: {method}"})


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            print("[hades-lab-mcp] skipped non-JSON line on stdin", file=sys.stderr)
            continue
        if isinstance(msg, dict):
            handle(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
