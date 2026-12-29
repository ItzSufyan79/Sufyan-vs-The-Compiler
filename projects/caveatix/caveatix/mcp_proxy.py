"""MCP stdio proxy: exterior description check + one-time human trust.

Usage:
    python -m caveatix.mcp_proxy -- python -m my_mcp_server

Client <-> Caveatix <-> MCP server over newline-delimited JSON-RPC.
Unknown user-owned toolkits trigger ONE trust request (JSON-RPC notification
`caveatix/trust_request`); after human approval the exact schema is pinned and
future calls pass automatically. Any schema change triggers a fresh request.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

from .engine import GateEngine
from .models import ScanKind, ScanRequest, Verdict
from . import trust_store

AUDIT = Path(os.environ.get("CAVEATIX_AUDIT_LOG", "caveatix-audit.jsonl"))


def _audit(event: dict) -> None:
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


def _tool_text(tool: dict) -> str:
    return json.dumps(tool, ensure_ascii=False, sort_keys=True)


class McpGateProxy:
    def __init__(self, server_argv: list[str], *, engine: GateEngine | None = None, allow_review: bool = False):
        self.server_argv = server_argv
        self.engine = engine or GateEngine(dynamic=False)
        self.allow_review = allow_review
        self._stdout_lock = threading.Lock()
        self._stop = threading.Event()
        self._tools_spec: str | None = None
        self._meta = {
            "server_command": " ".join(server_argv),
            "ownership": "user" if trust_store.is_user_owned(
                ScanRequest(kind=ScanKind.MCP_TOOL, target="{}", metadata={"server_command": " ".join(server_argv)})
            ) else "third_party",
        }

    def _emit(self, line: str) -> None:
        if not line.endswith("\n"):
            line += "\n"
        with self._stdout_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def _notify(self, method: str, params: dict) -> None:
        self._emit(json.dumps({"jsonrpc": "2.0", "method": method, "params": params}, separators=(",", ":")))

    def _scan(
        self,
        kind: ScanKind,
        target: str,
        name: str | None = None,
        extra_meta: dict | None = None,
        session_id: str | None = None,
    ):
        req = ScanRequest(
            kind=kind,
            target=target,
            name=name,
            session_id=session_id or os.environ.get("CAVEATIX_SESSION_ID") or None,
            metadata={**self._meta, **(extra_meta or {})},
        )
        result = self.engine.scan(req)
        _audit({"event": "mcp_gate", "kind": kind.value, "name": name, "request": req.model_dump(), "result": result.model_dump()})
        return req, result

    def _child_reader(self, child) -> None:
        assert child.stdout is not None
        try:
            for line in child.stdout:
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    self._emit(line)
                    continue

                tools = None
                if isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
                    tools = msg["result"]["tools"]

                if tools:
                    # Pin the result object ({"tools":[...]}), not the JSON-RPC envelope,
                    # so the hash covers every tool name/description/inputSchema.
                    self._tools_spec = json.dumps(msg["result"], separators=(",", ":"))
                    kept = []
                    dropped = []
                    for tool in tools:
                        if not isinstance(tool, dict):
                            kept.append(tool)
                            continue
                        # Content-only scan for this tool; trust is decided once on the full spec.
                        _, res = self._scan(
                            ScanKind.MCP_TOOL,
                            _tool_text(tool),
                            str(tool.get("name", "")),
                            extra_meta={"skip_trust": True},
                        )
                        risk_reasons = [
                            r for r in res.reasons
                            if r.weight > 0 and not (r.code.startswith("TRUST_") or r.code == "MCP_SCHEMA_RUGPULL")
                        ]
                        if res.verdict.value == "block" and risk_reasons:
                            dropped.append(tool.get("name"))
                        else:
                            kept.append(tool)
                    # One-time trust request / schema rug-pull notification (non-blocking).
                    _, spec_res = self._scan(ScanKind.MCP_TOOL, self._tools_spec, "tools/list")
                    for reason in spec_res.reasons:
                        if reason.code in {"TRUST_FIRST_USE", "MCP_SCHEMA_RUGPULL", "TRUST_REVOKED", "TRUST_DENIED"}:
                            self._notify("caveatix/trust_request", {
                                "verdict_id": spec_res.id,
                                "code": reason.code,
                                "subject": trust_store.subject_key(
                                    ScanRequest(kind=ScanKind.MCP_TOOL, target=self._tools_spec, metadata=self._meta)
                                ),
                                "detail": reason.detail,
                                "approve": f"caveatix trust allow {spec_res.id}",
                                "deny": f"caveatix trust deny {spec_res.id}",
                            })

                    if dropped:
                        msg["result"]["tools"] = kept
                        _audit({"event": "mcp_tools_filtered", "dropped": dropped})
                        self._emit(json.dumps(msg, separators=(",", ":")))
                        continue

                self._emit(line)
        finally:
            self._stop.set()

    def _gate_call(self, msg: dict):
        """Combine trust/schema verdict with argument-risk verdict."""
        params = msg.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        call_json = json.dumps({"name": tool_name, "arguments": arguments}, ensure_ascii=False)
        # OpenCode forwards the real session id in params._meta["ai.opencode/sessionID"];
        # thread it into session taint so MCP source->sink chains track real sessions.
        meta = params.get("_meta") or {}
        session_id = meta.get("ai.opencode/sessionID") or meta.get("session_id")
        spec_target = self._tools_spec or call_json
        _, spec_res = self._scan(ScanKind.MCP_TOOL, spec_target, tool_name, session_id=session_id)
        _, arg_res = self._scan(
            ScanKind.MCP_TOOL,
            call_json,
            tool_name,
            extra_meta={"tool_call": True, "skip_trust": True},
            session_id=session_id,
        )
        severity = {Verdict.ALLOW: 0, Verdict.REVIEW: 1, Verdict.BLOCK: 2}
        verdict = spec_res.verdict if severity[spec_res.verdict] >= severity[arg_res.verdict] else arg_res.verdict
        auto_approved = spec_res.auto_approved and verdict == Verdict.ALLOW
        return verdict, spec_res, arg_res, auto_approved

    def run(self) -> int:
        child = subprocess.Popen(
            self.server_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        threading.Thread(target=self._child_reader, args=(child,), daemon=True).start()

        try:
            for line in sys.stdin:
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg:
                    verdict, spec_res, arg_res, auto_approved = self._gate_call(msg)
                    if verdict == Verdict.BLOCK or (verdict == Verdict.REVIEW and not self.allow_review):
                        code = -32000 if verdict == Verdict.BLOCK else -32001
                        reasons = [r.model_dump() for r in spec_res.reasons + arg_res.reasons]
                        trust_reason = next((r for r in spec_res.reasons if r.code.startswith("TRUST_") or r.code == "MCP_SCHEMA_RUGPULL"), None)
                        top_codes = ", ".join(
                            f"{r.code}(+{r.weight})"
                            for r in sorted(spec_res.reasons + arg_res.reasons, key=lambda r: -r.weight)
                            if r.weight > 0
                        )[:220]
                        message = f"Caveatix {verdict.value}: {spec_res.recommended_action}"
                        if top_codes:
                            message += f" [{top_codes}]"
                        if trust_reason and verdict == Verdict.REVIEW:
                            message += " (one-time human approval required: caveatix trust allow " + spec_res.id + ")"
                        err = {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": {"code": code, "message": message,
                                      "data": {"verdict_id": spec_res.id, "score": max(spec_res.score, arg_res.score),
                                               "auto_approved": auto_approved, "reasons": reasons}},
                        }
                        self._emit(json.dumps(err, separators=(",", ":")))
                        continue

                assert child.stdin is not None
                try:
                    child.stdin.write(line)
                    child.stdin.flush()
                except (BrokenPipeError, ValueError, OSError):
                    break
        except KeyboardInterrupt:
            pass
        finally:
            self._stop.wait(timeout=1.5)
            child.terminate()
            try:
                child.wait(timeout=3)
            except Exception:
                child.kill()
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caveatix-mcp-proxy")
    parser.add_argument("--allow-review", action="store_true", default=os.environ.get("CAVEATIX_ALLOW_REVIEW") == "1")
    parser.add_argument("server", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    server = args.server
    if server and server[0] == "--":
        server = server[1:]
    if not server:
        print("usage: caveatix-mcp-proxy [--allow-review] -- <server command...>", file=sys.stderr)
        return 2
    return McpGateProxy(server, allow_review=args.allow_review).run()


if __name__ == "__main__":
    raise SystemExit(main())
