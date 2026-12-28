"""MCP stdio proxy that gates tool descriptions and tool calls before forwarding.

Usage:
    python -m caveatix.mcp_proxy -- npx -y @some/mcp-server

Client <-> Caveatix <-> MCP server over newline-delimited JSON-RPC.
Blocked tools are removed from tools/list; blocked tool calls receive a
JSON-RPC error and never reach the server.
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
from .models import ScanKind, ScanRequest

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

    def _emit(self, line: str) -> None:
        if not line.endswith("\n"):
            line += "\n"
        with self._stdout_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def _scan(self, kind: ScanKind, target: str, name: str | None = None):
        result = self.engine.scan(ScanRequest(kind=kind, target=target, name=name))
        _audit({"event": "mcp_gate", "kind": kind.value, "name": name, "result": result.model_dump()})
        return result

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
                    kept = []
                    dropped = []
                    for tool in tools:
                        if not isinstance(tool, dict):
                            kept.append(tool)
                            continue
                        res = self._scan(ScanKind.MCP_TOOL, _tool_text(tool), str(tool.get("name", "")))
                        if res.verdict.value == "block":
                            dropped.append(tool.get("name"))
                        else:
                            kept.append(tool)
                    if dropped:
                        msg["result"]["tools"] = kept
                        _audit({"event": "mcp_tools_filtered", "dropped": dropped})
                        self._emit(json.dumps(msg, separators=(",", ":")))
                        continue

                self._emit(line)
        finally:
            self._stop.set()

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
                    params = msg.get("params") or {}
                    tool_name = str(params.get("name", ""))
                    arguments = params.get("arguments") or {}
                    target = json.dumps({"name": tool_name, "arguments": arguments}, ensure_ascii=False)
                    res = self._scan(ScanKind.MCP_TOOL, target, tool_name)
                    if res.verdict.value == "block" or (res.verdict.value == "review" and not self.allow_review):
                        code = -32000 if res.verdict.value == "block" else -32001
                        err = {
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": {
                                "code": code,
                                "message": f"Caveatix {res.verdict.value}: {res.recommended_action}",
                                "data": {"score": res.score, "reasons": [r.model_dump() for r in res.reasons]},
                            },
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
