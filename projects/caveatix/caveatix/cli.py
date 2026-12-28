"""Caveatix command-line gate: exit 0 allow, 2 review, 3 block."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import GateEngine, scan_file
from .models import ScanKind, ScanRequest, Verdict

_EXIT = {Verdict.ALLOW: 0, Verdict.REVIEW: 2, Verdict.BLOCK: 3}


def _print(result, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.model_dump(), indent=2))
        return
    badge = result.verdict.value.upper()
    print(f"[{badge}] score={result.score}  kind={result.kind}  engine={result.engine}")
    print(f"  route: {result.route}  layers: {' -> '.join(result.layers)}  {result.duration_ms}ms")
    print(f"  action: {result.recommended_action}")
    caps = [k for k, v in result.capabilities.model_dump().items() if v]
    if caps:
        print(f"  capabilities: {', '.join(caps)}")
    for r in result.reasons:
        print(f"  +{r.weight:<3} {r.code}: {r.detail}")
    if result.mitre:
        print(f"  MITRE: {', '.join(result.mitre)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caveatix", description="Pre-execution security gate")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Gate a shell command (with isolated detonation by default)")
    check.add_argument("command_text")
    check.add_argument("--no-dynamic", action="store_true", help="Static + provenance only")
    check.add_argument("--timeout", type=float, default=8.0)
    check.add_argument("--json", action="store_true")

    scan = sub.add_parser("scan", help="Gate a source file or package manifest")
    scan.add_argument("path")
    scan.add_argument("--json", action="store_true")

    mcp = sub.add_parser("mcp-spec", help="Gate an MCP tool specification (JSON or text)")
    mcp.add_argument("path")
    mcp.add_argument("--json", action="store_true")

    sub.add_parser("serve", help="Run the FastAPI verdict service")
    args = parser.parse_args(argv)

    if args.command == "check":
        engine = GateEngine(dynamic=not args.no_dynamic, sandbox_timeout=args.timeout)
        result = engine.scan(ScanRequest(kind=ScanKind.COMMAND, target=args.command_text))
    elif args.command == "scan":
        p = Path(args.path)
        if not p.is_file():
            print(f"file not found: {p}", file=sys.stderr)
            return 1
        result = scan_file(p)
    elif args.command == "mcp-spec":
        p = Path(args.path)
        if not p.is_file():
            print(f"file not found: {p}", file=sys.stderr)
            return 1
        engine = GateEngine(dynamic=False)
        result = engine.scan(ScanRequest(kind=ScanKind.MCP_TOOL, target=p.read_text(errors="replace"), name=p.name))
    elif args.command == "serve":
        import uvicorn

        uvicorn.run("caveatix.api:app", host="127.0.0.1", port=8787)
        return 0
    else:
        return 1

    _print(result, args.json)
    return _EXIT[result.verdict]


if __name__ == "__main__":
    raise SystemExit(main())
