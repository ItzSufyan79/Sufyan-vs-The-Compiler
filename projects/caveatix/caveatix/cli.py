"""Caveatix command-line gate: exit 0 allow, 2 review, 3 block."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import GateEngine
from .models import Capabilities, ScanKind, ScanRequest, Verdict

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
    if result.notification:
        n = result.notification
        print(f"  NOTIFY ({n['verdict_id']}): {n['approve']}  |  {n['deny']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caveatix", description="Pre-execution security gate")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Gate a shell command (with isolated detonation by default)")
    check.add_argument("command_text")
    check.add_argument("--no-dynamic", action="store_true", help="Static + provenance only")
    check.add_argument("--timeout", type=float, default=8.0)
    check.add_argument("--session", help="Session id for source-to-sink taint tracking")
    check.add_argument("--json", action="store_true")

    scan = sub.add_parser("scan", help="Gate a source file or package manifest")
    scan.add_argument("path")
    scan.add_argument("--session", help="Session id for source-to-sink taint tracking")
    scan.add_argument("--json", action="store_true")

    mcp = sub.add_parser("mcp-spec", help="Gate an MCP tool specification (JSON or text)")
    mcp.add_argument("path")
    mcp.add_argument("--session", help="Session id for source-to-sink taint tracking")
    mcp.add_argument("--json", action="store_true")

    trust = sub.add_parser("trust", help="Manage one-time human trust grants and deny rules")
    trust_sub = trust.add_subparsers(dest="trust_action", required=True)
    trust_sub.add_parser("list", help="List active grants and deny rules")
    for action in ("allow", "deny", "revoke"):
        p = trust_sub.add_parser(action, help=f"{action} a verdict id, grant id, or subject")
        p.add_argument("target")
        p.add_argument("--note", default="")
        p.add_argument("--by", default="human")

    sub.add_parser("serve", help="Run the FastAPI verdict service")
    args = parser.parse_args(argv)

    if args.command == "trust":
        from . import trust_store
        if args.trust_action == "list":
            grants = trust_store.list_grants()
            if not grants:
                print("no active trust grants or deny rules")
            for g in grants:
                print(f"{g['action']:<6} {g['id']}  {g['subject']}  by={g.get('approved_by')}  "
                      f"schema={(g.get('schema_hash') or '')[:12]}  note={g.get('note','')}")
            return 0

        if args.trust_action == "revoke":
            rec = trust_store.revoke_trust(args.target, approved_by=args.by) or trust_store.revoke_subject(args.target, approved_by=args.by)
            print(f"revoked: {rec['id']} subject={rec['subject']}")
            return 0

        # allow/deny by verdict id: pull the exact audited request so schema pinning is exact.
        # Fall back to the running HTTP service when this shell points at a different audit file.
        from .api import DEFAULT_AUDIT

        def _service_call(path: str, payload: dict) -> dict | None:
            import os
            import urllib.request
            base = os.environ.get("CAVEATIX_API", "http://127.0.0.1:8787").rstrip("/")
            data = json.dumps(payload).encode("utf-8")
            req_obj = urllib.request.Request(base + path, data=data, method="POST",
                                             headers={"content-type": "application/json"})
            try:
                with urllib.request.urlopen(req_obj, timeout=3) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                return None

        if args.trust_action == "allow":
            # Prefer the service when it holds this verdict so server and CLI share one trust store.
            remote = _service_call(f"/approve/{args.target}", {
                "approved_by": args.by, "note": args.note, "remember": True,
            })
            if remote and remote.get("status") == "approved":
                print(f"granted (via service): {remote.get('trust_grant_id')} subject={remote.get('subject')}")
                return 0

        req = None
        caps = Capabilities()
        if DEFAULT_AUDIT.is_file():
            for line in reversed(DEFAULT_AUDIT.read_text(errors="replace").splitlines()):
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if entry.get("result", {}).get("id") == args.target:
                    req = ScanRequest(**(entry.get("request") or {}))
                    caps = Capabilities(**(entry.get("result", {}).get("capabilities") or {}))
                    break
        if req is None:
            remote = _service_call(f"/{args.trust_action}/{args.target}", {
                "approved_by": args.by, "note": args.note, "remember": True,
            })
            if remote and remote.get("status") in {"approved", "denied"}:
                print(f"{remote['status']} (via service): {remote.get('trust_grant_id') or remote.get('rule_id') or ''} "
                      f"subject={remote.get('subject', '')}".strip())
                return 0
            print(f"verdict id {args.target} not found in {DEFAULT_AUDIT} or on local Caveatix service; "
                  "check CAVEATIX_AUDIT_LOG", file=sys.stderr)
            return 1
        if args.trust_action == "allow":
            rec = trust_store.grant_trust(req, caps, approved_by=args.by, note=args.note)
            print(f"granted once-and-remember: {rec['id']} subject={rec['subject']} schema={rec['schema_hash'][:12]}")
        else:
            rec = trust_store.deny_trust(trust_store.subject_key(req), approved_by=args.by, note=args.note)
            print(f"denied permanently: {rec['id']} subject={rec['subject']}")
        return 0

    if args.command == "check":
        engine = GateEngine(dynamic=not args.no_dynamic, sandbox_timeout=args.timeout)
        result = engine.scan(ScanRequest(kind=ScanKind.COMMAND, target=args.command_text, session_id=args.session))
    elif args.command == "scan":
        p = Path(args.path)
        if not p.is_file():
            print(f"file not found: {p}", file=sys.stderr)
            return 1
        result = GateEngine().scan(ScanRequest(
            kind=ScanKind.SOURCE, target=p.read_text(errors="replace"), name=p.name, session_id=args.session
        ))
    elif args.command == "mcp-spec":
        p = Path(args.path)
        if not p.is_file():
            print(f"file not found: {p}", file=sys.stderr)
            return 1
        engine = GateEngine(dynamic=False)
        result = engine.scan(ScanRequest(
            kind=ScanKind.MCP_TOOL,
            target=p.read_text(errors="replace"),
            name=p.name,
            session_id=args.session,
            metadata={"server_command": str(p)},
        ))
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
