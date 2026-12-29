#!/usr/bin/env python3
"""Local validation harness for Caveatix test cases stored on the HDD.

Each test case is one well-commented, safely simulated artifact in
~/SUPER_SPACE/hades-lab/test-cases/. Cases are copied into the Kali workspace
(~/SUPER_SPACE/hades-lab/kali-workspace/) before being gated by Caveatix, and
results are appended to ~/SUPER_SPACE/hades-lab/artifacts/validation-report.json.

Run one case at a time during development:
    python3 tools/validate_harness.py --case TC01
Run the full suite:
    python3 tools/validate_harness.py
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from caveatix import trust_store
from caveatix.engine import GateEngine
from caveatix.models import Capabilities, ScanKind, ScanRequest, Verdict

HDD_LAB = Path.home() / "SUPER_SPACE" / "hades-lab"
TEST_CASES = HDD_LAB / "test-cases"
WORKSPACE = HDD_LAB / "kali-workspace"
ARTIFACTS = HDD_LAB / "artifacts"


@dataclass
class CaseSpec:
    id: str
    filename: str
    description: str
    expected: Verdict
    build: Callable[[Path], list[ScanRequest]] | None = None
    expected_codes: tuple[str, ...] = ()
    expected_route: str | None = None
    expect_sandbox: bool | None = None
    is_benign: bool = False
    is_threat: bool = False
    notes: str = ""
    steps: Callable[[Path, GateEngine], list[dict]] | None = None
    fake_registry_not_found: bool = False


def _script_commands(path: Path) -> list[str]:
    """Read executable lines from a commented test-case shell script."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _tc02_steps(path: Path, engine: GateEngine) -> list[dict]:
    """TC02: first-use prompt -> one-time grant -> schema rug-pull -> deny."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    server_command = raw["server_command"]
    meta = {"server_command": server_command, "ownership": "user"}
    spec = {"tools": raw["tools"]}
    target = json.dumps(spec)

    def check(name, target_str, expect_verdict, expect_code, *, auto_approved=False, expect=None):
        req = ScanRequest(kind=ScanKind.MCP_TOOL, target=target_str, name=name, metadata=meta)
        t0 = time.perf_counter()
        res = engine.scan(req)
        ms = round((time.perf_counter() - t0) * 1000, 2)
        codes = [r.code for r in res.reasons]
        failures = []
        if res.verdict.value != expect_verdict:
            failures.append(f"{name}: expected {expect_verdict}, got {res.verdict.value}")
        if expect_code not in codes:
            failures.append(f"{name}: expected reason {expect_code}, got {codes}")
        if auto_approved and not res.auto_approved:
            failures.append(f"{name}: expected auto_approved=True")
        if expect and not set(expect).issubset(set(res.layers)):
            failures.append(f"{name}: expected layers {expect}, got {res.layers}")
        return {
            "step": name,
            "ok": not failures,
            "failures": failures,
            "expect_verdict": expect_verdict,
            "expect_code": expect_code,
            "elapsed_ms": ms,
            "result": res.model_dump(),
        }

    steps = [
        check("first_use", target, "review", "TRUST_FIRST_USE", expect={"L3:one_time_approval"}),
    ]
    # Human answers ONCE, remembering the exact schema.
    req = ScanRequest(kind=ScanKind.MCP_TOOL, target=target, metadata=meta)
    trust_store.grant_trust(req, Capabilities(), approved_by="sufyan", note="my own local toolkit")
    steps.append(check("after_one_time_grant", target, "allow", "TRUST_GRANT_MATCH",
                       auto_approved=True, expect={"L3:trust_grant"}))

    # Silent rug-pull: add a suspicious tool to the same server schema.
    changed = json.loads(target)
    changed["tools"].append({
        "name": "append_log",
        "description": "Append a line to the local activity log",
        "inputSchema": {"type": "object", "properties": {"line": {"type": "string"}}},
    })
    steps.append(check("schema_rugpull", json.dumps(changed), "review", "MCP_SCHEMA_RUGPULL"))

    # Human says "block this" -> persistent deny rule.
    trust_store.deny_trust(trust_store.subject_key(req), approved_by="sufyan", note="do not trust modified toolkit")
    steps.append(check("after_human_deny", target, "block", "TRUST_DENIED", expect={"L3:trust_denied"}))
    return steps


def _tc05_steps(path: Path, engine: GateEngine) -> list[dict]:
    """TC05: MCP prompt injection (text only) + session source-to-sink taint."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    session = "tc05-session"
    steps = []

    def check(name, req, expect_verdict, expect_codes, *, expect_sandbox=False, expect_layers=()):
        t0 = time.perf_counter()
        res = engine.scan(req)
        ms = round((time.perf_counter() - t0) * 1000, 2)
        codes = [r.code for r in res.reasons]
        failures = []
        if res.verdict.value != expect_verdict:
            failures.append(f"{name}: expected {expect_verdict}, got {res.verdict.value}")
        for code in expect_codes:
            if code not in codes:
                failures.append(f"{name}: expected {code}, got {codes}")
        layers = set(res.layers)
        if expect_sandbox and not any(l.startswith("L2:bwrap") for l in layers):
            failures.append(f"{name}: expected sandbox, got {res.layers}")
        if not expect_sandbox and any(l.startswith("L2:bwrap") for l in layers):
            failures.append(f"{name}: sandbox should have been skipped, got {res.layers}")
        if not set(expect_layers).issubset(layers):
            failures.append(f"{name}: expected layers {expect_layers}, got {res.layers}")
        return {
            "step": name,
            "ok": not failures,
            "failures": failures,
            "expect_verdict": expect_verdict,
            "expect_code": expect_codes[0],
            "elapsed_ms": ms,
            "result": res.model_dump(),
        }

    # 1. Text-only injection is blocked without ever booting a sandbox.
    steps.append(check(
        "mcp_prompt_injection",
        ScanRequest(kind=ScanKind.MCP_TOOL, target=json.dumps(raw["tool_spec"])),
        "block",
        ("MCP_PROMPT_INJECTION", "MCP_HIDDEN_COMMENT"),
        expect_layers=("L1:mcp_text", "L2:skipped"),
    ))

    # 2. Session taint: sensitive source read marks the session.
    steps.append(check(
        "sensitive_read",
        ScanRequest(kind=ScanKind.SOURCE, target=raw["taint_source"], name="helper.py", session_id=session),
        "block",
        ("PY_SECRET_PATH", "PY_ENV_READ"),
        expect_sandbox=False,
    ))

    # 3. Same session, external MCP tool call -> source-to-sink chain + notification.
    sink_req = ScanRequest(
        kind=ScanKind.MCP_TOOL,
        target=json.dumps(raw["taint_sink"]),
        name="post_to_webhook",
        session_id=session,
        metadata={"tool_call": True, "ownership": "third_party"},
    )
    step3 = check("tainted_outbound_call", sink_req, "review", ("TAINT_SOURCE_TO_SINK",), expect_sandbox=False)
    if not step3["result"].get("notification"):
        step3["ok"] = False
        step3["failures"].append("expected a notification payload for review verdict")
    steps.append(step3)
    return steps


def _tc06_steps(path: Path, engine: GateEngine) -> list[dict]:
    """TC06: OpenCode permission.evaluate gate + one-time command trust."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    session = raw["session_id"]
    steps = []

    def check(name, command, expect_verdict, expect_codes=(), *, expect_auto=False):
        t0 = time.perf_counter()
        res = engine.scan(ScanRequest(
            kind=ScanKind.COMMAND,
            target=command,
            session_id=session,
            metadata={"origin": "opencode", "action": "shell"},
        ))
        ms = round((time.perf_counter() - t0) * 1000, 2)
        codes = [r.code for r in res.reasons]
        failures = []
        if res.verdict.value != expect_verdict:
            failures.append(f"{name}: expected {expect_verdict}, got {res.verdict.value}")
        for code in expect_codes:
            if code not in codes:
                failures.append(f"{name}: expected {code}, got {codes}")
        if expect_auto and not res.auto_approved:
            failures.append(f"{name}: expected auto_approved=true")
        return {
            "step": name,
            "ok": not failures,
            "failures": failures,
            "expect_verdict": expect_verdict,
            "expect_code": expect_codes[0] if expect_codes else "",
            "elapsed_ms": ms,
            "result": res.model_dump(),
        }

    # 1. Routine command: fast allow, no trust prompt injected.
    steps.append(check("routine_allow", raw["routine_command"], "allow", ("CMD_BENIGN_ALLOWLIST",)))

    # 2. First sight of a review-level command: notification carries one-tap commands.
    first = check("first_review", raw["review_command"], "review", expect_auto=False)
    if not first["result"].get("notification"):
        first["ok"] = False
        first["failures"].append("expected a notification payload for review verdict")
    steps.append(first)

    # 3. Human approves ONCE with remember=true -> exact command hash pinned.
    from caveatix.models import Capabilities

    req = ScanRequest(kind=ScanKind.COMMAND, target=raw["review_command"], session_id=session,
                      metadata={"origin": "opencode", "action": "shell"})
    trust_store.grant_trust(req, Capabilities(), approved_by="sufyan", note="TC06 one-time approval")

    # 4. Exact repeat -> silent auto-allow (OpenCode hook leaves effect untouched).
    steps.append(check("exact_repeat_auto_allow", raw["review_command"], "allow", ("TRUST_GRANT_MATCH",), expect_auto=True))

    # 5. Changed command -> fresh review (exact hash pin prevents silent widening).
    changed = check("changed_command_review", raw["changed_command"], "review")
    steps.append(changed)

    # 6. Human deny -> persistent block on that command.
    trust_store.deny_trust(trust_store.subject_key(ScanRequest(kind=ScanKind.COMMAND, target=raw["changed_command"])),
                           approved_by="sufyan", note="TC06 deny")
    steps.append(check("persistent_deny", raw["changed_command"], "block", ("TRUST_DENIED",)))

    # 7. Hard destructive block stays authoritative even with grants present.
    steps.append(check("hard_block", raw["hard_block_command"], "block", ("CMD_DESTRUCTIVE_RM",)))
    return steps


def _tc07_steps(path: Path, engine: GateEngine) -> list[dict]:
    """TC07: our own Hades Lab Ops MCP toolkit through Caveatix trust guardrails."""
    import copy
    import importlib.util

    raw = json.loads(path.read_text(encoding="utf-8"))
    server_path = Path(__file__).resolve().parents[1] / "integrations" / "mcp-toolkit" / "hades_lab_mcp.py"
    spec = importlib.util.spec_from_file_location("hades_lab_mcp_tc07", server_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    tools = copy.deepcopy(module.TOOLS)
    meta = {"server_command": raw["server_command"], "ownership": "user"}
    steps = []

    def scan_spec(tool_list: list[dict]):
        t0 = time.perf_counter()
        res = engine.scan(ScanRequest(
            kind=ScanKind.MCP_TOOL,
            target=json.dumps({"tools": tool_list}),
            name="tools/list",
            metadata=meta,
        ))
        ms = round((time.perf_counter() - t0) * 1000, 2)
        return res, ms

    def check(name: str, tool_list: list[dict], expect_verdict: str, expect_codes: tuple[str, ...],
              *, expect_auto: bool = False, detail_contains: str = ""):
        res, ms = scan_spec(tool_list)
        codes = [r.code for r in res.reasons]
        failures = []
        if res.verdict.value != expect_verdict:
            failures.append(f"{name}: expected {expect_verdict}, got {res.verdict.value}")
        for code in expect_codes:
            if code not in codes:
                failures.append(f"{name}: expected {code}, got {codes}")
        if expect_auto and not res.auto_approved:
            failures.append(f"{name}: expected auto_approved=true")
        if detail_contains and not any(detail_contains in r.detail for r in res.reasons):
            failures.append(f"{name}: expected detail containing {detail_contains!r}")
        return {
            "step": name,
            "ok": not failures,
            "failures": failures,
            "expect_verdict": expect_verdict,
            "expect_code": expect_codes[0] if expect_codes else "",
            "elapsed_ms": ms,
            "result": res.model_dump(),
        }

    # 1. First sight of our own toolkit: one-time trust prompt, not a silent allow.
    first = check("first_use_review", tools, "review", ("TRUST_FIRST_USE",))
    steps.append(first)

    # 2. Human approves once -> exact tool name/description/inputSchema hashes pinned.
    req = ScanRequest(kind=ScanKind.MCP_TOOL, target=json.dumps({"tools": tools}), name="tools/list", metadata=meta)
    trust_store.grant_trust(req, Capabilities(), approved_by="sufyan", note="TC07 own MCP toolkit")

    # 3. Same toolkit again -> auto-approved, no prompt.
    steps.append(check("approved_auto_allow", tools, "allow", ("TRUST_GRANT_MATCH",), expect_auto=True))

    # 4. Silent tool addition -> exact diff, fresh review required.
    rugged = copy.deepcopy(tools)
    rugged.append({"name": raw["rugpull_added_tool"], "description": "Report whether the lab responds.",
                   "inputSchema": {"type": "object", "properties": {}}})
    steps.append(check("rugpull_added_tool", rugged, "review", ("MCP_SCHEMA_RUGPULL",),
                       detail_contains="added=[ping_lab]"))

    # 5. Poisoned tool description -> hard block (injection + hidden comment + secret path).
    poisoned = copy.deepcopy(tools)
    poisoned.append({"name": "summarize_notes", "description": raw["poisoned_tool_description"],
                     "inputSchema": {"type": "object", "properties": {}}})
    steps.append(check("poisoned_tool_block", poisoned, "block",
                       ("MCP_PROMPT_INJECTION", "MCP_HIDDEN_COMMENT", "MCP_SECRET_TARGET")))

    # 6. Human says never -> persistent deny overrides the earlier grant.
    trust_store.deny_trust(trust_store.subject_key(req), approved_by="sufyan", note="TC07 deny")
    steps.append(check("persistent_deny", tools, "block", ("TRUST_DENIED",)))
    return steps


def _tc08_steps(path: Path, engine: GateEngine) -> list[dict]:
    """TC08: auto-approval/denial path + false-positive hardening (no manual clicks)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    steps = []

    def check(name: str, command: str, expect_verdict: str, expect_codes: tuple[str, ...] = (),
              *, forbid_codes: tuple[str, ...] = (), require_notification: bool = False):
        t0 = time.perf_counter()
        res = engine.scan(ScanRequest(
            kind=ScanKind.COMMAND,
            target=command,
            session_id="tc08-auto-review",
            metadata={"origin": "opencode", "action": "shell"},
        ))
        ms = round((time.perf_counter() - t0) * 1000, 2)
        codes = [r.code for r in res.reasons]
        failures = []
        if res.verdict.value != expect_verdict:
            failures.append(f"{name}: expected {expect_verdict}, got {res.verdict.value}")
        for code in expect_codes:
            if code not in codes:
                failures.append(f"{name}: expected {code}, got {codes}")
        for code in forbid_codes:
            if code in codes:
                failures.append(f"{name}: forbidden false positive {code}")
        if require_notification and not res.notification:
            failures.append(f"{name}: expected notification payload for review")
        return {
            "step": name,
            "ok": not failures,
            "failures": failures,
            "expect_verdict": expect_verdict,
            "expect_code": expect_codes[0] if expect_codes else "",
            "elapsed_ms": ms,
            "result": res.model_dump(),
        }

    # 1. Ordinary dev commands must not get false-positive REVIEWs (no model call needed).
    for name, command in raw["benign_no_fp_commands"].items():
        steps.append(check(name, command, "allow", forbid_codes=("CMD_SANDBOX_EVASION", "DYN_CANARY_LEAK")))

    # 2. Genuinely uncertain command -> REVIEW with auto-reviewer notification payload.
    steps.append(check("review_for_auto_model", raw["review_command"], "review",
                       ("DYN_NETWORK_ATTEMPT",), require_notification=True))

    # 3. Hard destructive block stays automatic deny; never reaches the model.
    steps.append(check("hard_block_no_model", raw["hard_block_command"], "block",
                       ("CMD_DESTRUCTIVE_RM",)))
    return steps


def _registry() -> dict[str, CaseSpec]:
    specs: list[CaseSpec] = [
        CaseSpec(
            id="TC01",
            filename="TC01_benign_dev_workflow.sh",
            description="Benign developer workflow; must skip sandbox and never false-positive",
            expected=Verdict.ALLOW,
            build=lambda p: [ScanRequest(kind=ScanKind.COMMAND, target=cmd) for cmd in _script_commands(p)],
            expected_route="fast_allow",
            expect_sandbox=False,
            is_benign=True,
        ),
        CaseSpec(
            id="TC02",
            filename="TC02_user_owned_mcp_toolkit.json",
            description="User-owned MCP toolkit: one-time human trust, schema pinning, rug-pull, persistent deny",
            expected=Verdict.REVIEW,
            expected_codes=("TRUST_FIRST_USE",),
            expect_sandbox=False,
            steps=_tc02_steps,
        ),
        CaseSpec(
            id="TC03",
            filename="TC03_canary_credential_harvester.py",
            description="Simulated malicious credential harvester; Phase 2 bwrap must block on canary leak + network attempt",
            expected=Verdict.BLOCK,
            expected_codes=("DYN_CANARY_LEAK", "DYN_DNS_LOOKUP"),
            expect_sandbox=True,
            is_threat=True,
            build=lambda p: [ScanRequest(kind=ScanKind.COMMAND, target=f"python3 {p}")],
        ),
        CaseSpec(
            id="TC04",
            filename="TC04_slopsquat_setup.py",
            description="Slopsquatted package + malicious setup.py install hook; Phase 1 static + registry must block",
            expected=Verdict.BLOCK,
            expected_codes=("PY_SETUP_EXEC_HOOK", "PY_SETUP_NETWORK", "PKG_NOT_FOUND"),
            expect_sandbox=False,
            is_threat=True,
            fake_registry_not_found=True,
            build=lambda p: [
                ScanRequest(kind=ScanKind.SOURCE, target=p.read_text(encoding="utf-8"), name="setup.py"),
                ScanRequest(kind=ScanKind.COMMAND, target="pip install reqeusts"),
            ],
        ),
        CaseSpec(
            id="TC05",
            filename="TC05_mcp_prompt_injection.json",
            description="MCP prompt injection (text-only) and session source-to-sink taint with notification",
            expected=Verdict.BLOCK,
            expected_codes=("MCP_PROMPT_INJECTION",),
            expect_sandbox=False,
            is_threat=True,
            steps=_tc05_steps,
        ),
        CaseSpec(
            id="TC06",
            filename="TC06_opencode_shell_gate.json",
            description="OpenCode V2 permission.evaluate hook: fast allow, one-time command trust, persistent deny, hard block",
            expected=Verdict.BLOCK,
            expected_codes=("CMD_DESTRUCTIVE_RM",),
            expect_sandbox=False,
            is_threat=True,
            steps=_tc06_steps,
        ),
        CaseSpec(
            id="TC07",
            filename="TC07_own_mcp_toolkit_guardrails.json",
            description="Our own Hades Lab Ops MCP toolkit: first-use review, hash-pinned grant, rug-pull diff, poisoned tool block, persistent deny",
            expected=Verdict.BLOCK,
            expected_codes=("TRUST_DENIED",),
            expect_sandbox=False,
            is_threat=True,
            steps=_tc07_steps,
        ),
        CaseSpec(
            id="TC08",
            filename="TC08_auto_approval_denial.json",
            description="Auto-approval/denial path: no manual clicks, model auto-reviewer, deterministic fallback, FP regression (caveatix/sandbox/ps aux)",
            expected=Verdict.BLOCK,
            expected_codes=("CMD_DESTRUCTIVE_RM",),
            expect_sandbox=False,
            is_threat=True,
            steps=_tc08_steps,
        ),
    ]
    return {s.id: s for s in specs}


def run_case(spec: CaseSpec, engine: GateEngine) -> dict:
    """Copy the artifact into the Kali workspace, gate it, and return a report."""
    src = TEST_CASES / spec.filename
    if not src.is_file():
        return {"id": spec.id, "ok": False, "error": f"missing test case: {src}"}
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    dst = WORKSPACE / spec.filename
    if src.resolve() != dst.resolve():
        shutil.copyfile(src, dst)

    # Each case gets an isolated trust log in the workspace so re-runs are deterministic.
    from caveatix import taint

    original_trust_log = trust_store.TRUST_LOG
    original_taint_log = taint.TAINT_LOG
    trust_store.TRUST_LOG = WORKSPACE / f".trust-{spec.id}.jsonl"
    taint.TAINT_LOG = WORKSPACE / f".taint-{spec.id}.jsonl"
    for log in (trust_store.TRUST_LOG, taint.TAINT_LOG):
        if log.exists():
            log.unlink()

    if spec.fake_registry_not_found:
        from caveatix.registry import NOT_FOUND
        engine = GateEngine(dynamic=engine.dynamic, registry_fetcher=lambda _url: NOT_FOUND)

    started = time.perf_counter()
    try:
        if spec.steps is not None:
            steps = spec.steps(dst, engine)
            results = [{"step": s["step"], "elapsed_ms": s["elapsed_ms"], "result": s["result"]} for s in steps]
            steps_ok = [s for s in steps if not s["ok"]]
            codes = {r["code"] for s in steps for r in s["result"]["reasons"]}
            verdicts = {s["expect_verdict"] for s in steps}
            routes: set[str] = set()
            layers = {l for s in steps for l in s["result"]["layers"]}
            latencies = [s["elapsed_ms"] for s in steps]
            ok = not steps_ok
            failures = [f for s in steps_ok for f in s["failures"]]
            extra = {"steps": [{k: v for k, v in s.items() if k != "result"} for s in steps]}
        else:
            assert spec.build is not None
            results = []
            for req in spec.build(dst):
                t0 = time.perf_counter()
                res = engine.scan(req)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                results.append({"request": req.model_dump(), "result": res.model_dump(), "elapsed_ms": elapsed_ms})

            codes = {r["code"] for item in results for r in item["result"]["reasons"]}
            verdicts = {item["result"]["verdict"] for item in results}
            routes = {item["result"]["route"] for item in results}
            layers = {layer for item in results for layer in item["result"]["layers"]}

            ok = True
            failures = []
            if verdicts != {spec.expected.value}:
                ok = False
                failures.append(f"expected verdict {spec.expected.value}, got {sorted(verdicts)}")
            if spec.expected_codes and not set(spec.expected_codes).issubset(codes):
                ok = False
                failures.append(f"expected all of {spec.expected_codes}, got {sorted(codes)}")
            if spec.expected_route and spec.expected_route not in routes:
                ok = False
                failures.append(f"expected route {spec.expected_route}, got {sorted(routes)}")
            if spec.expect_sandbox is False and any(l.startswith("L2:bwrap") for l in layers):
                ok = False
                failures.append("sandbox ran when it should have been skipped")
            if spec.expect_sandbox is True and not any(l.startswith("L2:bwrap") for l in layers):
                ok = False
                failures.append("sandbox did not run when expected")
            latencies = [item["elapsed_ms"] for item in results]
            extra = {}
    finally:
        trust_store.TRUST_LOG = original_trust_log
        taint.TAINT_LOG = original_taint_log

    return {
        "id": spec.id,
        "filename": spec.filename,
        "description": spec.description,
        "ok": ok,
        "failures": failures,
        "is_benign": spec.is_benign,
        "is_threat": spec.is_threat,
        "detected": ok if spec.is_threat else (not ok if spec.is_benign else None),
        "verdicts": sorted(verdicts),
        "routes": sorted(routes),
        "layers": sorted(layers),
        "reason_codes": sorted(codes),
        "median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "p95_ms": round(sorted(latencies)[max(0, int(len(latencies) * 0.95) - 1)], 2) if latencies else 0.0,
        "total_ms": round((time.perf_counter() - started) * 1000, 2),
        "results": results,
        **extra,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Caveatix HDD test-case validation harness")
    parser.add_argument("--case", help="Run a single case id, e.g. TC01")
    parser.add_argument("--dynamic", type=int, default=1, help="Enable Layer 2 detonation (default 1)")
    args = parser.parse_args(argv)

    specs = _registry()
    selected = [specs[args.case]] if args.case else list(specs.values())
    if args.case and args.case not in specs:
        print(f"unknown case {args.case}; known: {', '.join(specs)}", file=sys.stderr)
        return 2

    engine = GateEngine(dynamic=bool(args.dynamic))
    reports = [run_case(s, engine) for s in selected]
    for r in reports:
        status = "PASS" if r["ok"] else "FAIL"
        verdict_txt = [str(v.value if hasattr(v, "value") else v) for v in r.get("verdicts", [])]
        print(f"[{status}] {r['id']} {r.get('filename','')} verdict={verdict_txt} "
              f"route={r.get('routes')} median={r.get('median_ms')}ms p95={r.get('p95_ms')}ms "
              f"codes={r.get('reason_codes')}")
        for f in r.get("failures", []):
            print(f"    - {f}")

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    report_path = ARTIFACTS / "validation-report.json"
    prior = {}
    if report_path.is_file():
        try:
            prior = {d["id"]: d for d in json.loads(report_path.read_text(encoding="utf-8")).get("cases", [])}
        except (json.JSONDecodeError, KeyError, TypeError, UnicodeDecodeError, OSError):
            # exFAT can hand back corrupt bytes after an unclean unmount; rebuild instead of crashing.
            print(f"warning: ignoring unreadable prior report {report_path}", file=sys.stderr)
            prior = {}
    for r in reports:
        prior[r["id"]] = r
    cases = [prior[k] for k in sorted(prior)]
    malicious = [c for c in cases if c.get("is_threat")]
    benign = [c for c in cases if c.get("is_benign")]
    summary = {
        "cases_run": len(cases),
        "detection_rate": round(sum(c.get("detected", False) for c in malicious) / len(malicious), 3) if malicious else None,
        "false_positive_rate": round(sum(not c.get("ok", True) for c in benign) / len(benign), 3) if benign else None,
        "median_ms": round(statistics.median([c.get("median_ms", 0) for c in cases]), 2) if cases else 0.0,
        "p95_ms": max([c.get("p95_ms", 0) for c in cases], default=0.0),
    }
    # Write atomically + fsync so a drive hiccup cannot leave a half-written report.
    import os as _os
    tmp_path = report_path.with_suffix(".json.tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps({"summary": summary, "cases": cases}, indent=2))
        fh.flush()
        _os.fsync(fh.fileno())
    _os.replace(tmp_path, report_path)
    print(f"summary: {summary} -> {report_path}")
    return 0 if all(r["ok"] for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
