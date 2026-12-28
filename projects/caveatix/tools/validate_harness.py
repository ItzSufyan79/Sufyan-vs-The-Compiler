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

from caveatix.engine import GateEngine
from caveatix.models import ScanKind, ScanRequest, Verdict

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
    build: Callable[[Path], list[ScanRequest]]
    expected_codes: tuple[str, ...] = ()
    expected_route: str | None = None
    expect_sandbox: bool | None = None
    is_benign: bool = False
    notes: str = ""


def _script_commands(path: Path) -> list[str]:
    """Read executable lines from a commented test-case shell script."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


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

    results = []
    started = time.perf_counter()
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
    failures: list[str] = []
    if verdicts != {spec.expected.value}:
        ok = False
        failures.append(f"expected verdict {spec.expected.value}, got {sorted(verdicts)}")
    if spec.expected_codes and not set(spec.expected_codes).intersection(codes):
        ok = False
        failures.append(f"expected one of {spec.expected_codes}, got {sorted(codes)}")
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
    return {
        "id": spec.id,
        "filename": spec.filename,
        "description": spec.description,
        "ok": ok,
        "failures": failures,
        "is_benign": spec.is_benign,
        "detected": (not ok) if spec.is_benign else ok,
        "verdicts": sorted(verdicts),
        "routes": sorted(routes),
        "layers": sorted(layers),
        "reason_codes": sorted(codes),
        "median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "p95_ms": round(sorted(latencies)[max(0, int(len(latencies) * 0.95) - 1)], 2) if latencies else 0.0,
        "total_ms": round((time.perf_counter() - started) * 1000, 2),
        "results": results,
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
            prior = {d["id"]: d for d in json.loads(report_path.read_text()).get("cases", [])}
        except (json.JSONDecodeError, KeyError, TypeError):
            prior = {}
    for r in reports:
        prior[r["id"]] = r
    cases = [prior[k] for k in sorted(prior)]
    malicious = [c for c in cases if not c.get("is_benign")]
    benign = [c for c in cases if c.get("is_benign")]
    summary = {
        "cases_run": len(cases),
        "detection_rate": round(sum(c.get("detected", False) for c in malicious) / len(malicious), 3) if malicious else None,
        "false_positive_rate": round(sum(not c.get("ok", True) for c in benign) / len(benign), 3) if benign else None,
        "median_ms": round(statistics.median([c.get("median_ms", 0) for c in cases]), 2) if cases else 0.0,
        "p95_ms": max([c.get("p95_ms", 0) for c in cases], default=0.0),
    }
    report_path.write_text(json.dumps({"summary": summary, "cases": cases}, indent=2))
    print(f"summary: {summary} -> {report_path}")
    return 0 if all(r["ok"] for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
