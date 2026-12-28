"""Score a target across static intent, provenance, and isolated execution."""

from __future__ import annotations

import re
import time
from pathlib import Path

from .models import Capabilities, Reason, ScanKind, ScanRequest, ScanResult, Verdict, verdict_for_score
from .policies import MITRE
from .provenance import check_packages
from .sandbox import detonate
from .static_intent import scan_command, scan_mcp_tool, scan_source

_PKG_CMD = re.compile(
    r"(?:pip3?|npm|yarn|pnpm|poetry|uv)\s+(?:install|add|i)\s+([^\s;&|]+)",
    re.IGNORECASE,
)


def _combine(
    blocks: list[tuple[int, Capabilities, list[Reason], list[str]]],
) -> tuple[int, Capabilities, list[Reason], list[str]]:
    caps = Capabilities()
    reasons: list[Reason] = []
    mitre: set[str] = set()
    for _score, c, rs, ms in blocks:
        for field in Capabilities.model_fields:
            if getattr(c, field):
                setattr(caps, field, True)
        reasons.extend(rs)
        mitre.update(ms)
    # Deduplicate identical codes while keeping the highest-weight instance.
    seen: dict[str, Reason] = {}
    for r in reasons:
        prev = seen.get(r.code)
        if prev is None or r.weight > prev.weight:
            seen[r.code] = r
    return min(sum(r.weight for r in seen.values()), 100), caps, list(seen.values()), sorted(mitre)


class GateEngine:
    def __init__(self, *, dynamic: bool = True, sandbox_timeout: float = 8.0, ml_scorer=None):
        self.dynamic = dynamic
        self.sandbox_timeout = sandbox_timeout
        self.ml_scorer = ml_scorer  # Optional callable(ScanRequest) -> (delta:int, Reason|None)

    def scan(self, req: ScanRequest) -> ScanResult:
        started = time.monotonic()
        blocks: list[tuple[int, Capabilities, list[Reason], list[str]]] = []

        if req.kind == ScanKind.COMMAND:
            blocks.append(scan_command(req.target))
            pkgs = _PKG_CMD.findall(req.target)
            if pkgs:
                prov_reasons, _ = check_packages(pkgs)
                if prov_reasons:
                    blocks.append((sum(r.weight for r in prov_reasons), Capabilities(), prov_reasons, [MITRE["supply_chain"]]))
            if self.dynamic:
                report = detonate(req.target, timeout=self.sandbox_timeout)
                dyn_reasons = [Reason(**r) for r in report.reasons]
                blocks.append((report.score(), Capabilities(), dyn_reasons, report.mitre))

        elif req.kind == ScanKind.SOURCE:
            blocks.append(scan_source(req.target, req.name or ""))
            pkgs = [m for m in re.findall(
                r"""(?:pip3?|npm|yarn|pnpm|poetry|uv)\s+(?:install|add|i)\s+([\w@/.-]+)""",
                req.target,
            )]
            if pkgs:
                prov_reasons, _ = check_packages(pkgs)
                if prov_reasons:
                    blocks.append((sum(r.weight for r in prov_reasons), Capabilities(), prov_reasons, [MITRE["supply_chain"]]))

        elif req.kind == ScanKind.MCP_TOOL:
            blocks.append(scan_mcp_tool(req.target))

        elif req.kind == ScanKind.TRACE:
            report = detonate(req.target, timeout=self.sandbox_timeout)
            dyn_reasons = [Reason(**r) for r in report.reasons]
            blocks.append((report.score(), Capabilities(), dyn_reasons, report.mitre))

        if self.ml_scorer is not None:
            delta, reason = self.ml_scorer(req)
            if delta or reason is not None:
                r = reason or Reason(code="ML_INTENT_SCORE", category="ml_intent", detail="Model-adjusted risk score", weight=delta)
                blocks.append((delta, Capabilities(), [r], []))

        score, caps, reasons, mitre = _combine(blocks)
        verdict = verdict_for_score(score, force_block=any(r.code == "DYN_CANARY_LEAK" for r in reasons))
        recommended = {
            Verdict.ALLOW: "allow execution",
            Verdict.REVIEW: "require human approval before execution",
            Verdict.BLOCK: "deny execution and inspect the target",
        }[verdict]

        return ScanResult(
            kind=req.kind.value,
            target_preview=req.target[:240],
            verdict=verdict,
            score=score,
            capabilities=caps,
            reasons=sorted(reasons, key=lambda r: -r.weight),
            mitre=mitre,
            engine="caveatix-v1-static+bwrap+provenance" if self.dynamic else "caveatix-v1-static+provenance",
            recommended_action=recommended,
            duration_ms=round((time.monotonic() - started) * 1000, 2),
        )


def scan_file(path: str | Path, *, dynamic: bool = False, ml_scorer=None) -> ScanResult:
    p = Path(path)
    req = ScanRequest(kind=ScanKind.SOURCE, target=p.read_text(errors="replace"), name=p.name)
    return GateEngine(dynamic=dynamic, ml_scorer=ml_scorer).scan(req)
