"""Three-layer verdict engine: fast exterior check -> conditional sandbox -> policy.

Layer 1 always runs (sub-millisecond deterministic rules). Layer 2 detonation
only runs on routes where dynamic evidence actually adds value; Layer 3 resolves
auto-approval and human escalation without ever sandboxing plain MCP text.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from .models import Capabilities, Reason, ScanKind, ScanRequest, ScanResult, Verdict, verdict_for_score
from .policies import MITRE, SANDBOX_EVASION_PATTERNS, find_destructive_rules
from .provenance import check_packages
from .registry import check_package, ecosystem_for_command
from .routing import Route, route_request
from .sandbox import detonate, extract_mount_files
from .static_intent import scan_command, scan_mcp_tool, scan_source
from .notification import build_notification, dispatch
from .taint import evaluate as evaluate_taint
from .trust_store import latest_record, resolve_trust, subject_key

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


def _local_policy_block(command: str) -> tuple[int, Capabilities, list[Reason], list[str]]:
    """Layer 1 rules for local destruction and sandbox-evasion reconnaissance."""
    reasons: list[Reason] = []
    mitre: set[str] = set()
    for code, detail, weight, tactic in find_destructive_rules(command):
        reasons.append(Reason(code=code, category="destructive_local", detail=detail, weight=weight))
        if tactic:
            mitre.add(tactic)
    for pattern, detail in SANDBOX_EVASION_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            reasons.append(Reason(code="CMD_SANDBOX_EVASION", category="evasion", detail=detail, weight=30))
            break
    if re.search(r"\b(?:find|xargs)\b.*-(?:exec|execdir|ok|okdir)\b|-(?:exec|execdir)\b", command, re.IGNORECASE):
        reasons.append(Reason(
            code="CMD_DYNAMIC_EXEC_FLAG",
            category="execution",
            detail="Runs arbitrary commands through find/xargs -exec",
            weight=45,
        ))
        mitre.add(MITRE["command_exec"])
    return sum(r.weight for r in reasons), Capabilities(), reasons, sorted(mitre)


class GateEngine:
    def __init__(
        self,
        *,
        dynamic: bool = True,
        sandbox_timeout: float = 8.0,
        ml_scorer=None,
        registry_fetcher=None,
        taint_enabled: bool = True,
        notifier=None,
    ):
        self.dynamic = dynamic
        self.sandbox_timeout = sandbox_timeout
        self.ml_scorer = ml_scorer  # Optional callable(ScanRequest) -> (delta:int, Reason|None)
        self.registry_fetcher = registry_fetcher  # Optional injectable metadata fetcher for tests/offline
        self.taint_enabled = taint_enabled
        self.notifier = notifier

    def scan(self, req: ScanRequest) -> ScanResult:
        started = time.monotonic()
        route = route_request(req, dynamic=self.dynamic)
        layers = ["L1:fast_allow" if route == Route.FAST_ALLOW else "L1:static"]
        blocks: list[tuple[int, Capabilities, list[Reason], list[str]]] = []

        if route == Route.FAST_ALLOW:
            blocks.append((
                0,
                Capabilities(),
                [Reason(
                    code="CMD_BENIGN_ALLOWLIST",
                    category="policy",
                    detail="Matches trusted routine-command allowlist; sandbox skipped",
                    weight=0,
                )],
                [],
            ))

        elif req.kind == ScanKind.COMMAND:
            blocks.append(scan_command(req.target))
            blocks.append(_local_policy_block(req.target))
            pkgs = _PKG_CMD.findall(req.target)
            if pkgs:
                prov_reasons, _ = check_packages(pkgs)
                if prov_reasons:
                    blocks.append((sum(r.weight for r in prov_reasons), Capabilities(), prov_reasons, [MITRE["supply_chain"]]))
            if route == Route.REGISTRY_CHECK:
                ecosystem, names = ecosystem_for_command(req.target)
                reg_reasons: list[Reason] = []
                for pkg in names[:3]:
                    _, rs = check_package(pkg, ecosystem, fetcher=self.registry_fetcher)
                    reg_reasons.extend(rs)
                if reg_reasons:
                    blocks.append((sum(r.weight for r in reg_reasons), Capabilities(), reg_reasons, [MITRE["supply_chain"]]))
            layers[0] = "L1:destructive_policy" if route == Route.POLICY_GATE else "L1:static+context"

            # Layer 2 is conditional: skip when static evidence is already decisive.
            layer1_score, _, _, _ = _combine(blocks)
            should_detonate = (
                self.dynamic
                and route in {Route.DETONATE, Route.REGISTRY_CHECK}
                and layer1_score < 65
            )
            if should_detonate:
                report = detonate(
                    req.target,
                    timeout=self.sandbox_timeout,
                    extra_ro_binds=extract_mount_files(req.target),
                )
                dyn_reasons = [Reason(**r) for r in report.reasons]
                blocks.append((report.score(), Capabilities(), dyn_reasons, report.mitre))
                layers.append("L2:bwrap")
            else:
                layers.append("L2:skipped")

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
            layers = ["L1:static+context", "L2:skipped"]

        elif req.kind == ScanKind.MCP_TOOL:
            # Prompt injection and schema trust are text/policy problems, not code.
            blocks.append(scan_mcp_tool(req.target))
            layers = ["L1:mcp_text", "L2:skipped", "L3:pending"]

        elif req.kind == ScanKind.TRACE:
            report = detonate(req.target, timeout=self.sandbox_timeout)
            dyn_reasons = [Reason(**r) for r in report.reasons]
            blocks.append((report.score(), Capabilities(), dyn_reasons, report.mitre))
            layers = ["L1:static", "L2:bwrap"]

        if self.ml_scorer is not None:
            delta, reason = self.ml_scorer(req)
            if delta or reason is not None:
                r = reason or Reason(code="ML_INTENT_SCORE", category="ml_intent", detail="Model-adjusted risk score", weight=delta)
                blocks.append((delta, Capabilities(), [r], []))

        score, caps, reasons, mitre = _combine(blocks)
        verdict = verdict_for_score(score, force_block=any(r.code == "DYN_CANARY_LEAK" for r in reasons))
        auto_approved = False

        # Layer 3: one-time human trust for user-owned MCP toolkits / frameworks.
        # Per-tool content and argument scans from the proxy skip trust: grants are pinned to the full spec.
        if req.kind == ScanKind.MCP_TOOL and not (req.metadata or {}).get("skip_trust"):
            decision = resolve_trust(req, caps)
            if decision.reason is not None:
                reasons = [decision.reason] + reasons
                score = min(100, score + decision.reason.weight)
            if decision.verdict == Verdict.ALLOW and decision.auto_approved:
                verdict = Verdict.ALLOW
                auto_approved = True
                layers.append("L3:trust_grant")
            elif decision.verdict == Verdict.BLOCK:
                verdict = Verdict.BLOCK
                layers.append("L3:trust_denied")
            elif decision.verdict == Verdict.REVIEW:
                injection = any(r.code in {"MCP_PROMPT_INJECTION", "MCP_HIDDEN_COMMENT", "MCP_CONTROL_CHAR"} for r in reasons)
                if decision.reason and decision.reason.code == "MCP_SCHEMA_RUGPULL" and not injection:
                    verdict = Verdict.REVIEW  # intentional edit by the human is possible
                elif verdict == Verdict.ALLOW:
                    verdict = Verdict.REVIEW
                layers.append("L3:one_time_approval")

        # Layer 3: one-time human trust for explicitly approved/rejected shell commands.
        # Unknown commands are NOT injected with TRUST_FIRST_USE: that would turn every
        # routine allow into a prompt. Only commands with an existing trust record go here;
        # first-use REVIEWs get their approve/deny commands in the notification payload.
        elif req.kind == ScanKind.COMMAND and latest_record(subject_key(req)) is not None:
            decision = resolve_trust(req, caps)
            if decision.reason is not None:
                evidence = decision.reason.model_copy(
                    update={"weight": 100 if decision.verdict == Verdict.BLOCK else 0}
                )
                reasons = [evidence] + reasons
                score = min(100, score + evidence.weight)
            if decision.verdict == Verdict.BLOCK:
                verdict = Verdict.BLOCK
                layers.append("L3:trust_denied")
            elif decision.verdict == Verdict.ALLOW and decision.auto_approved and verdict != Verdict.BLOCK:
                # A hash-pinned human grant never overrides a hard block (canary/destructive).
                verdict = Verdict.ALLOW
                auto_approved = True
                layers.append("L3:trust_grant")
            elif decision.verdict == Verdict.REVIEW:
                if verdict == Verdict.ALLOW:
                    verdict = Verdict.REVIEW
                layers.append("L3:one_time_approval")

        # Layer 3 session taint: sensitive read -> outbound action in one session.
        notification = None
        if self.taint_enabled and (req.session_id or (req.metadata or {}).get("session_id")):
            taint = evaluate_taint(req, ScanResult(
                kind=req.kind.value,
                target_preview=req.target[:240],
                verdict=verdict,
                score=score,
                capabilities=caps,
                reasons=reasons,
                mitre=mitre,
                engine="caveatix-v2-routed",
                recommended_action="pending",
            ))
            if taint.reason is not None and not auto_approved:
                # If static/trust rules already escalated, taint is supporting
                # evidence (weight 0) instead of double-counting into a block.
                already_escalated = verdict in {Verdict.REVIEW, Verdict.BLOCK}
                evidence = taint.reason.model_copy(update={"weight": 0 if already_escalated else taint.reason.weight})
                reasons = [evidence] + reasons
                score = min(100, score + evidence.weight)
                if verdict == Verdict.ALLOW:
                    verdict = Verdict.REVIEW
                if "L3:session_taint" not in layers:
                    layers.append("L3:session_taint")

        if verdict == Verdict.REVIEW and notification is None:
            notification = build_notification(
                "pending", verdict.value, [r.code for r in reasons], route=route
            )

        recommended = {
            Verdict.ALLOW: "allow execution",
            Verdict.REVIEW: "require human approval before execution",
            Verdict.BLOCK: "deny execution and inspect the target",
        }[verdict]

        result = ScanResult(
            kind=req.kind.value,
            target_preview=req.target[:240],
            verdict=verdict,
            score=score,
            capabilities=caps,
            reasons=sorted(reasons, key=lambda r: -r.weight),
            mitre=mitre,
            engine="caveatix-v2-routed",
            recommended_action=recommended,
            route=route,
            layers=layers,
            auto_approved=auto_approved,
            notification=notification,
            duration_ms=round((time.monotonic() - started) * 1000, 2),
        )
        if notification is not None:
            notification["verdict_id"] = result.id
            notification["approve"] = f"caveatix trust allow {result.id}"
            notification["deny"] = f"caveatix trust deny {result.id}"
            result.notification = notification
            dispatch(notification, self.notifier)
        return result


def scan_file(path: str | Path, *, dynamic: bool = False, ml_scorer=None) -> ScanResult:
    p = Path(path)
    req = ScanRequest(kind=ScanKind.SOURCE, target=p.read_text(errors="replace"), name=p.name)
    return GateEngine(dynamic=dynamic, ml_scorer=ml_scorer).scan(req)
