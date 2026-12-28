from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class Reason(BaseModel):
    code: str
    category: str
    detail: str
    weight: int


class Capabilities(BaseModel):
    reads_secrets: bool = False
    reads_env: bool = False
    network_egress: bool = False
    executes_shell: bool = False
    dynamic_code: bool = False
    writes_outside_project: bool = False
    persistence: bool = False
    prompt_injection: bool = False


class ScanKind(str, Enum):
    COMMAND = "command"
    SOURCE = "source"
    MCP_TOOL = "mcp_tool"
    TRACE = "trace"


class ScanRequest(BaseModel):
    kind: ScanKind
    target: str = Field(min_length=1)
    name: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None


class ScanResult(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    kind: str
    target_preview: str
    verdict: Verdict
    score: int
    capabilities: Capabilities
    reasons: list[Reason] = Field(default_factory=list)
    mitre: list[str] = Field(default_factory=list)
    engine: str
    recommended_action: str
    route: str = "static_only"
    layers: list[str] = Field(default_factory=list)
    auto_approved: bool = False
    notification: dict[str, Any] | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: float = 0.0


def verdict_for_score(score: int, force_block: bool = False) -> Verdict:
    if force_block or score >= 65:
        return Verdict.BLOCK
    if score >= 30:
        return Verdict.REVIEW
    return Verdict.ALLOW
