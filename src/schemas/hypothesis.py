"""Schemas for Stage 2: Hypothesis-driven Investigation Loop."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import ExtensibleFailureDomain, HypothesisStatus


class Hypothesis(BaseModel):
    """Ranked investigation hypothesis tracked and updated across tool calls."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(..., pattern=r"^H-\d{2,}$")
    statement: str = Field(..., min_length=5)
    failure_domain: ExtensibleFailureDomain
    confidence: float = Field(..., ge=0.0, le=1.0)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    refuting_evidence_ids: list[str] = Field(default_factory=list)
    reasoning_notes: list[str] = Field(default_factory=list)
    last_updated_step: int = Field(default=0, ge=0)


class TimelineEvent(BaseModel):
    """Chronologically ordered event in the reconstructed incident timeline."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str
    source: str
    event_type: str
    summary: str
    evidence_ids: list[str] = Field(..., min_length=1)


class DependencyEdge(BaseModel):
    """Directed upstream -> downstream dependency relationship."""

    model_config = ConfigDict(extra="forbid")

    upstream: str
    downstream: str
    relationship: str
    evidence_ids: list[str] = Field(default_factory=list)


class HypothesisUpdateRecord(BaseModel):
    """Captures a single hypothesis score/status transition at an investigation step."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str
    previous_confidence: float = Field(..., ge=0.0, le=1.0)
    new_confidence: float = Field(..., ge=0.0, le=1.0)
    new_status: HypothesisStatus
    reason: str
    cited_evidence_ids: list[str] = Field(default_factory=list)


class InvestigationStepTrace(BaseModel):
    """Full audit trace for a single iteration of the hypothesis-driven loop."""

    model_config = ConfigDict(extra="forbid")

    step_number: int = Field(..., ge=1)
    thought: str
    selected_tool: str
    tool_params: dict[str, Any] = Field(default_factory=dict)
    evidence_ids_collected: list[str] = Field(default_factory=list)
    masked_snippet: str = ""
    hypothesis_updates: list[HypothesisUpdateRecord] = Field(default_factory=list)
    decision: str
    latency_ms: float = Field(default=0.0, ge=0.0)
    timestamp: str


class InvestigationResult(BaseModel):
    """Output of Stage 2: Investigate."""

    model_config = ConfigDict(extra="forbid")

    hypotheses: list[Hypothesis] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    dependencies: list[DependencyEdge] = Field(default_factory=list)
    steps: list[InvestigationStepTrace] = Field(default_factory=list)
    converged: bool = False
    stop_reason: str
    tools_invoked: list[str] = Field(default_factory=list)
    missing_sources: list[str] = Field(default_factory=list)
    conflicting_signals_detected: bool = False
