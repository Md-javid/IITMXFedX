"""Schemas for Stage 3: Root Cause Diagnosis & Citation Verification."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from src.schemas.enums import (
    EpistemicStatus,
    ExtensibleFailureDomain,
    HypothesisStatus,
    Severity,
)
from src.schemas.hypothesis import TimelineEvent

_STAGE_LABEL_ALIASES = {
    "ROOT_CAUSE": "TRIGGER",
    "CAUSE": "TRIGGER",
    "CHANGE": "TRIGGER",
    "CASCADE": "PROPAGATION",
    "FAILURE": "IMPACT",
    "EFFECT": "IMPACT",
    "ALERT": "SYMPTOM",
    "SIGNAL": "SYMPTOM",
}


def _normalize_stage_label(value: str) -> str:
    upper = str(value or "OBSERVATION").strip().upper()
    if upper in {"TRIGGER", "PROPAGATION", "IMPACT", "SYMPTOM", "OBSERVATION"}:
        return upper
    return _STAGE_LABEL_ALIASES.get(upper, "OBSERVATION")


NormalizedStageLabel = Annotated[
    Literal["TRIGGER", "PROPAGATION", "IMPACT", "SYMPTOM", "OBSERVATION"],
    BeforeValidator(_normalize_stage_label),
]


class CausalLink(BaseModel):
    """Single node in the trigger -> propagation -> symptom causal chain."""

    model_config = ConfigDict(extra="forbid")

    step_order: int = Field(..., ge=1)
    stage_label: NormalizedStageLabel
    component: str
    description: str
    timestamp: str | None = None
    evidence_ids: list[str] = Field(..., min_length=1)


class AlternativeHypothesis(BaseModel):
    """Alternative hypothesis explicitly evaluated and ruled out or left inconclusive."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str
    statement: str
    status: HypothesisStatus
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)


class MissingEvidenceGap(BaseModel):
    """Explicit epistemic humility record describing missing telemetry or artifacts."""

    model_config = ConfigDict(extra="forbid")

    artifact_needed: str
    source_system: str
    why_needed: str
    impact_on_confidence: str


class CitationVerificationReport(BaseModel):
    """Programmatic audit proving every citation references real retrieved evidence."""

    model_config = ConfigDict(extra="forbid")

    total_citations_checked: int = Field(..., ge=0)
    valid_citations: int = Field(..., ge=0)
    invalid_citations_removed: list[str] = Field(default_factory=list)
    unverified_claims_flagged: list[str] = Field(default_factory=list)
    all_claims_cited: bool


class DiagnosisResult(BaseModel):
    """Output of Stage 3: Diagnose."""

    model_config = ConfigDict(extra="forbid")

    is_true_incident: bool
    failure_domain: ExtensibleFailureDomain
    severity: Severity
    epistemic_status: EpistemicStatus
    primary_root_cause: str = Field(..., min_length=10)
    root_cause_evidence_ids: list[str] = Field(default_factory=list)
    causal_chain: list[CausalLink] = Field(default_factory=list)
    incident_timeline: list[TimelineEvent] = Field(default_factory=list)
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    confidence_rationale: str
    alternative_hypotheses: list[AlternativeHypothesis] = Field(default_factory=list)
    unverified_claims: list[str] = Field(default_factory=list)
    missing_evidence: list[MissingEvidenceGap] = Field(default_factory=list)
    citation_verification: CitationVerificationReport
