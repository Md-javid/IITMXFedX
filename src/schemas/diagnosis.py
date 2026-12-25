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
    quotes_checked: int = Field(default=0, ge=0)
    quotes_verified: int = Field(default=0, ge=0)
    unsupported_terms: list[str] = Field(
        default_factory=list, description="Technical names in the root cause that do not occur in the cited evidence"
    )


class EvidenceQuote(BaseModel):
    """Verbatim text supporting one claim, checked against the evidence it cites."""

    model_config = ConfigDict(extra="forbid")

    claim: str
    quote: str
    evidence_id: str
    verified: bool = False


class OnsetRecord(BaseModel):
    """When the failure began and what established that time."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str | None = None
    determined_by: str = ""
    evidence_id: str = ""


class CauseCandidateRecord(BaseModel):
    """One change or condition considered as the cause, with its scores and the reasons for them."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    kind: Literal["change", "condition", "symptom"]
    description: str
    occurred_at: str | None = None
    relative_to_onset: str = ""
    score: float = Field(..., ge=0.0, le=1.0)
    timing: float = Field(..., ge=0.0, le=1.0)
    scope: float = Field(..., ge=0.0, le=1.0)
    mechanism: float = Field(..., ge=0.0, le=1.0)
    verdict: str
    reasons: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class RootCauseChange(BaseModel):
    """The change held responsible, in structured form so that remediation can use real values."""

    model_config = ConfigDict(extra="forbid")

    source: str
    reference: str
    title: str = ""
    component: str = ""
    effect: str
    target: str = ""
    before: str | None = None
    after: str | None = None
    path: str = ""
    principal: str = ""
    consumers: list[str] = Field(default_factory=list)
    occurred_at: str | None = None
    evidence_id: str


class ModelReview(BaseModel):
    """What a language model concluded, and whether its claims survived verification."""

    model_config = ConfigDict(extra="forbid")

    model: str
    statement: str
    failure_domain: str
    agrees_with_engine: bool
    accepted: bool
    notes: list[str] = Field(default_factory=list)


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
    analysis_status: str = Field(default="", description="determined, probable, competing, inconclusive, contradictory or false_alarm")
    canonical_class: str = Field(default="", description="Canonical family of a custom failure_domain")
    contributing_domains: list[ExtensibleFailureDomain] = Field(default_factory=list)
    mechanism: str = ""
    mechanism_title: str = ""
    fault_service: str = ""
    onset: OnsetRecord | None = None
    root_cause_change: RootCauseChange | None = None
    evidence_quotes: list[EvidenceQuote] = Field(default_factory=list)
    cause_candidates: list[CauseCandidateRecord] = Field(default_factory=list)
    model_review: ModelReview | None = None
