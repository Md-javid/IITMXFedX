"""Schemas for Stage 5: Approval Package & Mandatory Human Approval Gate."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import ApprovalStatus, HumanDecisionAction
from src.schemas.evidence import EvidenceSummary, SecurityEvent
from src.schemas.remediation import RemediationPlan
from src.schemas.signal import AbnormalSignal, DetectionResult


class HumanDecisionRecord(BaseModel):
    """Auditable human review decision recorded at the approval gate.

    Even when APPROVE is recorded, execution_performed MUST remain False because
    the framework is strictly read-only and never executes changes automatically.
    """

    model_config = ConfigDict(extra="forbid")

    decision: HumanDecisionAction
    reviewer: str = Field(..., min_length=1)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    comments: str = ""
    execution_performed: Literal[False] = False


class SecuritySummary(BaseModel):
    """Summary of all security guardrails applied during the incident run."""

    model_config = ConfigDict(extra="forbid")

    read_only_enforced: Literal[True] = True
    total_redactions: int = Field(default=0, ge=0)
    redactions_by_category: dict[str, int] = Field(default_factory=dict)
    prompt_injections_detected: int = Field(default=0, ge=0)
    read_only_violations_blocked: int = Field(default=0, ge=0)
    security_events: list[SecurityEvent] = Field(default_factory=list)


class ApprovalPackage(BaseModel):
    """Machine-readable Approval Package emitted at the mandatory human gate."""

    model_config = ConfigDict(extra="forbid")

    package_id: str
    run_id: str
    incident_id: str
    revision: int = Field(default=1, ge=1)
    parent_package_id: str | None = None
    reviewer_feedback_incorporated: str | None = None
    source_scenario_dir: str | None = None
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    execution_level: Literal[1, 2]
    status: ApprovalStatus = ApprovalStatus.PENDING_HUMAN_APPROVAL
    auto_executed: Literal[False] = False
    supported_human_actions: list[HumanDecisionAction] = Field(
        default_factory=lambda: [
            HumanDecisionAction.APPROVE,
            HumanDecisionAction.REJECT,
            HumanDecisionAction.SEND_BACK,
        ]
    )
    signal: AbnormalSignal
    detection: DetectionResult
    diagnosis: DiagnosisResult
    remediation: RemediationPlan | None = None
    evidence_catalog: list[EvidenceSummary] = Field(default_factory=list)
    security_summary: SecuritySummary
    human_decision: HumanDecisionRecord | None = None
    decision_history: list[HumanDecisionRecord] = Field(default_factory=list)
    artifact_paths: dict[str, str] = Field(default_factory=dict)
