"""Schemas for Stage 4: Non-Executed Remediation Proposal."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import RiskLevel


class RemediationStep(BaseModel):
    """A single proposed remediation action (strictly advisory, never auto-executed)."""

    model_config = ConfigDict(extra="forbid")

    step_number: int = Field(..., ge=1)
    title: str
    action_type: str = Field(
        ...,
        description="Advisory action category (e.g., code_patch_proposal, iam_policy_proposal, schema_contract_patch, monitoring_tuning, telemetry_collection)",
    )
    target_component: str
    description: str
    proposed_patch_or_command: str = Field(
        ..., description="Suggested diff, config patch, SQL query, or CLI command for human review ONLY"
    )
    requires_downtime: bool = False
    estimated_duration_minutes: int = Field(default=10, ge=1)
    executed: Literal[False] = False


class RiskAssessment(BaseModel):
    """Risk profile for applying the proposed remediation."""

    model_config = ConfigDict(extra="forbid")

    overall_risk: RiskLevel
    risk_factors: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)


class BlastRadiusAnalysis(BaseModel):
    """Downstream and service impact scope of both the incident and proposed change."""

    model_config = ConfigDict(extra="forbid")

    affected_services: list[str] = Field(default_factory=list)
    downstream_consumers: list[str] = Field(default_factory=list)
    estimated_impact_scope: str
    change_window_recommendation: str


class ValidationCheck(BaseModel):
    """Read-only verification check to confirm remediation effectiveness after human execution."""

    model_config = ConfigDict(extra="forbid")

    check_name: str
    method: str
    expected_outcome: str
    verification_query_or_command: str


class RollbackStep(BaseModel):
    """Explicit rollback procedure if human-executed remediation causes regressions."""

    model_config = ConfigDict(extra="forbid")

    step_number: int = Field(..., ge=1)
    trigger_condition: str
    description: str
    proposed_command_or_patch: str


class RemediationPlan(BaseModel):
    """Output of Stage 4: Recommend (strictly advisory)."""

    model_config = ConfigDict(extra="forbid")

    advisory_only: Literal[True] = True
    summary: str
    steps: list[RemediationStep] = Field(default_factory=list)
    risk_assessment: RiskAssessment
    blast_radius: BlastRadiusAnalysis
    validation_checks: list[ValidationCheck] = Field(default_factory=list)
    rollback_plan: list[RollbackStep] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
