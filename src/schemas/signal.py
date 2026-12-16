"""Schemas for Stage 1: Abnormal Signal ingestion and Detection."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import ExtensibleFailureDomain, Severity, SignalClassification


class AbnormalSignal(BaseModel):
    """Normalized abnormal signal ingested by the framework."""

    model_config = ConfigDict(extra="allow")

    signal_id: str = Field(..., min_length=1, description="Unique identifier for the alert/event")
    source: str = Field(..., min_length=1, description="Alerting or telemetry source system")
    title: str = Field(..., min_length=1, description="Concise alert title")
    description: str = Field(..., description="Detailed alert description or message")
    timestamp: str = Field(..., description="ISO-8601 UTC timestamp of the abnormal signal")
    service: str = Field(..., min_length=1, description="Primary affected service, job, or pipeline")
    environment: str = Field(default="production", description="Runtime environment")
    severity_hint: str | None = Field(default=None, description="Upstream alerting tool severity")
    alert_type: str = Field(
        default="anomaly",
        description="Alert category (metric_spike, job_failure, error_rate, etc.)",
    )
    metrics_snapshot: dict[str, Any] = Field(
        default_factory=dict, description="Point-in-time metric values"
    )
    tags: dict[str, str] = Field(default_factory=dict, description="Key-value metadata labels")
    raw_payload: dict[str, Any] = Field(
        default_factory=dict, description="Optional raw normalized event details"
    )


class DetectionResult(BaseModel):
    """Output of Stage 1: Observe & Detect."""

    model_config = ConfigDict(extra="forbid")

    signal_id: str
    classification: SignalClassification
    is_true_incident: bool
    failure_domain: ExtensibleFailureDomain
    secondary_domains: list[ExtensibleFailureDomain] = Field(default_factory=list)
    severity: Severity
    rationale: str = Field(..., min_length=10)
    initial_confidence: float = Field(..., ge=0.0, le=1.0)
    indicators_observed: list[str] = Field(default_factory=list)
    recommended_first_checks: list[str] = Field(default_factory=list)
