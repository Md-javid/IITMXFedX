"""Schemas for Reproducibility, Usage Declarations, Open-Source Attributions, and Traces."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import AccessMode, ApprovalStatus
from src.schemas.evidence import EvidenceSummary, SecurityEvent
from src.schemas.hypothesis import InvestigationStepTrace


class PromptVersionRecord(BaseModel):
    """Immutable hash and version record of a stage prompt template."""

    model_config = ConfigDict(extra="forbid")

    stage: str
    prompt_name: str
    version: str
    sha256: str


class StageTelemetry(BaseModel):
    """Per-stage latency, token consumption, and tool-call counts."""

    model_config = ConfigDict(extra="forbid")

    stage_name: str
    started_at: str
    completed_at: str
    latency_ms: float = Field(..., ge=0.0)
    llm_calls: int = Field(default=0, ge=0)
    reasoning_engine_calls: int = Field(default=0, ge=0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)


class ExternalServiceRecord(BaseModel):
    """Declared external or sandbox service queried during a run."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    adapter_type: str
    access_mode: Literal[AccessMode.READ_ONLY] = AccessMode.READ_ONLY
    call_count: int = Field(default=0, ge=0)


class OpenSourceAttribution(BaseModel):
    """License and attribution record for open-source dependencies and public models."""

    model_config = ConfigDict(extra="forbid")

    name: str
    category: Literal["library", "model_provider", "runtime"]
    license: str
    purpose: str


class UsageDeclaration(BaseModel):
    """Automated reproducibility and telemetry artifact emitted per run."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    incident_id: str
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    framework_name: str
    framework_version: str
    execution_level: Literal[1, 2]
    model_provider: str
    model_name: str
    model_version: str
    temperature: float | None
    seed: int
    model_request_settings: dict[str, Any] = Field(default_factory=dict, description="Settings sent to the language model with every call. Empty when no model was configured")
    max_steps: int
    config_snapshot: dict[str, Any]
    config_sha256: str
    prompt_versions: list[PromptVersionRecord] = Field(default_factory=list)
    stage_telemetry: list[StageTelemetry] = Field(default_factory=list)
    total_llm_calls: int = Field(default=0, ge=0, description="Calls the provider answered, including answers that were rejected. Calls without an answer are in model_fallbacks")
    total_reasoning_engine_calls: int = Field(default=0, ge=0)
    token_accounting: Literal["not_applicable_no_llm", "provider_reported", "estimated"] = "not_applicable_no_llm"
    model_fallbacks: list[dict[str, str]] = Field(
        default_factory=list, description="Stages where the model failed and the deterministic engine was used"
    )
    knowledge_catalog: dict[str, str] = Field(default_factory=dict)
    total_input_tokens: int = Field(default=0, ge=0)
    total_output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    total_tool_calls: int = Field(default=0, ge=0)
    total_latency_ms: float = Field(default=0.0, ge=0.0)
    redactions_applied: int = Field(default=0, ge=0)
    injection_attempts_blocked: int = Field(default=0, ge=0)
    external_services_used: list[ExternalServiceRecord] = Field(default_factory=list)
    open_source_attributions: list[OpenSourceAttribution] = Field(default_factory=list)

    @property
    def settings_text(self) -> str:
        """The settings in words. With a model, only what was sent to it."""
        if not self.model_request_settings:
            return f"seed {self.seed}, temperature {self.temperature}"
        return "sent to the model: " + ", ".join(f"{key} {value}" for key, value in self.model_request_settings.items())


class StageTraceEvent(BaseModel):
    """High-level reasoning trace entry for a workflow stage."""

    model_config = ConfigDict(extra="forbid")

    stage: str
    timestamp: str
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class ReasoningTrace(BaseModel):
    """Complete auditable reasoning trace exported as trace.json and trace.log."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    incident_id: str
    started_at: str
    completed_at: str
    status: ApprovalStatus
    stage_events: list[StageTraceEvent] = Field(default_factory=list)
    investigation_steps: list[InvestigationStepTrace] = Field(default_factory=list)
    security_events: list[SecurityEvent] = Field(default_factory=list)
    evidence_summaries: list[EvidenceSummary] = Field(default_factory=list)
