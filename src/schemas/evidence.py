"""Schemas for Evidence collection, Security events, and EvidenceStore."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import AccessMode, RiskLevel


class SecurityEvent(BaseModel):
    """Audit event raised by security guardrails (redaction, read-only guard, injection guard)."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    event_type: Literal[
        "REDACTION_APPLIED",
        "PROMPT_INJECTION_DETECTED",
        "READ_ONLY_VIOLATION_BLOCKED",
        "OUTPUT_POLICY_VIOLATION_BLOCKED",
        "INVALID_CITATION_BLOCKED",
    ]
    severity: RiskLevel
    tool_name: str
    evidence_id: str | None = None
    description: str
    matched_patterns: list[str] = Field(default_factory=list)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class EvidenceItem(BaseModel):
    """Immutable, redacted, verifiable evidence record from a read-only tool call."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(..., pattern=r"^EV-\d{3,}$")
    tool_name: str
    source_system: str
    artifact_type: str
    query_params: dict[str, Any] = Field(default_factory=dict)
    timestamp: str | None = Field(
        default=None, description="Primary event timestamp within the artifact, if applicable"
    )
    collected_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    summary: str
    content: str = Field(..., description="Redacted textual representation of the artifact")
    wrapped_for_llm: str = Field(
        ..., description="Untrusted-data delimiter-wrapped payload safe for LLM consumption"
    )
    structured_data: dict[str, Any] = Field(
        default_factory=dict, description="Redacted structured fields extracted from the tool output"
    )
    content_sha256: str
    redaction_count: int = Field(default=0, ge=0)
    redacted_categories: dict[str, int] = Field(default_factory=dict)
    injection_detected: bool = False
    injection_patterns: list[str] = Field(default_factory=list)
    access_mode: Literal[AccessMode.READ_ONLY] = AccessMode.READ_ONLY


class EvidenceSummary(BaseModel):
    """Compact evidence reference embedded in approval packages and traces."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    tool_name: str
    source_system: str
    artifact_type: str
    timestamp: str | None = None
    summary: str
    snippet: str
    content_sha256: str
    redaction_count: int = 0
    injection_detected: bool = False


class EvidenceStore:
    """In-memory verifiable registry of all evidence collected during a single run."""

    def __init__(self) -> None:
        self._items: dict[str, EvidenceItem] = {}
        self._counter: int = 0
        self._security_events: list[SecurityEvent] = []
        self._sec_counter: int = 0

    def next_evidence_id(self) -> str:
        self._counter += 1
        return f"EV-{self._counter:03d}"

    def add(self, item: EvidenceItem) -> EvidenceItem:
        if item.evidence_id in self._items:
            raise ValueError(f"Duplicate evidence_id: {item.evidence_id}")
        self._items[item.evidence_id] = item
        return item

    def record_security_event(
        self,
        *,
        event_type: Literal[
            "REDACTION_APPLIED",
            "PROMPT_INJECTION_DETECTED",
            "READ_ONLY_VIOLATION_BLOCKED",
            "OUTPUT_POLICY_VIOLATION_BLOCKED",
            "INVALID_CITATION_BLOCKED",
        ],
        severity: RiskLevel,
        tool_name: str,
        description: str,
        evidence_id: str | None = None,
        matched_patterns: list[str] | None = None,
    ) -> SecurityEvent:
        self._sec_counter += 1
        event = SecurityEvent(
            event_id=f"SEC-{self._sec_counter:03d}",
            event_type=event_type,
            severity=severity,
            tool_name=tool_name,
            evidence_id=evidence_id,
            description=description,
            matched_patterns=matched_patterns or [],
        )
        self._security_events.append(event)
        return event

    def get(self, evidence_id: str) -> EvidenceItem | None:
        return self._items.get(evidence_id)

    def exists(self, evidence_id: str) -> bool:
        return evidence_id in self._items

    def all_ids(self) -> set[str]:
        return set(self._items.keys())

    def all_items(self) -> list[EvidenceItem]:
        return list(self._items.values())

    def security_events(self) -> list[SecurityEvent]:
        return list(self._security_events)

    def unique_sources(self) -> set[str]:
        return {item.source_system for item in self._items.values()}

    def summaries(self, max_snippet_chars: int = 320) -> list[EvidenceSummary]:
        results: list[EvidenceSummary] = []
        for item in self._items.values():
            snippet = item.content[:max_snippet_chars]
            if len(item.content) > max_snippet_chars:
                snippet += "... [truncated]"
            results.append(
                EvidenceSummary(
                    evidence_id=item.evidence_id,
                    tool_name=item.tool_name,
                    source_system=item.source_system,
                    artifact_type=item.artifact_type,
                    timestamp=item.timestamp,
                    summary=item.summary,
                    snippet=snippet,
                    content_sha256=item.content_sha256,
                    redaction_count=item.redaction_count,
                    injection_detected=item.injection_detected,
                )
            )
        return results

    @staticmethod
    def compute_sha256(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
