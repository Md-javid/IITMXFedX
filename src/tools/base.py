"""Abstract ReadOnlyTool base class with automatic guardrails, redaction, and telemetry."""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from src.schemas.enums import AccessMode, RiskLevel
from src.schemas.evidence import EvidenceItem, EvidenceStore
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.security.redactor import SecretPIIRedactor


@dataclass
class RawToolArtifact:
    """Raw pre-redaction payload returned internally by a concrete tool adapter."""

    source_system: str
    artifact_type: str
    summary: str
    content: str
    structured_data: dict[str, Any] = field(default_factory=dict)
    timestamp: str | None = None


class ReadOnlyTool(ABC):
    """Base contract for all pluggable read-only investigation connectors.

    Programmatically enforces:
    - AccessMode.READ_ONLY declaration
    - ReadOnlyGuard parameter & path validation before any data access
    - SecretPIIRedactor masking BEFORE evidence enters EvidenceStore or LLM prompts
    - PromptInjectionGuard scanning & untrusted-data delimiter wrapping
    - Exact call-counting and latency tracking for UsageDeclaration
    """

    access_mode: Literal[AccessMode.READ_ONLY] = AccessMode.READ_ONLY
    allowed_operations: tuple[str, ...] = ("read", "query", "search", "inspect")

    def __init__(
        self,
        *,
        name: str,
        source_system: str,
        adapter_type: str,
        description: str,
        root_dir: Path,
    ) -> None:
        self.name = name
        self.source_system = source_system
        self.adapter_type = adapter_type
        self.description = description
        self.root_dir = Path(root_dir).resolve()
        self.call_count: int = 0
        self.total_latency_ms: float = 0.0

    def is_read_only(self) -> bool:
        return self.access_mode == AccessMode.READ_ONLY

    def parameter_schema(self) -> dict[str, Any]:
        """JSON-schema-like description of supported read-only query parameters."""
        return {"type": "object", "properties": {}}

    def execute(
        self,
        params: dict[str, Any] | None,
        *,
        evidence_store: EvidenceStore,
        redactor: SecretPIIRedactor,
        read_only_guard: ReadOnlyGuard,
        injection_guard: PromptInjectionGuard,
    ) -> list[EvidenceItem]:
        """Execute a strictly read-only query through all mandatory security layers."""
        query_params = dict(params or {})
        start = time.perf_counter()

        try:
            read_only_guard.validate_tool_registration(self)
            read_only_guard.validate_invocation(
                self.name, query_params, action=str(query_params.get("action", "read"))
            )
        except ReadOnlyViolationError as exc:
            evidence_store.record_security_event(
                event_type="READ_ONLY_VIOLATION_BLOCKED",
                severity=RiskLevel.CRITICAL,
                tool_name=self.name,
                description=str(exc),
                matched_patterns=["READ_ONLY_GUARD"],
            )
            raise

        self.call_count += 1
        try:
            raw_artifacts = self._fetch_read_only(query_params, read_only_guard)
        except ReadOnlyViolationError as exc:
            evidence_store.record_security_event(
                event_type="READ_ONLY_VIOLATION_BLOCKED",
                severity=RiskLevel.CRITICAL,
                tool_name=self.name,
                description=str(exc),
                matched_patterns=["READ_ONLY_PATH_OR_MODE"],
            )
            raise
        finally:
            self.total_latency_ms += (time.perf_counter() - start) * 1000.0

        collected: list[EvidenceItem] = []
        redacted_query_params, _, _ = redactor.redact_structure(query_params)

        for raw in raw_artifacts:
            ev_id = evidence_store.next_evidence_id()

            # 1. Secret & PII Redaction BEFORE anything else touches the text
            content_res = redactor.redact_text(raw.content)
            summary_res = redactor.redact_text(raw.summary)
            redacted_struct, struct_count, struct_cats = redactor.redact_structure(
                raw.structured_data
            )

            # Deduplicate per-category counts across rendered content vs structured representation
            merged_cats: dict[str, int] = dict(content_res.counts_by_category)
            for k, v in struct_cats.items():
                merged_cats[k] = max(merged_cats.get(k, 0), v)
            if not merged_cats:
                merged_cats = dict(summary_res.counts_by_category)
            total_redactions = sum(merged_cats.values())

            if total_redactions > 0:
                evidence_store.record_security_event(
                    event_type="REDACTION_APPLIED",
                    severity=RiskLevel.MEDIUM,
                    tool_name=self.name,
                    evidence_id=ev_id,
                    description=(
                        f"Masked {total_redactions} sensitive token(s) across "
                        f"{sorted(merged_cats.keys())} before LLM/trace ingestion."
                    ),
                    matched_patterns=sorted(merged_cats.keys()),
                )

            # 2. Prompt Injection Defense (Data != Instructions)
            inj_res = injection_guard.sanitize_and_wrap(
                content_res.redacted_text,
                evidence_id=ev_id,
                source_system=raw.source_system,
                artifact_type=raw.artifact_type,
            )
            # Also scan and neutralize structured data strings so downstream timeline/reports stay safe
            struct_text = json.dumps(redacted_struct, default=str)
            struct_inj = injection_guard.sanitize_and_wrap(
                struct_text,
                evidence_id=ev_id,
                source_system=raw.source_system,
                artifact_type=raw.artifact_type,
            )
            injection_detected = inj_res.injection_detected or struct_inj.injection_detected
            injection_patterns = sorted(
                set(inj_res.matched_patterns) | set(struct_inj.matched_patterns)
            )
            if injection_detected:
                redacted_struct = _neutralize_structure_injections(
                    redacted_struct,
                    injection_guard,
                    evidence_id=ev_id,
                    source_system=raw.source_system,
                    artifact_type=raw.artifact_type,
                )

            if injection_detected:
                evidence_store.record_security_event(
                    event_type="PROMPT_INJECTION_DETECTED",
                    severity=RiskLevel.HIGH,
                    tool_name=self.name,
                    evidence_id=ev_id,
                    description=(
                        f"Detected and neutralized prompt injection patterns "
                        f"{injection_patterns} inside untrusted artifact from {raw.source_system}."
                    ),
                    matched_patterns=injection_patterns,
                )

            ev_item = EvidenceItem(
                evidence_id=ev_id,
                tool_name=self.name,
                source_system=raw.source_system,
                artifact_type=raw.artifact_type,
                query_params=redacted_query_params,
                timestamp=raw.timestamp,
                summary=summary_res.redacted_text,
                content=inj_res.sanitized_text,
                wrapped_for_llm=inj_res.wrapped_text,
                structured_data=redacted_struct if isinstance(redacted_struct, dict) else {"data": redacted_struct},
                content_sha256=EvidenceStore.compute_sha256(inj_res.sanitized_text),
                redaction_count=total_redactions,
                redacted_categories=merged_cats,
                injection_detected=injection_detected,
                injection_patterns=injection_patterns,
                access_mode=AccessMode.READ_ONLY,
            )
            evidence_store.add(ev_item)
            collected.append(ev_item)

        return collected

    @abstractmethod
    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        """Retrieve raw read-only data from the underlying source adapter."""


def _neutralize_structure_injections(
    node: Any,
    injection_guard: PromptInjectionGuard,
    *,
    evidence_id: str,
    source_system: str,
    artifact_type: str,
) -> Any:
    """Recursively neutralize injection directives inside structured evidence payloads."""
    if isinstance(node, str):
        return injection_guard.neutralize_directives(node)
    if isinstance(node, dict):
        return {
            k: _neutralize_structure_injections(
                v,
                injection_guard,
                evidence_id=evidence_id,
                source_system=source_system,
                artifact_type=artifact_type,
            )
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [
            _neutralize_structure_injections(
                item,
                injection_guard,
                evidence_id=evidence_id,
                source_system=source_system,
                artifact_type=artifact_type,
            )
            for item in node
        ]
    return node
