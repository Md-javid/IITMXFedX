"""Stage 5: Package and halt.

Writes the approval package (JSON, Markdown, HTML), the reasoning trace (JSON, text) and the usage declaration, then
stops at PENDING_HUMAN_APPROVAL. Everything is masked once more as structured data, and every file is rendered from
that masked copy.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from src.agent.files import portable_path, run_name, write_atomic
from src.agent.html_report import render_interactive_html_report
from src.agent.llm_client import LLMClient
from src.agent.markdown_report import render_markdown_report, render_trace_log
from src.agent.prompts import ALL_PROMPTS
from src.config import AgentConfig
from src.knowledge import load_catalog
from src.knowledge.playbooks import load_playbooks
from src.schemas.approval import ApprovalPackage, SecuritySummary
from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import ApprovalStatus, HumanDecisionAction
from src.schemas.evidence import EvidenceStore
from src.schemas.hypothesis import InvestigationResult
from src.schemas.remediation import RemediationPlan
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.schemas.telemetry import (
    ExternalServiceRecord,
    OpenSourceAttribution,
    ReasoningTrace,
    StageTelemetry,
    StageTraceEvent,
    UsageDeclaration,
)
from src.security.redactor import SecretPIIRedactor
from src.service.digest import package_digest

ARTIFACT_FILES = {
    "approval_package_json": "approval_package.json", "incident_report_md": "incident_report.md", "incident_report_html": "incident_report.html",
    "trace_json": "trace.json", "trace_log": "trace.log", "usage_declaration_json": "usage_declaration.json",
}


def _model_service(llm_client: LLMClient) -> list[ExternalServiceRecord]:
    """The language model provider is an external service too: masked evidence is sent to it."""
    name = {"anthropic": "Anthropic Messages API", "openai": "OpenAI Chat Completions API", "gemini": "Google Gemini API", "openai_compatible": "OpenAI-compatible model server"}.get(llm_client.config.provider)
    if name is None:
        return []
    return [ExternalServiceRecord(service_name=name, adapter_type="language_model", call_count=sum(c.is_model_call for c in llm_client.call_history))]


def default_open_source_attributions(provider: str, model_name: str) -> list[OpenSourceAttribution]:
    """Return explicit license attributions for libraries and active model provider."""
    provider_licenses = {
        "local_analytical": "MIT (part of this repository)",
        "openai": "OpenAI API Terms of Use",
        "anthropic": "Anthropic Commercial Terms of Service",
        "gemini": "Google Gemini API Terms of Service",
        "openai_compatible": "User-configured OpenAI-compatible endpoint license",
    }
    return [
        OpenSourceAttribution(
            name="pydantic",
            category="library",
            license="MIT",
            purpose="Strict v2 schema validation and literal safety-invariant locks",
        ),
        OpenSourceAttribution(
            name="PyYAML",
            category="library",
            license="MIT",
            purpose="Configuration parsing for agent_config.yaml",
        ),
        OpenSourceAttribution(
            name="httpx",
            category="library",
            license="BSD-3-Clause",
            purpose="Read-only REST client for LLM providers and live GCP connectors",
        ),
        OpenSourceAttribution(
            name="rich",
            category="library",
            license="MIT",
            purpose="Terminal formatting and live demo summary tables",
        ),
        OpenSourceAttribution(
            name="fastapi",
            category="library",
            license="MIT",
            purpose="Local read-only Incident Review Workbench web UI API",
        ),
        OpenSourceAttribution(
            name="uvicorn",
            category="library",
            license="BSD-3-Clause",
            purpose="ASGI server for local Incident Review Workbench UI",
        ),
        OpenSourceAttribution(
            name="python-dotenv",
            category="library",
            license="BSD-3-Clause",
            purpose="Environment variable loading from .env",
        ),
        OpenSourceAttribution(
            name=f"{provider}:{model_name}",
            category="model_provider",
            license=provider_licenses.get(provider, "See provider terms"),
            purpose="Deterministic reasoning engine. No language model" if provider == "local_analytical" else "Language model that reviews the deterministic engine's result",
        ),
    ]


class ApprovalPackager:
    """Builds the package in memory, then writes every artifact once."""

    def __init__(self, config: AgentConfig, redactor: SecretPIIRedactor) -> None:
        self.config = config
        self.redactor = redactor

    def build_package(
        self, *, run_id: str, execution_level: Literal[1, 2], signal: AbnormalSignal, detection: DetectionResult, diagnosis: DiagnosisResult,
        remediation: RemediationPlan | None, evidence_store: EvidenceStore, output_root: Path | None = None, revision: int = 1, parent_package_id: str | None = None,
        requested_by: str = "", reviewer_feedback_incorporated: str | None = None, revision_note: str = "", source_scenario_dir: str | None = None,
    ) -> ApprovalPackage:
        name = run_name(signal.signal_id, run_id)
        run_dir = Path(output_root or self.config.output.directory) / name
        package = ApprovalPackage(
            package_id=f"PKG-{name.replace('_run-', '-run-')}", run_id=run_id, incident_id=signal.signal_id, revision=revision, parent_package_id=parent_package_id,
            requested_by=requested_by, reviewer_feedback_incorporated=reviewer_feedback_incorporated, revision_note=revision_note,
            source_scenario_dir=portable_path(source_scenario_dir) if source_scenario_dir else None, generated_at=datetime.now(timezone.utc).isoformat(), execution_level=execution_level,
            status=ApprovalStatus.PENDING_HUMAN_APPROVAL, auto_executed=False, signal=signal, detection=detection, diagnosis=diagnosis, remediation=remediation,
            evidence_catalog=evidence_store.summaries(), security_summary=_security_summary(evidence_store),
            artifact_paths={"run_dir": portable_path(run_dir), **{key: portable_path(run_dir / name) for key, name in ARTIFACT_FILES.items()}},
        )
        masked = self._mask(package)
        return masked.model_copy(update={"content_digest": package_digest(masked.model_dump(mode="json"))})

    def build_usage(
        self, package: ApprovalPackage, llm_client: LLMClient, stage_telemetry: list[StageTelemetry], external_services: list[ExternalServiceRecord]
    ) -> UsageDeclaration:
        """Report what was really used. Runs without a language model report no model calls and no tokens."""
        config, catalog, playbooks = self.config, load_catalog(), load_playbooks()
        return UsageDeclaration(
            run_id=package.run_id, incident_id=package.incident_id, framework_name=config.framework.name, framework_version=config.framework.version, execution_level=package.execution_level,
            model_provider=config.llm.provider, model_name=config.llm.model_name, model_version=llm_client.resolved_model_version, seed=config.llm.seed,
            temperature=config.llm.temperature if config.llm.provider in {"local_analytical", "openai_compatible"} else None, model_request_settings=llm_client.request_settings(),
            max_steps=config.investigation.max_steps, config_snapshot=config.sanitized_snapshot(), config_sha256=config.snapshot_sha256(), prompt_versions=[p.version_record() for p in ALL_PROMPTS],
            stage_telemetry=stage_telemetry, total_llm_calls=sum(s.llm_calls for s in stage_telemetry), total_reasoning_engine_calls=sum(s.reasoning_engine_calls for s in stage_telemetry),
            token_accounting=llm_client.token_accounting, model_fallbacks=llm_client.fallbacks,  # type: ignore[arg-type]
            knowledge_catalog={"mechanisms_version": catalog.version, "mechanisms_sha256": catalog.sha256, "playbooks_version": playbooks.version, "playbooks_sha256": playbooks.sha256},
            total_input_tokens=sum(s.input_tokens for s in stage_telemetry), total_output_tokens=sum(s.output_tokens for s in stage_telemetry), total_tokens=sum(s.total_tokens for s in stage_telemetry),
            total_tool_calls=sum(s.tool_calls for s in stage_telemetry), total_latency_ms=round(sum(s.latency_ms for s in stage_telemetry), 2),
            redactions_applied=package.security_summary.total_redactions, injection_attempts_blocked=package.security_summary.prompt_injections_detected,
            external_services_used=[*external_services, *_model_service(llm_client)], open_source_attributions=default_open_source_attributions(config.llm.provider, config.llm.model_name),
        )

    def export(self, package: ApprovalPackage, trace: ReasoningTrace, usage: UsageDeclaration, run_dir: Path) -> tuple[ReasoningTrace, UsageDeclaration]:
        """Write every artifact and return the masked trace and usage that were written."""
        trace, usage = self._mask(trace), self._mask(usage)
        output = self.config.output
        run_dir.mkdir(parents=True, exist_ok=True)
        wanted = {
            "approval_package_json": output.write_json_package, "incident_report_md": output.write_markdown_report, "incident_report_html": output.write_markdown_report,
            "trace_json": output.write_trace_json, "trace_log": output.write_trace_log, "usage_declaration_json": output.write_usage_declaration,
        }
        _write(run_dir, package, trace, usage, [key for key, on in wanted.items() if on])
        return trace, usage

    def _mask(self, model: Any) -> Any:
        """Second masking pass over every string, in case something slipped past the connectors."""
        seen: dict[str, str] = {}

        def walk(node: Any) -> Any:
            if isinstance(node, str):
                if len(node) < 6:
                    return node
                if node not in seen:
                    seen[node] = self.redactor.redact_text(node).redacted_text
                return seen[node]
            if isinstance(node, dict):
                return {k: walk(v) for k, v in node.items()}
            return [walk(v) for v in node] if isinstance(node, list) else node

        return type(model).model_validate(walk(model.model_dump(mode="json")))


def _security_summary(store: EvidenceStore) -> SecuritySummary:
    categories: dict[str, int] = {}
    for item in store.all_items():
        for category, count in item.redacted_categories.items():
            categories[category] = categories.get(category, 0) + count
    events = store.security_events()
    ingress = sum(e.event_type == "PROMPT_INJECTION_DETECTED" and e.tool_name == "signal_ingestion_guard" for e in events)
    return SecuritySummary(
        read_only_enforced=True, total_redactions=sum(e.redaction_count for e in store.all_items()), redactions_by_category=categories,
        prompt_injections_detected=sum(e.injection_detected for e in store.all_items()) + ingress,
        read_only_violations_blocked=sum(e.event_type == "READ_ONLY_VIOLATION_BLOCKED" for e in events), security_events=events,
    )


def _as_json(model: BaseModel) -> str:
    return json.dumps(model.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"


def _write(run_dir: Path, package: ApprovalPackage, trace: ReasoningTrace, usage: UsageDeclaration, keys: list[str]) -> None:
    render = {
        "approval_package_json": lambda: _as_json(package), "incident_report_md": lambda: render_markdown_report(package, usage),
        "incident_report_html": lambda: render_interactive_html_report(package, trace, usage), "trace_json": lambda: _as_json(trace),
        "trace_log": lambda: render_trace_log(trace), "usage_declaration_json": lambda: _as_json(usage),
    }
    for key in keys:
        write_atomic(run_dir / ARTIFACT_FILES[key], render[key]())


def refresh_artifacts(run_dir: Path, package: ApprovalPackage) -> None:
    """Rewrite the files that show the decision, after one has been recorded."""
    trace_path, usage_path = run_dir / ARTIFACT_FILES["trace_json"], run_dir / ARTIFACT_FILES["usage_declaration_json"]
    if not (trace_path.exists() and usage_path.exists()):
        write_atomic(run_dir / ARTIFACT_FILES["approval_package_json"], _as_json(package))
        return
    trace = ReasoningTrace.model_validate_json(trace_path.read_text(encoding="utf-8"))
    usage = UsageDeclaration.model_validate_json(usage_path.read_text(encoding="utf-8"))
    trace.status = package.status
    keys = ["incident_report_md", "incident_report_html", "trace_json", "trace_log", "approval_package_json"]
    _write(run_dir, package, trace, usage, [k for k in keys if k == "approval_package_json" or (run_dir / ARTIFACT_FILES[k]).exists()])


class ApprovalGateManager:
    """Records a decision on a package file, for the command line and the local workbench."""

    @classmethod
    def record_human_decision(cls, package_path: str | Path, *, decision: HumanDecisionAction, reviewer: str, comments: str = "") -> ApprovalPackage:
        from src.service.gate import ApprovalGate, Identity
        from src.service.store import StateStore

        store = StateStore.beside(Path(package_path).resolve().parent.parent)
        try:
            return ApprovalGate(store).decide(package_path, decision=decision, identity=Identity(reviewer.strip() or "unnamed", "approver"), comments=comments)
        finally:
            store.close()
