"""End-to-End 5-Stage Incident Intelligence State Machine Orchestrator.

Supports:
- Level 1 (`level=1`): Observe & Detect -> Investigate -> Diagnose -> Package & Halt
- Level 2 (`level=2`): Observe & Detect -> Investigate -> Diagnose -> Recommend -> Package & Halt
- Raw multi-format alert ingestion (`run_signal_file` via SignalNormalizer)
- SEND_BACK revised re-investigation (`rerun_after_send_back`)
- Optional live read-only Git / GCP connectors alongside sandbox adapters

Strictly halts at `PENDING_HUMAN_APPROVAL` and enforces read-only boundaries on every run.
"""

from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

from src.agent.detector import IncidentDetector
from src.agent.files import run_name
from src.agent.diagnoser import RootCauseDiagnoser
from src.agent.investigator import HypothesisInvestigator
from src.agent.llm_client import LLMClient
from src.agent.packager import ApprovalPackager
from src.agent.recommender import RemediationRecommender
from src.config import AgentConfig
from src.schemas.approval import ApprovalPackage
from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import ApprovalStatus
from src.schemas.evidence import EvidenceStore
from src.schemas.normalizer import SignalNormalizer
from src.schemas.remediation import RemediationPlan
from src.schemas.signal import AbnormalSignal
from src.schemas.telemetry import (
    ReasoningTrace,
    StageTelemetry,
    StageTraceEvent,
    UsageDeclaration,
)
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard
from src.security.redactor import SecretPIIRedactor
from src.service.store import StateStore
from src.tools import ReadOnlyToolRegistry, build_sandbox_tool_registry


@dataclass
class OrchestrationRunResult:
    """Complete artifacts returned by a single orchestrated incident run."""

    package: ApprovalPackage
    trace: ReasoningTrace
    usage: UsageDeclaration


class IncidentOrchestrator:
    """Directed 5-stage state machine for autonomous read-only incident intelligence."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        llm_client: LLMClient | None = None,
    ) -> None:
        self.config = config
        self.redactor = SecretPIIRedactor(config.security.redaction)
        self.read_only_guard = ReadOnlyGuard(config.security.read_only_guard)
        self.injection_guard = PromptInjectionGuard(config.security.prompt_injection)
        self._custom_llm = llm_client

    def run_scenario(
        self,
        scenario_dir: str | Path,
        *,
        level: Literal[1, 2] = 2,
        output_dir: str | Path | None = None,
        registry: ReadOnlyToolRegistry | None = None,
        live_git_repo: str | Path | None = None,
        gcp_project_id: str | None = None,
        revision: int = 1,
        parent_package_id: str | None = None,
        reviewer_feedback: str | None = None,
        requested_by: str = "",
        job_id: str | None = None,
    ) -> OrchestrationRunResult:
        """Load a scenario's signal.json and execute the read-only pipeline against it."""
        scen_path = Path(scenario_dir).resolve()
        signal_file = scen_path / "signal.json"
        if not signal_file.exists():
            raise FileNotFoundError(f"Scenario signal file not found: {signal_file}")

        raw_signal = json.loads(
            self.read_only_guard.safe_read_text(signal_file, scen_path)
        )
        signal = SignalNormalizer.normalize(raw_signal)

        tool_registry = registry or self._registry(scen_path, live_git_repo, gcp_project_id, False)
        return self.run_signal(
            signal,
            registry=tool_registry,
            level=level,
            output_dir=output_dir,
            revision=revision,
            parent_package_id=parent_package_id,
            reviewer_feedback=reviewer_feedback,
            source_scenario_dir=scen_path.as_posix(),
            requested_by=requested_by,
            job_id=job_id,
        )

    def run_signal_file(
        self,
        signal_path: str | Path,
        *,
        level: Literal[1, 2] = 2,
        output_dir: str | Path | None = None,
        telemetry_dir: str | Path | None = None,
        live_git_repo: str | Path | None = None,
        gcp_project_id: str | None = None,
    ) -> OrchestrationRunResult:
        """Investigate an alert stored as a JSON file. Evidence is read from its folder unless another one is given."""
        sig_file = Path(signal_path).resolve()
        if not sig_file.exists():
            raise FileNotFoundError(f"Signal file not found: {sig_file}")
        raw_alert = json.loads(self.read_only_guard.safe_read_text(sig_file, sig_file.parent))
        return self.run_alert(
            raw_alert,
            level=level,
            output_dir=output_dir,
            telemetry_dir=telemetry_dir or sig_file.parent,
            live_git_repo=live_git_repo,
            gcp_project_id=gcp_project_id,
            strict_layout=telemetry_dir is None,
        )

    def run_alert(
        self,
        raw_alert: dict[str, Any],
        *,
        telemetry_dir: str | Path,
        level: Literal[1, 2] = 2,
        output_dir: str | Path | None = None,
        live_git_repo: str | Path | None = None,
        gcp_project_id: str | None = None,
        strict_layout: bool = False,
        record_source: bool = True,
        requested_by: str = "",
        job_id: str | None = None,
    ) -> OrchestrationRunResult:
        """Investigate an alert from any supported platform, using an evidence folder and any live connectors."""
        root = Path(telemetry_dir).resolve()
        return self.run_signal(
            SignalNormalizer.normalize(raw_alert),
            registry=self._registry(root, live_git_repo, gcp_project_id, strict_layout),
            level=level,
            output_dir=output_dir,
            source_scenario_dir=root.as_posix() if record_source else None,
            requested_by=requested_by,
            job_id=job_id,
        )

    def _registry(self, root: Path, live_git_repo: str | Path | None, gcp_project_id: str | None, strict_layout: bool) -> ReadOnlyToolRegistry:
        return build_sandbox_tool_registry(
            root,
            read_only_guard=self.read_only_guard,
            redactor=self.redactor,
            injection_guard=self.injection_guard,
            max_tool_calls=self.config.investigation.max_tool_calls,
            live_git_repo=Path(live_git_repo).resolve() if live_git_repo else None,
            gcp_project_id=gcp_project_id,
            strict_layout=strict_layout,
        )

    def rerun_after_send_back(
        self,
        package_path: str | Path,
        *,
        reviewer_feedback: str,
        output_dir: str | Path | None = None,
        job_id: str | None = None,
        live_git_repo: str | Path | None = None,
        gcp_project_id: str | None = None,
    ) -> OrchestrationRunResult:
        """Investigate the same alert again, with the reviewer's comments, as the next revision.

        The original requester carries over. The reviewer who sent it back may therefore still approve the revision.
        """
        path = Path(package_path).resolve()
        previous = ApprovalPackage.model_validate(json.loads(path.read_text(encoding="utf-8")))
        source = Path(previous.source_scenario_dir) if previous.source_scenario_dir else None
        root = source.resolve() if source and source.is_dir() else path.parent
        return self.run_signal(
            previous.signal,
            registry=self._registry(root, live_git_repo, gcp_project_id, not (root / "signal.json").exists()),
            level=previous.execution_level,
            output_dir=Path(output_dir) if output_dir else path.parent.parent,
            revision=previous.revision + 1,
            parent_package_id=previous.package_id,
            reviewer_feedback=reviewer_feedback,
            source_scenario_dir=previous.source_scenario_dir,
            requested_by=previous.requested_by,
            job_id=job_id,
            previous=previous,
        )

    def run_signal(
        self,
        signal: AbnormalSignal,
        *,
        registry: ReadOnlyToolRegistry,
        level: Literal[1, 2] = 2,
        output_dir: str | Path | None = None,
        revision: int = 1,
        parent_package_id: str | None = None,
        reviewer_feedback: str | None = None,
        source_scenario_dir: str | None = None,
        requested_by: str = "",
        job_id: str | None = None,
        previous: ApprovalPackage | None = None,
    ) -> OrchestrationRunResult:
        """Run the five stages for one alert and stop at the approval gate."""
        run_id = f"run-{uuid.uuid4().hex[:8]}"
        out_root = Path(output_dir or self.config.output.directory)
        store = EvidenceStore()
        llm = self._custom_llm or LLMClient(self.config.llm)
        run = _StageRecorder(llm, registry)
        packager = ApprovalPackager(self.config, self.redactor)

        with run.stage("stage_1_detect") as note:
            signal, detection = IncidentDetector(llm, self.redactor, self.injection_guard).detect(signal, evidence_store=store, reviewer_feedback=reviewer_feedback)
            note(
                f"Classified the alert as {detection.classification.value.lower().replace('_', ' ')}, class {detection.failure_domain}, severity {detection.severity.value}.",
                detection.model_dump(mode="json"),
            )

        with run.stage("stage_2_investigate") as note:
            investigation = HypothesisInvestigator(llm, registry, self.config.investigation).investigate(signal, detection, store, reviewer_feedback=reviewer_feedback)
            note(
                f"Made {len(investigation.steps)} read-only check(s): {', '.join(investigation.tools_invoked)}. Stopped because {investigation.stop_reason.replace('_', ' ')}.",
                {
                    "stop_reason": investigation.stop_reason, "converged": investigation.converged, "missing_sources": investigation.missing_sources,
                    "conflicting_signals": investigation.conflicting_signals_detected,
                },
            )

        with run.stage("stage_3_diagnose") as note:
            diagnosis = RootCauseDiagnoser(llm, self.config.investigation).diagnose(signal, detection, investigation, store, reviewer_feedback=reviewer_feedback)
            note(
                f"{diagnosis.primary_root_cause} Confidence {diagnosis.confidence_score:.2f}.",
                {
                    "status": diagnosis.analysis_status, "failure_domain": diagnosis.failure_domain, "root_cause_evidence_ids": diagnosis.root_cause_evidence_ids,
                    "citation_verification": diagnosis.citation_verification.model_dump(mode="json"), "candidates": [c.model_dump(mode="json") for c in diagnosis.cause_candidates],
                    "model_review": diagnosis.model_review.model_dump(mode="json") if diagnosis.model_review else None,
                },
            )

        remediation = None
        if level == 2:
            with run.stage("stage_4_recommend") as note:
                recommender = RemediationRecommender(llm, self.injection_guard, self.config.investigation)
                remediation = recommender.recommend(signal, diagnosis, investigation, store, reviewer_feedback=reviewer_feedback)
                note(
                    f"{remediation.summary} Risk {remediation.risk_assessment.overall_risk.value.lower()}. {len(remediation.steps)} step(s) proposed, none executed.",
                    {"strategy": remediation.strategy, "options": [o.title for o in remediation.options], "policy_findings": [f.model_dump(mode="json") for f in remediation.policy_findings]},
                )

        with run.stage("stage_5_package_and_halt") as note:
            package = packager.build_package(
                run_id=run_id, execution_level=level, signal=signal, detection=detection, diagnosis=diagnosis, remediation=remediation, evidence_store=store, output_root=out_root,
                revision=revision, parent_package_id=parent_package_id, requested_by=requested_by, reviewer_feedback_incorporated=reviewer_feedback, source_scenario_dir=source_scenario_dir,
                revision_note=_revision_note(previous, diagnosis, remediation, store, read_by_model=any(c.is_model_call and c.answer_used for c in llm.call_history)) if previous else "",
            )
            note(f"Built package {package.package_id}, revision {revision}, and stopped at {package.status.value}. Nothing was executed.", {"content_digest": package.content_digest, "artifacts": package.artifact_paths})

        usage = packager.build_usage(package, llm, run.telemetry, registry.external_service_records())
        trace = ReasoningTrace(
            run_id=run_id, incident_id=signal.signal_id, started_at=run.started_at, completed_at=datetime.now(timezone.utc).isoformat(), status=ApprovalStatus.PENDING_HUMAN_APPROVAL,
            stage_events=run.events, investigation_steps=investigation.steps, security_events=store.security_events(), evidence_summaries=store.summaries(),
        )
        run_dir = out_root / run_name(signal.signal_id, run_id)
        trace, usage = packager.export(package, trace, usage, run_dir)
        state = StateStore.beside(out_root)
        try:
            state.register_package(package.model_dump(mode="json"), run_dir.name, job_id=job_id)
        finally:
            state.close()
        return OrchestrationRunResult(package=package, trace=trace, usage=usage)


class _StageRecorder:
    """Times each stage and records what it concluded and what it cost."""

    def __init__(self, llm: LLMClient, registry: ReadOnlyToolRegistry) -> None:
        self.llm, self.registry = llm, registry
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.events: list[StageTraceEvent] = []
        self.telemetry: list[StageTelemetry] = []

    @contextmanager
    def stage(self, name: str) -> Iterator[Callable[[str, dict[str, Any]], None]]:
        started, clock, calls = datetime.now(timezone.utc).isoformat(), time.perf_counter(), self.registry.total_calls
        before = self.llm.stage_summary(name)
        noted: list[tuple[str, dict[str, Any]]] = []
        yield lambda summary, details: noted.append((summary, details))
        finished = datetime.now(timezone.utc).isoformat()
        after = self.llm.stage_summary(name)
        self.events += [StageTraceEvent(stage=name, timestamp=finished, summary=summary, details=details) for summary, details in noted]
        self.telemetry.append(
            StageTelemetry(
                stage_name=name, started_at=started, completed_at=finished, latency_ms=round((time.perf_counter() - clock) * 1000.0, 2),
                tool_calls=self.registry.total_calls - calls, **{key: after[key] - before[key] for key in after},
            )
        )


def _revision_note(
    previous: ApprovalPackage, diagnosis: DiagnosisResult, remediation: RemediationPlan | None, store: EvidenceStore, *, read_by_model: bool
) -> str:
    """Tell the approver what a second look changed. Often it changes nothing, and that must not look like an answer."""
    before, changes = previous.diagnosis, []
    if before.primary_root_cause != diagnosis.primary_root_cause:
        changes.append("the root cause")
    if before.confidence_score != diagnosis.confidence_score:
        changes.append(f"the confidence ({before.confidence_score:.2f} to {diagnosis.confidence_score:.2f})")
    old_plan, new_plan = previous.remediation, remediation
    if old_plan and new_plan and (old_plan.strategy, old_plan.summary) != (new_plan.strategy, new_plan.summary):
        changes.append("the recommended plan")
    if {e.content_sha256 for e in previous.evidence_catalog} != {e.content_sha256 for e in store.summaries()}:
        changes.append("the evidence")
    result = f"Changed since revision {previous.revision}: {', '.join(changes)}." if changes else f"The result is the same as in revision {previous.revision}: same evidence, cause, confidence and plan."
    used = "A language model read the comment as part of its review." if read_by_model else (
        "No language model is configured, so the comment only influenced which sources were checked first. A question in it has not been answered."
    )
    return f"{result} {used}"
