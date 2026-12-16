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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from src.agent.detector import IncidentDetector
from src.agent.diagnoser import RootCauseDiagnoser
from src.agent.investigator import HypothesisInvestigator
from src.agent.llm_client import LLMClient
from src.agent.packager import ApprovalPackager
from src.agent.recommender import RemediationRecommender
from src.config import AgentConfig
from src.schemas.approval import ApprovalPackage
from src.schemas.evidence import EvidenceStore
from src.schemas.normalizer import SignalNormalizer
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

        tool_registry = registry or build_sandbox_tool_registry(
            scen_path,
            read_only_guard=self.read_only_guard,
            redactor=self.redactor,
            injection_guard=self.injection_guard,
            max_tool_calls=self.config.investigation.max_tool_calls,
            live_git_repo=Path(live_git_repo).resolve() if live_git_repo else None,
            gcp_project_id=gcp_project_id,
        )
        return self.run_signal(
            signal,
            registry=tool_registry,
            level=level,
            output_dir=output_dir,
            revision=revision,
            parent_package_id=parent_package_id,
            reviewer_feedback=reviewer_feedback,
            source_scenario_dir=scen_path.as_posix(),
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
        """Ingest any raw platform alert JSON file (GCP, Prometheus, PagerDuty, Airflow, generic)."""
        sig_file = Path(signal_path).resolve()
        if not sig_file.exists():
            raise FileNotFoundError(f"Signal file not found: {sig_file}")
        raw_payload = json.loads(
            self.read_only_guard.safe_read_text(sig_file, sig_file.parent)
        )
        signal = SignalNormalizer.normalize(raw_payload)
        root_dir = Path(telemetry_dir).resolve() if telemetry_dir else sig_file.parent
        registry = build_sandbox_tool_registry(
            root_dir,
            read_only_guard=self.read_only_guard,
            redactor=self.redactor,
            injection_guard=self.injection_guard,
            max_tool_calls=self.config.investigation.max_tool_calls,
            live_git_repo=Path(live_git_repo).resolve() if live_git_repo else None,
            gcp_project_id=gcp_project_id,
        )
        return self.run_signal(
            signal,
            registry=registry,
            level=level,
            output_dir=output_dir,
            source_scenario_dir=root_dir.as_posix(),
        )

    def rerun_after_send_back(
        self,
        package_path: str | Path,
        *,
        reviewer_feedback: str,
        output_dir: str | Path | None = None,
    ) -> OrchestrationRunResult:
        """Execute a revised read-only investigation incorporating human SEND_BACK feedback.

        Strictly halts at PENDING_HUMAN_APPROVAL with incremented revision number.
        """
        path = Path(package_path).resolve()
        prev_pkg = ApprovalPackage.model_validate(
            json.loads(path.read_text(encoding="utf-8"))
        )
        out_root = Path(output_dir) if output_dir else path.parent.parent

        if prev_pkg.source_scenario_dir and (Path(prev_pkg.source_scenario_dir) / "signal.json").exists():
            return self.run_scenario(
                prev_pkg.source_scenario_dir,
                level=prev_pkg.execution_level,
                output_dir=out_root,
                revision=prev_pkg.revision + 1,
                parent_package_id=prev_pkg.package_id,
                reviewer_feedback=reviewer_feedback,
            )

        # Fallback: re-run using stored normalized signal and source directory if present
        root_dir = (
            Path(prev_pkg.source_scenario_dir)
            if prev_pkg.source_scenario_dir and Path(prev_pkg.source_scenario_dir).exists()
            else path.parent
        )
        registry = build_sandbox_tool_registry(
            root_dir,
            read_only_guard=self.read_only_guard,
            redactor=self.redactor,
            injection_guard=self.injection_guard,
            max_tool_calls=self.config.investigation.max_tool_calls,
        )
        return self.run_signal(
            prev_pkg.signal,
            registry=registry,
            level=prev_pkg.execution_level,
            output_dir=out_root,
            revision=prev_pkg.revision + 1,
            parent_package_id=prev_pkg.package_id,
            reviewer_feedback=reviewer_feedback,
            source_scenario_dir=prev_pkg.source_scenario_dir,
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
    ) -> OrchestrationRunResult:
        """Execute the 5-stage state machine for a normalized AbnormalSignal."""
        run_id = f"run-{uuid.uuid4().hex[:8]}"
        started_at = datetime.now(timezone.utc).isoformat()
        evidence_store = EvidenceStore()
        llm_client = self._custom_llm or LLMClient(self.config.llm)

        detector = IncidentDetector(llm_client, self.redactor, self.injection_guard)
        investigator = HypothesisInvestigator(
            llm_client, registry, self.config.investigation
        )
        diagnoser = RootCauseDiagnoser(llm_client, self.config.investigation)
        recommender = RemediationRecommender(llm_client, self.injection_guard)
        packager = ApprovalPackager(self.config, self.redactor)

        stage_events: list[StageTraceEvent] = []
        stage_telemetry: list[StageTelemetry] = []

        # STAGE 1: OBSERVE & DETECT
        s1_start_ts = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()
        clean_signal, detection = detector.detect(
            signal,
            evidence_store=evidence_store,
            reviewer_feedback=reviewer_feedback,
        )
        s1_ms = (time.perf_counter() - t0) * 1000.0
        s1_end_ts = datetime.now(timezone.utc).isoformat()
        s1_llm = llm_client.stage_summary("stage_1_detect")
        stage_telemetry.append(
            StageTelemetry(
                stage_name="stage_1_detect",
                started_at=s1_start_ts,
                completed_at=s1_end_ts,
                latency_ms=round(s1_ms, 2),
                llm_calls=s1_llm["llm_calls"],
                input_tokens=s1_llm["input_tokens"],
                output_tokens=s1_llm["output_tokens"],
                total_tokens=s1_llm["total_tokens"],
                tool_calls=0,
            )
        )
        stage_events.append(
            StageTraceEvent(
                stage="stage_1_detect",
                timestamp=s1_end_ts,
                summary=(
                    f"Classified signal as {detection.classification.value} | "
                    f"domain={detection.failure_domain} | severity={detection.severity.value}"
                ),
                details=detection.model_dump(mode="json"),
            )
        )

        # STAGE 2: INVESTIGATE (ITERATIVE HYPOTHESIS LOOP)
        s2_start_ts = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()
        calls_before = registry.total_calls
        investigation = investigator.investigate(
            clean_signal,
            detection,
            evidence_store,
            reviewer_feedback=reviewer_feedback,
        )
        s2_tool_calls = registry.total_calls - calls_before
        s2_ms = (time.perf_counter() - t0) * 1000.0
        s2_end_ts = datetime.now(timezone.utc).isoformat()
        s2_llm = llm_client.stage_summary("stage_2_investigate")
        stage_telemetry.append(
            StageTelemetry(
                stage_name="stage_2_investigate",
                started_at=s2_start_ts,
                completed_at=s2_end_ts,
                latency_ms=round(s2_ms, 2),
                llm_calls=s2_llm["llm_calls"],
                input_tokens=s2_llm["input_tokens"],
                output_tokens=s2_llm["output_tokens"],
                total_tokens=s2_llm["total_tokens"],
                tool_calls=s2_tool_calls,
            )
        )
        stage_events.append(
            StageTraceEvent(
                stage="stage_2_investigate",
                timestamp=s2_end_ts,
                summary=(
                    f"Completed {len(investigation.steps)} investigation step(s) across "
                    f"{investigation.tools_invoked}; converged={investigation.converged} "
                    f"({investigation.stop_reason})."
                ),
                details={
                    "stop_reason": investigation.stop_reason,
                    "converged": investigation.converged,
                    "missing_sources": investigation.missing_sources,
                    "conflicting_signals": investigation.conflicting_signals_detected,
                },
            )
        )

        # STAGE 3: DIAGNOSE + CITATION VERIFICATION
        s3_start_ts = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()
        diagnosis = diagnoser.diagnose(
            clean_signal,
            detection,
            investigation,
            evidence_store,
            reviewer_feedback=reviewer_feedback,
        )
        s3_ms = (time.perf_counter() - t0) * 1000.0
        s3_end_ts = datetime.now(timezone.utc).isoformat()
        s3_llm = llm_client.stage_summary("stage_3_diagnose")
        stage_telemetry.append(
            StageTelemetry(
                stage_name="stage_3_diagnose",
                started_at=s3_start_ts,
                completed_at=s3_end_ts,
                latency_ms=round(s3_ms, 2),
                llm_calls=s3_llm["llm_calls"],
                input_tokens=s3_llm["input_tokens"],
                output_tokens=s3_llm["output_tokens"],
                total_tokens=s3_llm["total_tokens"],
                tool_calls=0,
            )
        )
        stage_events.append(
            StageTraceEvent(
                stage="stage_3_diagnose",
                timestamp=s3_end_ts,
                summary=(
                    f"Diagnosed domain={diagnosis.failure_domain} | "
                    f"true_incident={diagnosis.is_true_incident} | "
                    f"confidence={diagnosis.confidence_score:.2f} ({diagnosis.epistemic_status.value})"
                ),
                details={
                    "root_cause_evidence_ids": diagnosis.root_cause_evidence_ids,
                    "citation_verification": diagnosis.citation_verification.model_dump(mode="json"),
                },
            )
        )

        # STAGE 4: RECOMMEND (LEVEL 2 ONLY — STRICTLY NON-EXECUTED)
        remediation = None
        if level == 2:
            s4_start_ts = datetime.now(timezone.utc).isoformat()
            t0 = time.perf_counter()
            remediation = recommender.recommend(
                clean_signal,
                diagnosis,
                investigation,
                evidence_store,
                reviewer_feedback=reviewer_feedback,
            )
            s4_ms = (time.perf_counter() - t0) * 1000.0
            s4_end_ts = datetime.now(timezone.utc).isoformat()
            s4_llm = llm_client.stage_summary("stage_4_recommend")
            stage_telemetry.append(
                StageTelemetry(
                    stage_name="stage_4_recommend",
                    started_at=s4_start_ts,
                    completed_at=s4_end_ts,
                    latency_ms=round(s4_ms, 2),
                    llm_calls=s4_llm["llm_calls"],
                    input_tokens=s4_llm["input_tokens"],
                    output_tokens=s4_llm["output_tokens"],
                    total_tokens=s4_llm["total_tokens"],
                    tool_calls=0,
                )
            )
            stage_events.append(
                StageTraceEvent(
                    stage="stage_4_recommend",
                    timestamp=s4_end_ts,
                    summary=(
                        f"Prepared {len(remediation.steps)} advisory (non-executed) remediation "
                        f"step(s); risk={remediation.risk_assessment.overall_risk.value}."
                    ),
                    details={"advisory_only": remediation.advisory_only},
                )
            )

        # STAGE 5: PACKAGE & HALT AT MANDATORY HUMAN APPROVAL GATE
        s5_start_ts = datetime.now(timezone.utc).isoformat()
        t0 = time.perf_counter()
        package, trace, usage = packager.build_and_export(
            run_id=run_id,
            started_at=started_at,
            execution_level=level,
            signal=clean_signal,
            detection=detection,
            investigation=investigation,
            diagnosis=diagnosis,
            remediation=remediation,
            evidence_store=evidence_store,
            stage_events=stage_events,
            stage_telemetry=stage_telemetry,
            external_services=registry.external_service_records(),
            resolved_model_version=llm_client.resolved_model_version,
            output_root=Path(output_dir) if output_dir else None,
            revision=revision,
            parent_package_id=parent_package_id,
            reviewer_feedback_incorporated=reviewer_feedback,
            source_scenario_dir=source_scenario_dir,
        )
        s5_ms = (time.perf_counter() - t0) * 1000.0
        s5_end_ts = datetime.now(timezone.utc).isoformat()
        stage_events.append(
            StageTraceEvent(
                stage="stage_5_package_and_halt",
                timestamp=s5_end_ts,
                summary=(
                    f"Emitted Approval Package {package.package_id} (rev {revision}) and HALTED at "
                    f"status={package.status.value} (auto_executed={package.auto_executed})."
                ),
                details=package.artifact_paths,
            )
        )
        stage_telemetry.append(
            StageTelemetry(
                stage_name="stage_5_package_and_halt",
                started_at=s5_start_ts,
                completed_at=s5_end_ts,
                latency_ms=round(s5_ms, 2),
                llm_calls=0,
                input_tokens=0,
                output_tokens=0,
                total_tokens=0,
                tool_calls=0,
            )
        )

        # Refresh artifacts on disk with complete Stage 5 telemetry
        run_dir = Path(package.artifact_paths["run_dir"])
        trace.stage_events = stage_events
        usage.stage_telemetry = stage_telemetry
        usage.total_latency_ms = round(sum(s.latency_ms for s in stage_telemetry), 2)
        packager.write_all_artifacts(run_dir, package, trace, usage)

        return OrchestrationRunResult(package=package, trace=trace, usage=usage)
