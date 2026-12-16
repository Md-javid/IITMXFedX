"""Stage 5: Prepare Approval Package & Halt at Mandatory Human Approval Gate.

Emits:
- approval_package.json (machine-readable, locked at PENDING_HUMAN_APPROVAL)
- incident_report.md (human-readable executive & engineering Markdown report)
- incident_report.html (self-contained offline interactive HTML report)
- trace.json + trace.log (complete auditable reasoning trace)
- usage_declaration.json (exact reproducibility, telemetry, and license attribution manifest)

Also provides ApprovalGateManager for recording human decisions (APPROVE,
REJECT, SEND_BACK) strictly without auto-executing any remediation.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from src.agent.html_report import render_interactive_html_report
from src.agent.prompts import ALL_PROMPTS
from src.config import AgentConfig
from src.schemas.approval import (
    ApprovalPackage,
    HumanDecisionRecord,
    SecuritySummary,
)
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


def default_open_source_attributions(provider: str, model_name: str) -> list[OpenSourceAttribution]:
    """Return explicit license attributions for libraries and active model provider."""
    provider_licenses = {
        "local_analytical": "MIT (In-repo deterministic analytical engine)",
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
            purpose="Reasoning engine for 5-stage incident intelligence workflow",
        ),
    ]


class ApprovalPackager:
    """Stage 5 component: compiles and exports all run artifacts, halting at human gate."""

    def __init__(self, config: AgentConfig, redactor: SecretPIIRedactor) -> None:
        self.config = config
        self.redactor = redactor

    def build_and_export(
        self,
        *,
        run_id: str,
        started_at: str,
        execution_level: Literal[1, 2],
        signal: AbnormalSignal,
        detection: DetectionResult,
        investigation: InvestigationResult,
        diagnosis: DiagnosisResult,
        remediation: RemediationPlan | None,
        evidence_store: EvidenceStore,
        stage_events: list[StageTraceEvent],
        stage_telemetry: list[StageTelemetry],
        external_services: list[ExternalServiceRecord],
        resolved_model_version: str,
        output_root: Path | None = None,
        revision: int = 1,
        parent_package_id: str | None = None,
        reviewer_feedback_incorporated: str | None = None,
        source_scenario_dir: str | None = None,
    ) -> tuple[ApprovalPackage, ReasoningTrace, UsageDeclaration]:
        completed_at = datetime.now(timezone.utc).isoformat()
        out_base = Path(output_root or self.config.output.directory)
        run_dir = out_base / f"{signal.signal_id}_{run_id}"
        run_dir.mkdir(parents=True, exist_ok=True)

        # Aggregate security metrics across evidence AND Stage 1 signal security events
        redactions_by_cat: dict[str, int] = {}
        total_redactions = 0
        injections_detected = 0
        for ev in evidence_store.all_items():
            total_redactions += ev.redaction_count
            for cat, count in ev.redacted_categories.items():
                redactions_by_cat[cat] = redactions_by_cat.get(cat, 0) + count
            if ev.injection_detected:
                injections_detected += 1

        sec_events = evidence_store.security_events()
        # Include signal-ingress injection detections (tool_name == signal_ingestion_guard)
        ingress_injections = sum(
            1
            for e in sec_events
            if e.event_type == "PROMPT_INJECTION_DETECTED"
            and e.tool_name == "signal_ingestion_guard"
        )
        injections_detected += ingress_injections

        ro_violations = sum(
            1 for e in sec_events if e.event_type == "READ_ONLY_VIOLATION_BLOCKED"
        )

        security_summary = SecuritySummary(
            read_only_enforced=True,
            total_redactions=total_redactions,
            redactions_by_category=redactions_by_cat,
            prompt_injections_detected=injections_detected,
            read_only_violations_blocked=ro_violations,
            security_events=sec_events,
        )

        artifact_paths = {
            "run_dir": run_dir.as_posix(),
            "approval_package_json": (run_dir / "approval_package.json").as_posix(),
            "incident_report_md": (run_dir / "incident_report.md").as_posix(),
            "incident_report_html": (run_dir / "incident_report.html").as_posix(),
            "trace_json": (run_dir / "trace.json").as_posix(),
            "trace_log": (run_dir / "trace.log").as_posix(),
            "usage_declaration_json": (run_dir / "usage_declaration.json").as_posix(),
        }

        package = ApprovalPackage(
            package_id=f"PKG-{signal.signal_id}-{run_id}",
            run_id=run_id,
            incident_id=signal.signal_id,
            revision=revision,
            parent_package_id=parent_package_id,
            reviewer_feedback_incorporated=reviewer_feedback_incorporated,
            source_scenario_dir=source_scenario_dir,
            generated_at=completed_at,
            execution_level=execution_level,
            status=ApprovalStatus.PENDING_HUMAN_APPROVAL,
            auto_executed=False,
            signal=signal,
            detection=detection,
            diagnosis=diagnosis,
            remediation=remediation,
            evidence_catalog=evidence_store.summaries(),
            security_summary=security_summary,
            human_decision=None,
            decision_history=[],
            artifact_paths=artifact_paths,
        )

        trace = ReasoningTrace(
            run_id=run_id,
            incident_id=signal.signal_id,
            started_at=started_at,
            completed_at=completed_at,
            status=ApprovalStatus.PENDING_HUMAN_APPROVAL,
            stage_events=stage_events,
            investigation_steps=investigation.steps,
            security_events=sec_events,
            evidence_summaries=evidence_store.summaries(),
        )

        usage = UsageDeclaration(
            run_id=run_id,
            incident_id=signal.signal_id,
            generated_at=completed_at,
            framework_name=self.config.framework.name,
            framework_version=self.config.framework.version,
            execution_level=execution_level,
            model_provider=self.config.llm.provider,
            model_name=self.config.llm.model_name,
            model_version=resolved_model_version,
            temperature=self.config.llm.temperature,
            seed=self.config.llm.seed,
            max_steps=self.config.investigation.max_steps,
            config_snapshot=self.config.sanitized_snapshot(),
            config_sha256=self.config.snapshot_sha256(),
            prompt_versions=[p.version_record() for p in ALL_PROMPTS],
            stage_telemetry=stage_telemetry,
            total_llm_calls=sum(s.llm_calls for s in stage_telemetry),
            total_input_tokens=sum(s.input_tokens for s in stage_telemetry),
            total_output_tokens=sum(s.output_tokens for s in stage_telemetry),
            total_tokens=sum(s.total_tokens for s in stage_telemetry),
            total_tool_calls=sum(s.tool_calls for s in stage_telemetry),
            total_latency_ms=round(sum(s.latency_ms for s in stage_telemetry), 2),
            redactions_applied=total_redactions,
            injection_attempts_blocked=injections_detected,
            external_services_used=external_services,
            open_source_attributions=default_open_source_attributions(
                self.config.llm.provider, self.config.llm.model_name
            ),
        )

        self.write_all_artifacts(run_dir, package, trace, usage)
        return package, trace, usage

    def write_all_artifacts(
        self,
        run_dir: Path,
        package: ApprovalPackage,
        trace: ReasoningTrace,
        usage: UsageDeclaration,
    ) -> None:
        """Persist all JSON, Markdown, interactive HTML, trace, and usage files safely."""
        if self.config.output.write_json_package:
            pkg_json = json.dumps(package.model_dump(mode="json"), indent=2)
            pkg_json = self.redactor.redact_text(pkg_json).redacted_text
            (run_dir / "approval_package.json").write_text(pkg_json, encoding="utf-8")

        if self.config.output.write_markdown_report:
            md = self._render_markdown_report(package, usage)
            md = self.redactor.redact_text(md).redacted_text
            (run_dir / "incident_report.md").write_text(md, encoding="utf-8")

            html_doc = render_interactive_html_report(package, trace, usage)
            html_doc = self.redactor.redact_text(html_doc).redacted_text
            (run_dir / "incident_report.html").write_text(html_doc, encoding="utf-8")

        if self.config.output.write_trace_json:
            tr_json = json.dumps(trace.model_dump(mode="json"), indent=2)
            tr_json = self.redactor.redact_text(tr_json).redacted_text
            (run_dir / "trace.json").write_text(tr_json, encoding="utf-8")

        if self.config.output.write_trace_log:
            tr_log = self._render_trace_log(trace)
            tr_log = self.redactor.redact_text(tr_log).redacted_text
            (run_dir / "trace.log").write_text(tr_log, encoding="utf-8")

        if self.config.output.write_usage_declaration:
            usage_json = json.dumps(usage.model_dump(mode="json"), indent=2)
            usage_json = self.redactor.redact_text(usage_json).redacted_text
            (run_dir / "usage_declaration.json").write_text(usage_json, encoding="utf-8")

    @staticmethod
    def _render_markdown_report(package: ApprovalPackage, usage: UsageDeclaration) -> str:
        diag = package.diagnosis
        det = package.detection
        sig = package.signal
        sec = package.security_summary

        lines: list[str] = [
            f"# Incident Technical Brief: `{package.incident_id}` (Revision {package.revision})",
            "",
            "**IIT Madras · FedEx SMART Center (Shaastra 2027 — Self-Healing Platform Track)**",
            "",
            f"> **Approval Gate:** `{package.status.value}`  ",
            f"> **Read-Only Enforced:** `{sec.read_only_enforced}` | **Auto-Executed:** `{package.auto_executed}` | **Level:** `{package.execution_level}`",
            "",
            "## 1. Executive Summary",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| **Package ID** | `{package.package_id}` |",
            f"| **Run ID** | `{package.run_id}` |",
            f"| **Revision** | `{package.revision}`"
            + (f" (parent: `{package.parent_package_id}`)" if package.parent_package_id else "")
            + " |",
            f"| **Service / Environment** | `{sig.service}` (`{sig.environment}`) |",
            f"| **Alert Title** | {sig.title} |",
            f"| **True Incident?** | `{'YES' if diag.is_true_incident else 'NO (False Alarm)'}` |",
            f"| **Stage 1 Triage** | `{det.classification.value}` |",
            f"| **Failure Domain** | `{diag.failure_domain}` |",
            f"| **Severity** | `{diag.severity.value}` |",
            f"| **Confidence Score** | `{diag.confidence_score:.2f}` (`{diag.epistemic_status.value}`) |",
            f"| **Root Cause Citations** | {', '.join(f'`{c}`' for c in diag.root_cause_evidence_ids) or '_None verified_'} |",
            "",
            "### Primary Root Cause",
            "",
            f"{diag.primary_root_cause}",
            "",
            f"**Confidence Calibration Rationale:** {diag.confidence_rationale}",
            "",
        ]

        if package.reviewer_feedback_incorporated:
            lines.extend(
                [
                    f"> **Reviewer Feedback Incorporated (SEND_BACK Revision):** {package.reviewer_feedback_incorporated}",
                    "",
                ]
            )

        if diag.causal_chain:
            lines.extend(["## 2. Causal Chain", "", "```mermaid", "flowchart LR"])
            for idx, link in enumerate(diag.causal_chain):
                node_id = f"C{idx + 1}"
                clean_desc = link.description.replace('"', "'").replace("\n", " ")[:90]
                cites = ",".join(link.evidence_ids)
                lines.append(
                    f'    {node_id}["{link.stage_label}: {link.component}<br/>{clean_desc} ({cites})"]'
                )
                if idx > 0:
                    lines.append(f"    C{idx} --> {node_id}")
            lines.extend(["```", ""])
            lines.extend(
                [
                    "| Order | Stage | Component | Description | Cited Evidence |",
                    "|---|---|---|---|---|",
                ]
            )
            for link in diag.causal_chain:
                cites = ", ".join(f"`{c}`" for c in link.evidence_ids)
                lines.append(
                    f"| {link.step_order} | `{link.stage_label}` | `{link.component}` | "
                    f"{link.description.replace('|', '/')} | {cites} |"
                )
            lines.append("")

        lines.extend(["## 3. Reconstructed Incident Timeline", ""])
        if diag.incident_timeline:
            lines.extend(
                [
                    "| Timestamp (UTC) | Source | Event Type | Summary | Evidence |",
                    "|---|---|---|---|---|",
                ]
            )
            for ev in diag.incident_timeline:
                cites = ", ".join(f"`{c}`" for c in ev.evidence_ids)
                lines.append(
                    f"| `{ev.timestamp}` | `{ev.source}` | `{ev.event_type}` | "
                    f"{ev.summary.replace('|', '/')} | {cites} |"
                )
        else:
            lines.append("_No timestamped timeline events were retrievable from available sources._")
        lines.append("")

        lines.extend(["## 4. Alternative Hypotheses Evaluated", ""])
        if diag.alternative_hypotheses:
            for alt in diag.alternative_hypotheses:
                cites = ", ".join(f"`{c}`" for c in alt.evidence_ids) or "_No direct evidence_"
                lines.append(
                    f"- **{alt.hypothesis_id} (`{alt.status.value}`):** {alt.statement}  \n"
                    f"  _Rationale:_ {alt.rationale} (Evidence: {cites})"
                )
        else:
            lines.append("_No alternative hypotheses recorded._")
        lines.append("")

        lines.extend(["## 5. Epistemic Humility & Citation Verification", ""])
        cv = diag.citation_verification
        lines.append(
            f"- **Citation Audit:** Checked `{cv.total_citations_checked}`, Valid `{cv.valid_citations}`, "
            f"Invalid Stripped `{len(cv.invalid_citations_removed)}`, All Claims Cited: `{cv.all_claims_cited}`"
        )
        if diag.unverified_claims:
            lines.append("- **Unverified Claims:**")
            for claim in diag.unverified_claims:
                lines.append(f"  - {claim}")
        if diag.missing_evidence:
            lines.extend(
                [
                    "",
                    "### Missing Telemetry / Evidence Gaps",
                    "",
                    "| Artifact Needed | Source System | Why Needed | Impact on Confidence |",
                    "|---|---|---|---|",
                ]
            )
            for gap in diag.missing_evidence:
                lines.append(
                    f"| {gap.artifact_needed} | `{gap.source_system}` | {gap.why_needed} | {gap.impact_on_confidence} |"
                )
        lines.append("")

        if package.remediation is not None:
            rem = package.remediation
            lines.extend(
                [
                    "## 6. Proposed Remediation Plan (Advisory Only — NOT Executed)",
                    "",
                    f"**Summary:** {rem.summary}",
                    "",
                    f"**Overall Risk:** `{rem.risk_assessment.overall_risk.value}` | "
                    f"**Advisory Only:** `{rem.advisory_only}` | "
                    f"**Cited Evidence:** {', '.join(f'`{e}`' for e in rem.evidence_ids)}",
                    "",
                ]
            )
            for step in rem.steps:
                lines.extend(
                    [
                        f"### Step {step.step_number}: {step.title}",
                        f"- **Action Type:** `{step.action_type}` | **Target:** `{step.target_component}` | "
                        f"**Downtime:** `{step.requires_downtime}` | **Est. Duration:** `{step.estimated_duration_minutes}m` | "
                        f"**Executed:** `{step.executed}`",
                        f"- **Description:** {step.description}",
                        "",
                        "```text",
                        step.proposed_patch_or_command,
                        "```",
                        "",
                    ]
                )
            lines.extend(
                [
                    "### Risk Assessment & Blast Radius",
                    f"- **Affected Services:** {', '.join(f'`{s}`' for s in rem.blast_radius.affected_services) or 'None'}",
                    f"- **Downstream Consumers:** {', '.join(f'`{s}`' for s in rem.blast_radius.downstream_consumers) or 'None identified'}",
                    f"- **Estimated Impact Scope:** {rem.blast_radius.estimated_impact_scope}",
                    f"- **Recommended Change Window:** {rem.blast_radius.change_window_recommendation}",
                    "- **Risk Factors:** " + "; ".join(rem.risk_assessment.risk_factors),
                    "- **Mitigations:** " + "; ".join(rem.risk_assessment.mitigations),
                    "",
                    "### Validation Approach",
                ]
            )
            for chk in rem.validation_checks:
                lines.append(
                    f"- **{chk.check_name}:** {chk.method} -> _Expected:_ {chk.expected_outcome} "
                    f"(`{chk.verification_query_or_command}`)"
                )
            lines.extend(["", "### Rollback Plan"])
            for rb in rem.rollback_plan:
                lines.append(
                    f"- **Rollback {rb.step_number}** (Trigger: _{rb.trigger_condition}_): {rb.description}  \n"
                    f"  `{rb.proposed_command_or_patch}`"
                )
            lines.append("")

        lines.extend(
            [
                "## 7. Security & Privacy Guardrails Summary",
                "",
                f"- **Strict Read-Only Enforced:** `{sec.read_only_enforced}` (Blocked violations: `{sec.read_only_violations_blocked}`)",
                f"- **Secret & PII Redactions Applied:** `{sec.total_redactions}` (`{sec.redactions_by_category}`)",
                f"- **Prompt Injection Attempts Neutralized:** `{sec.prompt_injections_detected}`",
                "",
            ]
        )
        if sec.security_events:
            lines.extend(
                [
                    "| Event ID | Type | Severity | Tool | Evidence | Description |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for se in sec.security_events:
                lines.append(
                    f"| `{se.event_id}` | `{se.event_type}` | `{se.severity.value}` | "
                    f"`{se.tool_name}` | `{se.evidence_id or '-'}` | {se.description.replace('|', '/')} |"
                )
            lines.append("")

        lines.extend(
            [
                "## 8. Cited Evidence Catalog",
                "",
                "| Evidence ID | Source System | Artifact Type | SHA-256 (12) | Redactions | Injection Flag | Summary |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for ev in package.evidence_catalog:
            lines.append(
                f"| `{ev.evidence_id}` | `{ev.source_system}` | `{ev.artifact_type}` | "
                f"`{ev.content_sha256[:12]}` | {ev.redaction_count} | `{ev.injection_detected}` | "
                f"{ev.summary.replace('|', '/')} |"
            )

        lines.extend(
            [
                "",
                "## 9. Reproducibility & Telemetry Snapshot",
                "",
                f"- **Provider / Model:** `{usage.model_provider}` / `{usage.model_name}` (`{usage.model_version}`)",
                f"- **Determinism:** `temperature={usage.temperature}`, `seed={usage.seed}`, `config_sha256={usage.config_sha256[:12]}`",
                f"- **Usage Totals:** `llm_calls={usage.total_llm_calls}`, `tokens={usage.total_tokens}` "
                f"(in=`{usage.total_input_tokens}`, out=`{usage.total_output_tokens}`), "
                f"`tool_calls={usage.total_tool_calls}`, `latency_ms={usage.total_latency_ms}`",
                "",
                "## 10. Human Approval Gate",
                "",
                "Execution has **HALTED** at `PENDING_HUMAN_APPROVAL`. No changes have been executed.",
                "To record an auditable human review decision (`APPROVE`, `REJECT`, or `SEND_BACK`), run:",
                "",
                "```bash",
                f"python -m src.main --review {package.artifact_paths.get('approval_package_json', 'approval_package.json')} "
                '--decision APPROVE --reviewer "oncall-sre" --comments "Reviewed evidence and validated patch."',
                "```",
                "",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def _render_trace_log(trace: ReasoningTrace) -> str:
        lines = [
            "=== INCIDENT INTELLIGENCE REASONING TRACE ===",
            f"Run ID      : {trace.run_id}",
            f"Incident ID : {trace.incident_id}",
            f"Started UTC : {trace.started_at}",
            f"Completed   : {trace.completed_at}",
            f"Gate Status : {trace.status.value}",
            "",
            "--- STAGE EVENTS ---",
        ]
        for ev in trace.stage_events:
            lines.append(f"[{ev.timestamp}] [{ev.stage}] {ev.summary}")

        lines.append("")
        lines.append("--- INVESTIGATION STEPS ---")
        for st in trace.investigation_steps:
            lines.append(
                f"[Step {st.step_number}] ({st.timestamp}) latency={st.latency_ms}ms | "
                f"tool={st.selected_tool} params={json.dumps(st.tool_params)}"
            )
            lines.append(f"  Thought : {st.thought}")
            lines.append(f"  Evidence: {st.evidence_ids_collected} | {st.masked_snippet}")
            for upd in st.hypothesis_updates:
                lines.append(
                    f"  HypUpd  : {upd.hypothesis_id} {upd.previous_confidence:.2f} -> "
                    f"{upd.new_confidence:.2f} [{upd.new_status.value}] {upd.reason}"
                )
            lines.append(f"  Decision: {st.decision}")

        lines.append("")
        lines.append("--- SECURITY EVENTS ---")
        if trace.security_events:
            for se in trace.security_events:
                lines.append(
                    f"[{se.event_id}] [{se.severity.value}] [{se.event_type}] "
                    f"tool={se.tool_name} ev={se.evidence_id or '-'} | {se.description}"
                )
        else:
            lines.append("No security guardrail anomalies triggered.")
        lines.append("")
        return "\n".join(lines)


class ApprovalGateManager:
    """Manages human approval gate state transitions without ever executing changes."""

    _STATUS_MAP: dict[HumanDecisionAction, ApprovalStatus] = {
        HumanDecisionAction.APPROVE: ApprovalStatus.APPROVED,
        HumanDecisionAction.REJECT: ApprovalStatus.REJECTED,
        HumanDecisionAction.SEND_BACK: ApprovalStatus.SENT_BACK,
    }

    @classmethod
    def record_human_decision(
        cls,
        package_path: str | Path,
        *,
        decision: HumanDecisionAction,
        reviewer: str,
        comments: str = "",
    ) -> ApprovalPackage:
        """Record APPROVE / REJECT / SEND_BACK on an existing approval package.

        Appends to immutable decision_history and regenerates incident_report.html
        if sibling trace/usage artifacts exist. Strictly never executes changes.
        """
        path = Path(package_path)
        if not path.exists():
            raise FileNotFoundError(f"Approval package not found: {path}")

        data = json.loads(path.read_text(encoding="utf-8"))
        package = ApprovalPackage.model_validate(data)

        record = HumanDecisionRecord(
            decision=decision,
            reviewer=reviewer,
            comments=comments,
            execution_performed=False,
        )
        package.human_decision = record
        package.decision_history.append(record)
        package.status = cls._STATUS_MAP[decision]

        path.write_text(
            json.dumps(package.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )

        # Refresh sibling interactive HTML report so status badge & decision history stay in sync
        run_dir = path.parent
        trace_path = run_dir / "trace.json"
        usage_path = run_dir / "usage_declaration.json"
        if trace_path.exists() and usage_path.exists():
            try:
                trace = ReasoningTrace.model_validate(
                    json.loads(trace_path.read_text(encoding="utf-8"))
                )
                usage = UsageDeclaration.model_validate(
                    json.loads(usage_path.read_text(encoding="utf-8"))
                )
                trace.status = package.status
                trace_path.write_text(
                    json.dumps(trace.model_dump(mode="json"), indent=2), encoding="utf-8"
                )
                (run_dir / "incident_report.html").write_text(
                    render_interactive_html_report(package, trace, usage),
                    encoding="utf-8",
                )
            except Exception:
                pass

        return package
