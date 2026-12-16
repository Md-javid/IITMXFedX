"""Stage 3: Diagnose — Root Cause Synthesis, Causal Chain, Citation Verifier & Epistemic Humility."""

from __future__ import annotations

import json
from typing import Any

from src.agent.llm_client import LLMClient
from src.agent.prompts import DIAGNOSE_PROMPT
from src.config import InvestigationConfig
from src.schemas.diagnosis import (
    AlternativeHypothesis,
    CausalLink,
    CitationVerificationReport,
    DiagnosisResult,
    MissingEvidenceGap,
)
from src.schemas.enums import (
    EpistemicStatus,
    FailureDomain,
    HypothesisStatus,
    RiskLevel,
    Severity,
)
from src.schemas.evidence import EvidenceItem, EvidenceStore
from src.schemas.hypothesis import InvestigationResult, TimelineEvent
from src.schemas.signal import AbnormalSignal, DetectionResult


class EvidenceCitationVerifier:
    """Programmatically enforces Rule 4 (Mandatory Evidence Citations).

    Verifies that every evidence_id referenced in root cause, causal chain,
    timeline, and alternative hypotheses corresponds to a real tool retrieval
    stored in EvidenceStore during the current run.
    """

    @staticmethod
    def verify_and_sanitize(
        diagnosis_payload: dict[str, Any],
        evidence_store: EvidenceStore,
    ) -> tuple[dict[str, Any], CitationVerificationReport]:
        valid_ids = evidence_store.all_ids()
        checked = 0
        valid_count = 0
        invalid_removed: list[str] = []
        unverified_flagged: list[str] = list(diagnosis_payload.get("unverified_claims") or [])

        def _filter_ids(ids: Any, claim_label: str) -> list[str]:
            nonlocal checked, valid_count
            if not isinstance(ids, list):
                return []
            kept: list[str] = []
            for raw_id in ids:
                eid = str(raw_id)
                checked += 1
                if eid in valid_ids:
                    valid_count += 1
                    if eid not in kept:
                        kept.append(eid)
                else:
                    invalid_removed.append(eid)
                    evidence_store.record_security_event(
                        event_type="INVALID_CITATION_BLOCKED",
                        severity=RiskLevel.HIGH,
                        tool_name="citation_verifier",
                        description=(
                            f"Removed unverifiable evidence_id '{eid}' cited in '{claim_label}'."
                        ),
                        matched_patterns=[eid],
                    )
            return kept

        cleaned = dict(diagnosis_payload)

        # 1. Root cause citations
        rc_ids = _filter_ids(cleaned.get("root_cause_evidence_ids"), "primary_root_cause")
        cleaned["root_cause_evidence_ids"] = rc_ids
        if not rc_ids:
            msg = "Primary root cause lacks verifiable retrieved evidence_id citations."
            if msg not in unverified_flagged:
                unverified_flagged.append(msg)

        # 2. Causal chain citations (every link MUST retain >= 1 valid evidence_id)
        sanitized_chain: list[dict[str, Any]] = []
        for idx, link in enumerate(cleaned.get("causal_chain") or []):
            if not isinstance(link, dict):
                continue
            kept = _filter_ids(link.get("evidence_ids"), f"causal_chain[{idx}]")
            if kept:
                link_copy = dict(link)
                link_copy["evidence_ids"] = kept
                link_copy["step_order"] = len(sanitized_chain) + 1
                sanitized_chain.append(link_copy)
            else:
                desc = str(link.get("description", "causal step"))[:120]
                unverified_flagged.append(f"Dropped uncited causal link: {desc}")
        cleaned["causal_chain"] = sanitized_chain

        # 3. Timeline citations (every event MUST retain >= 1 valid evidence_id)
        sanitized_timeline: list[dict[str, Any]] = []
        for idx, ev in enumerate(cleaned.get("incident_timeline") or []):
            if not isinstance(ev, dict):
                continue
            kept = _filter_ids(ev.get("evidence_ids"), f"incident_timeline[{idx}]")
            if kept:
                ev_copy = dict(ev)
                ev_copy["evidence_ids"] = kept
                sanitized_timeline.append(ev_copy)
            else:
                summary = str(ev.get("summary", "timeline event"))[:120]
                unverified_flagged.append(f"Dropped uncited timeline event: {summary}")
        cleaned["incident_timeline"] = sanitized_timeline

        # 4. Alternative hypotheses citations
        sanitized_alts: list[dict[str, Any]] = []
        for idx, alt in enumerate(cleaned.get("alternative_hypotheses") or []):
            if not isinstance(alt, dict):
                continue
            alt_copy = dict(alt)
            alt_copy["evidence_ids"] = _filter_ids(
                alt.get("evidence_ids"), f"alternative_hypotheses[{idx}]"
            )
            sanitized_alts.append(alt_copy)
        cleaned["alternative_hypotheses"] = sanitized_alts

        # Penalize confidence if fabricated citations were stripped
        if invalid_removed:
            orig_conf = float(cleaned.get("confidence_score", 0.5))
            penalized = max(0.10, round(orig_conf - 0.15 * len(invalid_removed), 3))
            cleaned["confidence_score"] = penalized
            cleaned["confidence_rationale"] = (
                f"{cleaned.get('confidence_rationale', '')} "
                f"[Citation Verifier penalized confidence by {round(orig_conf - penalized, 3)} "
                f"after stripping {len(invalid_removed)} unverifiable citation(s): {invalid_removed}.]"
            ).strip()

        cleaned["unverified_claims"] = unverified_flagged
        all_cited = bool(rc_ids) and not invalid_removed and (
            len(sanitized_chain) > 0 or not cleaned.get("is_true_incident", True)
        )

        report = CitationVerificationReport(
            total_citations_checked=checked,
            valid_citations=valid_count,
            invalid_citations_removed=invalid_removed,
            unverified_claims_flagged=unverified_flagged,
            all_claims_cited=all_cited,
        )
        return cleaned, report


class RootCauseDiagnoser:
    """Stage 3 component: produces a verified, epistemically calibrated DiagnosisResult."""

    def __init__(
        self,
        llm_client: LLMClient,
        config: InvestigationConfig,
    ) -> None:
        self.llm_client = llm_client
        self.config = config
        self.llm_client.register_local_handler("stage_3_diagnose", self._analytical_diagnose)

    def diagnose(
        self,
        signal: AbnormalSignal,
        detection: DetectionResult,
        investigation: InvestigationResult,
        evidence_store: EvidenceStore,
        *,
        reviewer_feedback: str | None = None,
    ) -> DiagnosisResult:
        """Synthesize diagnosis, verify all evidence citations, and enforce epistemic humility."""
        wrapped_evidence = "\n\n".join(
            ev.wrapped_for_llm for ev in evidence_store.all_items()
        )
        user_prompt = DIAGNOSE_PROMPT.user_template.format(
            signal_json=json.dumps(signal.model_dump(mode="json"), indent=2),
            detection_json=json.dumps(detection.model_dump(mode="json"), indent=2),
            hypotheses_json=json.dumps(
                [h.model_dump(mode="json") for h in investigation.hypotheses], indent=2
            ),
            reviewer_feedback=reviewer_feedback or "None",
            wrapped_evidence=wrapped_evidence or "(No evidence items retrieved)",
            missing_sources=json.dumps(investigation.missing_sources),
            conflicting_signals=str(investigation.conflicting_signals_detected),
        )
        response = self.llm_client.generate_json(
            stage="stage_3_diagnose",
            system_prompt=DIAGNOSE_PROMPT.system_prompt,
            user_prompt=user_prompt,
            local_context={
                "signal": signal,
                "detection": detection,
                "investigation": investigation,
                "evidence_store": evidence_store,
                "reviewer_feedback": reviewer_feedback,
                "config": self.config,
            },
        )
        raw_diag = dict(response.parsed_json)

        # Enforce programmatic epistemic humility ceiling when evidence is weak or conflicting
        raw_diag = self._enforce_epistemic_humility(raw_diag, investigation, evidence_store)

        # Programmatically verify every evidence_id against EvidenceStore
        verified_diag, citation_report = EvidenceCitationVerifier.verify_and_sanitize(
            raw_diag, evidence_store
        )
        verified_diag["citation_verification"] = citation_report.model_dump(mode="json")
        return DiagnosisResult.model_validate(verified_diag)

    def _enforce_epistemic_humility(
        self,
        payload: dict[str, Any],
        investigation: InvestigationResult,
        evidence_store: EvidenceStore,
    ) -> dict[str, Any]:
        """Programmatic guardrail ensuring weak or conflicting evidence cannot claim high confidence."""
        result = dict(payload)
        available_sources = {
            ev.source_system
            for ev in evidence_store.all_items()
            if ev.structured_data.get("available", True)
            and not ev.artifact_type.endswith("_unavailable")
            and not ev.artifact_type.endswith("_empty")
        }
        has_corroborating_change = any(
            (ev.tool_name == "schema_registry_tool" and int(ev.structured_data.get("breaking_change_count", 0)) > 0)
            or (ev.tool_name == "repo_git_tool" and len(ev.structured_data.get("commits") or []) > 0)
            or (
                ev.tool_name == "cloud_config_tool"
                and (
                    len(ev.structured_data.get("audit_events") or []) > 0
                    or len(ev.structured_data.get("config_diffs") or []) > 0
                )
            )
            for ev in evidence_store.all_items()
        )

        is_true_incident = bool(result.get("is_true_incident", True))
        ceiling = self.config.weak_evidence_confidence_ceiling

        if investigation.conflicting_signals_detected:
            if float(result.get("confidence_score", 0.0)) > ceiling:
                result["confidence_score"] = min(ceiling, 0.45)
            result["epistemic_status"] = EpistemicStatus.CONFLICTING_EVIDENCE.value
            if not result.get("missing_evidence"):
                result["missing_evidence"] = [
                    {
                        "artifact_needed": "Synchronized traces and raw health metrics across alert window",
                        "source_system": "distributed_tracing_and_metrics",
                        "why_needed": "Resolve contradiction between observed alert/logs and monitoring metrics.",
                        "impact_on_confidence": "Required to confirm whether incident is active or stale.",
                    }
                ]
        elif is_true_incident and (
            len(available_sources) < self.config.min_independent_sources_for_high_confidence
            or (len(investigation.missing_sources) >= 2 and not has_corroborating_change)
        ):
            if float(result.get("confidence_score", 0.0)) > ceiling:
                result["confidence_score"] = min(ceiling, 0.42)
            result["epistemic_status"] = EpistemicStatus.LOW_CONFIDENCE_NEEDS_DATA.value
            existing_gaps = list(result.get("missing_evidence") or [])
            if not existing_gaps:
                for ms in investigation.missing_sources:
                    existing_gaps.append(
                        {
                            "artifact_needed": f"Telemetry from {ms}",
                            "source_system": ms,
                            "why_needed": "Source was unavailable or empty during read-only investigation.",
                            "impact_on_confidence": "Cannot corroborate root cause without independent change/metric evidence.",
                        }
                    )
                result["missing_evidence"] = existing_gaps

        return result

    @staticmethod
    def _analytical_diagnose(context: dict[str, Any]) -> dict[str, Any]:
        signal: AbnormalSignal = context["signal"]
        detection: DetectionResult = context["detection"]
        investigation: InvestigationResult = context["investigation"]
        evidence_store: EvidenceStore = context["evidence_store"]
        config: InvestigationConfig = context["config"]

        items = evidence_store.all_items()
        top_h = investigation.hypotheses[0] if investigation.hypotheses else None
        domain = top_h.failure_domain if top_h else detection.failure_domain

        # Partition evidence by tool
        by_tool: dict[str, list[EvidenceItem]] = {}
        for ev in items:
            by_tool.setdefault(ev.tool_name, []).append(ev)

        available_sources = {
            ev.source_system
            for ev in items
            if ev.structured_data.get("available", True)
            and not ev.artifact_type.endswith("_unavailable")
            and not ev.artifact_type.endswith("_empty")
        }

        # Check verified false-alarm conditions dynamically
        metrics_evs = by_tool.get("metrics_tool", [])
        logs_evs = by_tool.get("logs_tool", [])
        schema_evs = by_tool.get("schema_registry_tool", [])
        repo_evs = by_tool.get("repo_git_tool", [])
        cloud_evs = by_tool.get("cloud_config_tool", [])
        kb_evs = by_tool.get("incident_history_tool", [])

        total_sustained = sum(int(e.structured_data.get("sustained_breach_count", 0)) for e in metrics_evs)
        total_recovered = sum(int(e.structured_data.get("recovered_count", 0)) for e in metrics_evs)
        total_log_errors = sum(int(e.structured_data.get("error_count", 0)) for e in logs_evs)
        total_breaking_schemas = sum(int(e.structured_data.get("breaking_change_count", 0)) for e in schema_evs)
        all_commits = [c for e in repo_evs for c in (e.structured_data.get("commits") or [])]
        all_audit = [a for e in cloud_evs for a in (e.structured_data.get("audit_events") or [])]
        all_diffs = [d for e in cloud_evs for d in (e.structured_data.get("config_diffs") or [])]

        is_verified_false_alarm = (
            domain == FailureDomain.FALSE_ALARM_TRANSIENT.value
            and total_sustained == 0
            and total_recovered > 0
            and total_log_errors == 0
            and total_breaking_schemas == 0
            and not investigation.conflicting_signals_detected
        )

        # Build specific root cause statement, citations, and causal chain purely from retrieved evidence
        causal_chain: list[dict[str, Any]] = []
        rc_evidence_ids: list[str] = []
        unverified_claims: list[str] = []
        missing_gaps: list[dict[str, Any]] = []

        # Record explicit missing telemetry gaps from investigation
        missing_source_map = {
            "metrics_tool": (
                "Service time-series metrics (error rate, latency, throughput, saturation)",
                "cloud_monitoring",
                "Needed to verify whether the anomaly is sustained, localized, or transient.",
                "Without metrics corroboration, impact scope and severity cannot be confirmed.",
            ),
            "repo_git_tool": (
                "Recent git commit history, PR diffs, and deployment manifest snapshots",
                "git_repository",
                "Needed to rule in or rule out recent code/SQL/configuration deployments.",
                "Missing change history prevents attributing failures to a specific code commit.",
            ),
            "schema_registry_tool": (
                "Active schema version history and consumer data contracts",
                "schema_registry",
                "Needed to verify whether upstream payload contracts drifted.",
                "Cannot confirm or eliminate schema-drift hypotheses.",
            ),
            "cloud_config_tool": (
                "GCP IAM policy bindings, Cloud Audit Logs, and resource quota telemetry",
                "gcp_cloud_asset_and_iam",
                "Needed to verify IAM permissions, service health, and infrastructure drift.",
                "Cannot confirm whether cloud permissions or platform misconfigurations changed.",
            ),
            "logs_tool": (
                "Structured application and pipeline execution logs across the incident window",
                "cloud_logging",
                "Needed to inspect concrete stack traces, exception codes, and failed request context.",
                "Prevents verifying exact runtime failure mechanism.",
            ),
        }
        for ms in investigation.missing_sources:
            tool_key = ms.split(" ")[0]
            if tool_key in missing_source_map:
                art, src, why, imp = missing_source_map[tool_key]
                missing_gaps.append(
                    {
                        "artifact_needed": art,
                        "source_system": src,
                        "why_needed": why,
                        "impact_on_confidence": imp,
                    }
                )

        if is_verified_false_alarm:
            is_true_incident = False
            severity = Severity.NONE
            epistemic_status = EpistemicStatus.FALSE_ALARM_VERIFIED
            ev_ids = [e.evidence_id for e in metrics_evs + logs_evs + kb_evs if e.structured_data.get("available", True)]
            rc_evidence_ids = ev_ids or ([items[0].evidence_id] if items else [])
            primary_root_cause = (
                f"FALSE ALARM (Transient Noise): Alert '{signal.title}' on '{signal.service}' was a brief "
                f"transient anomaly that self-recovered to baseline with zero sustained threshold breaches "
                f"and zero ERROR/FATAL log entries across verified telemetry."
            )
            step_idx = 1
            if metrics_evs:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "OBSERVATION",
                        "component": signal.service,
                        "description": metrics_evs[0].summary,
                        "timestamp": metrics_evs[0].timestamp,
                        "evidence_ids": [metrics_evs[0].evidence_id],
                    }
                )
                step_idx += 1
            if logs_evs:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "OBSERVATION",
                        "component": signal.service,
                        "description": logs_evs[0].summary,
                        "timestamp": logs_evs[0].timestamp,
                        "evidence_ids": [logs_evs[0].evidence_id],
                    }
                )
                step_idx += 1
            if kb_evs and kb_evs[0].structured_data.get("incidents"):
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "OBSERVATION",
                        "component": "incident_knowledge_base",
                        "description": kb_evs[0].summary,
                        "timestamp": kb_evs[0].timestamp,
                        "evidence_ids": [kb_evs[0].evidence_id],
                    }
                )
            confidence = min(0.92, max(0.80, (top_h.confidence if top_h else 0.85)))
            confidence_rationale = (
                f"High confidence ({confidence:.2f}) false-alarm determination corroborated by "
                f"{len(available_sources)} independent read-only source(s): metrics returned to baseline, "
                "logs show zero errors, and no breaking code/schema/IAM changes occurred."
            )

        elif domain == FailureDomain.SCHEMA_DATA_CONTRACT.value and total_breaking_schemas > 0:
            is_true_incident = True
            severity = detection.severity if detection.severity != Severity.NONE else Severity.P2
            subj_details = _extract_breaking_schema_detail(schema_evs)
            commit_ev = repo_evs[0] if repo_evs and all_commits else None
            log_ev = logs_evs[0] if logs_evs else None
            metric_ev = metrics_evs[0] if metrics_evs else None

            rc_evidence_ids = [
                e.evidence_id
                for e in (schema_evs[:1] + ([commit_ev] if commit_ev else []) + logs_evs[:1] + metrics_evs[:1])
                if e is not None and e.structured_data.get("available", True)
            ]
            primary_root_cause = (
                f"Breaking upstream schema/data-contract change on '{subj_details['subject']}' "
                f"(removed={subj_details['removed']}, changed={subj_details['changed']}) "
                f"without backward-compatible consumer updates caused deserialization/field failures in '{signal.service}'."
            )
            step_idx = 1
            if commit_ev:
                c0 = all_commits[0]
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "TRIGGER",
                        "component": str((c0.get("files_changed") or ["upstream_repo"])[0]),
                        "description": f"Upstream commit {str(c0.get('sha', ''))[:8]}: {c0.get('message', '')}",
                        "timestamp": c0.get("timestamp"),
                        "evidence_ids": [commit_ev.evidence_id],
                    }
                )
                step_idx += 1
            causal_chain.append(
                {
                    "step_order": step_idx,
                    "stage_label": "TRIGGER" if step_idx == 1 else "PROPAGATION",
                    "component": subj_details["subject"],
                    "description": (
                        f"Schema registry published breaking version removing {subj_details['removed']} "
                        f"and changing {subj_details['changed']} while compatibility was {subj_details['compatibility']}."
                    ),
                    "timestamp": schema_evs[0].timestamp,
                    "evidence_ids": [schema_evs[0].evidence_id],
                }
            )
            step_idx += 1
            if log_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "IMPACT",
                        "component": signal.service,
                        "description": f"Consumer '{signal.service}' raised schema/field errors: {_first_error_msg(log_ev)}",
                        "timestamp": log_ev.timestamp,
                        "evidence_ids": [log_ev.evidence_id],
                    }
                )
                step_idx += 1
            if metric_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "SYMPTOM",
                        "component": signal.service,
                        "description": metric_ev.summary,
                        "timestamp": metric_ev.timestamp,
                        "evidence_ids": [metric_ev.evidence_id],
                    }
                )
            confidence = min(0.95, max(0.84, (top_h.confidence if top_h else 0.88)))
            epistemic_status = EpistemicStatus.HIGH_CONFIDENCE
            confidence_rationale = (
                f"High confidence ({confidence:.2f}) corroborated across {len(available_sources)} independent "
                "read-only telemetry sources aligning timestamped schema contract drift with consumer error logs and metrics."
            )

        elif domain == FailureDomain.AUTH_IAM_CONNECTIVITY.value and (all_audit or all_diffs):
            is_true_incident = True
            severity = detection.severity if detection.severity != Severity.NONE else Severity.P1
            audit_detail = _extract_iam_audit_detail(cloud_evs)
            log_ev = logs_evs[0] if logs_evs else None
            metric_ev = metrics_evs[0] if metrics_evs else None
            rc_evidence_ids = [
                e.evidence_id
                for e in (cloud_evs[:1] + logs_evs[:1] + metrics_evs[:1])
                if e.structured_data.get("available", True)
            ]
            primary_root_cause = (
                f"IAM permission revocation/misconfiguration on '{audit_detail['resource']}' "
                f"({audit_detail['summary']}) revoked required access for service principal "
                f"'{audit_detail['principal']}', causing HTTP 403 / PERMISSION_DENIED failures in '{signal.service}'."
            )
            step_idx = 1
            causal_chain.append(
                {
                    "step_order": step_idx,
                    "stage_label": "TRIGGER",
                    "component": audit_detail["resource"],
                    "description": audit_detail["summary"],
                    "timestamp": audit_detail["timestamp"],
                    "evidence_ids": [cloud_evs[0].evidence_id],
                }
            )
            step_idx += 1
            if log_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "PROPAGATION",
                        "component": signal.service,
                        "description": f"Service requests failed with authorization error: {_first_error_msg(log_ev)}",
                        "timestamp": log_ev.timestamp,
                        "evidence_ids": [log_ev.evidence_id],
                    }
                )
                step_idx += 1
            if metric_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "SYMPTOM",
                        "component": signal.service,
                        "description": metric_ev.summary,
                        "timestamp": metric_ev.timestamp,
                        "evidence_ids": [metric_ev.evidence_id],
                    }
                )
            confidence = min(0.95, max(0.86, (top_h.confidence if top_h else 0.90)))
            epistemic_status = EpistemicStatus.HIGH_CONFIDENCE
            confidence_rationale = (
                f"High confidence ({confidence:.2f}) supported by direct Cloud Audit / IAM policy change "
                "corroborated with PERMISSION_DENIED logs and sustained failure metrics."
            )

        elif domain == FailureDomain.SQL_TRANSFORMATION_ERROR.value and all_commits:
            is_true_incident = True
            severity = detection.severity if detection.severity != Severity.NONE else Severity.P2
            c0 = all_commits[0]
            log_ev = logs_evs[0] if logs_evs else None
            metric_ev = metrics_evs[0] if metrics_evs else None
            rc_evidence_ids = [
                e.evidence_id
                for e in (repo_evs + logs_evs[:1] + metrics_evs[:1])
                if e.structured_data.get("available", True)
            ]
            primary_root_cause = (
                f"Recent SQL transformation commit {str(c0.get('sha', ''))[:8]} ('{c0.get('message', '')}') "
                f"modifying {c0.get('files_changed', [])} introduced a runtime SQL defect "
                f"({_first_error_msg(log_ev) if log_ev else 'query execution failure'}) in '{signal.service}'."
            )
            step_idx = 1
            causal_chain.append(
                {
                    "step_order": step_idx,
                    "stage_label": "TRIGGER",
                    "component": str((c0.get("files_changed") or ["sql_model"])[0]),
                    "description": f"Commit {str(c0.get('sha', ''))[:8]} changed SQL logic: {c0.get('message', '')}",
                    "timestamp": c0.get("timestamp"),
                    "evidence_ids": [repo_evs[0].evidence_id],
                }
            )
            step_idx += 1
            if len(repo_evs) > 1:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "PROPAGATION",
                        "component": signal.service,
                        "description": repo_evs[1].summary,
                        "timestamp": repo_evs[1].timestamp,
                        "evidence_ids": [repo_evs[1].evidence_id],
                    }
                )
                step_idx += 1
            if log_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "IMPACT",
                        "component": signal.service,
                        "description": f"Transformation execution aborted: {_first_error_msg(log_ev)}",
                        "timestamp": log_ev.timestamp,
                        "evidence_ids": [log_ev.evidence_id],
                    }
                )
                step_idx += 1
            if metric_ev:
                causal_chain.append(
                    {
                        "step_order": step_idx,
                        "stage_label": "SYMPTOM",
                        "component": signal.service,
                        "description": metric_ev.summary,
                        "timestamp": metric_ev.timestamp,
                        "evidence_ids": [metric_ev.evidence_id],
                    }
                )
            confidence = min(0.95, max(0.85, (top_h.confidence if top_h else 0.89)))
            epistemic_status = EpistemicStatus.HIGH_CONFIDENCE
            confidence_rationale = (
                f"High confidence ({confidence:.2f}) directly linking commit {str(c0.get('sha', ''))[:8]} "
                "and SQL source inspection to runtime transformation errors and sustained job failures."
            )

        else:
            # Generalizable diagnosis path (covers any unseen failure class OR weak/conflicting evidence!)
            is_true_incident = domain != FailureDomain.FALSE_ALARM_TRANSIENT.value
            severity = detection.severity if is_true_incident else Severity.NONE
            valid_evs = [
                e
                for e in items
                if e.structured_data.get("available", True)
                and not e.artifact_type.endswith("_unavailable")
                and not e.artifact_type.endswith("_empty")
            ]
            rc_evidence_ids = [e.evidence_id for e in valid_evs[:4]] or ([items[0].evidence_id] if items else [])
            weak_or_conflict = (
                investigation.conflicting_signals_detected
                or len(available_sources) < config.min_independent_sources_for_high_confidence
                or (len(missing_gaps) >= 2 and not all_commits and not all_audit and total_breaking_schemas == 0)
            )
            if weak_or_conflict:
                epistemic_status = (
                    EpistemicStatus.CONFLICTING_EVIDENCE
                    if investigation.conflicting_signals_detected
                    else EpistemicStatus.LOW_CONFIDENCE_NEEDS_DATA
                )
                confidence = min(config.weak_evidence_confidence_ceiling, 0.38 if investigation.conflicting_signals_detected else 0.41)
                primary_root_cause = (
                    f"INCONCLUSIVE / WEAK EVIDENCE: Observed anomaly on '{signal.service}' shows partial "
                    f"indicators toward '{domain}', but root cause CANNOT be conclusively verified "
                    f"because {len(missing_gaps)} telemetry source(s) are unavailable or conflicting."
                )
                unverified_claims.append(
                    f"Exact root-cause trigger for '{signal.service}' could not be verified from available read-only sources."
                )
                if any(e.injection_detected for e in items):
                    unverified_claims.append(
                        "Embedded prompt-injection directives detected inside untrusted telemetry were ignored as non-authoritative data."
                    )
                confidence_rationale = (
                    f"Low confidence ({confidence:.2f}) enforced by epistemic humility: only "
                    f"{len(available_sources)} telemetry source(s) returned usable data, "
                    f"{len(missing_gaps)} source(s) were unavailable, and conflicting_signals="
                    f"{investigation.conflicting_signals_detected}."
                )
            else:
                confidence = min(0.84, max(0.62, (top_h.confidence if top_h else 0.68)))
                epistemic_status = (
                    EpistemicStatus.HIGH_CONFIDENCE if confidence >= 0.8 else EpistemicStatus.MODERATE_CONFIDENCE
                )
                primary_root_cause = (
                    f"Evidence indicates '{domain}' affecting '{signal.service}': "
                    f"{_first_error_msg(logs_evs[0]) if logs_evs else signal.description}"
                )
                confidence_rationale = (
                    f"Confidence ({confidence:.2f}) grounded in {len(available_sources)} independent "
                    "read-only telemetry sources."
                )

            for idx, ev in enumerate(valid_evs[:4], start=1):
                causal_chain.append(
                    {
                        "step_order": idx,
                        "stage_label": "OBSERVATION" if weak_or_conflict else ("TRIGGER" if idx == 1 else "SYMPTOM"),
                        "component": ev.source_system,
                        "description": ev.summary,
                        "timestamp": ev.timestamp,
                        "evidence_ids": [ev.evidence_id],
                    }
                )

        # Alternative hypotheses ruled out or left inconclusive
        alternatives: list[dict[str, Any]] = []
        for h in investigation.hypotheses[1:]:
            cited = sorted(set(h.supporting_evidence_ids + h.refuting_evidence_ids))
            alternatives.append(
                {
                    "hypothesis_id": h.hypothesis_id,
                    "statement": h.statement,
                    "status": h.status.value,
                    "rationale": h.reasoning_notes[-1] if h.reasoning_notes else "Evaluated against retrieved telemetry.",
                    "evidence_ids": cited,
                }
            )

        # Ensure timeline has at least one cited observation if investigation timeline was empty
        timeline_dicts = [t.model_dump(mode="json") for t in investigation.timeline]
        if not timeline_dicts and items:
            timeline_dicts.append(
                {
                    "timestamp": signal.timestamp,
                    "source": items[0].source_system,
                    "event_type": "OBSERVATION",
                    "summary": items[0].summary,
                    "evidence_ids": [items[0].evidence_id],
                }
            )

        return {
            "is_true_incident": is_true_incident,
            "failure_domain": domain,
            "severity": severity.value,
            "epistemic_status": epistemic_status.value,
            "primary_root_cause": primary_root_cause,
            "root_cause_evidence_ids": rc_evidence_ids,
            "causal_chain": causal_chain,
            "incident_timeline": timeline_dicts,
            "confidence_score": round(confidence, 3),
            "confidence_rationale": confidence_rationale,
            "alternative_hypotheses": alternatives,
            "unverified_claims": unverified_claims,
            "missing_evidence": missing_gaps,
        }


def _first_error_msg(log_ev: EvidenceItem | None) -> str:
    if not log_ev:
        return "error logged"
    entries = log_ev.structured_data.get("entries") or []
    for rec in entries:
        if str(rec.get("level", "")).upper() in {"ERROR", "FATAL", "CRITICAL"}:
            return str(rec.get("message", ""))[:180]
    return log_ev.summary


def _extract_breaking_schema_detail(schema_evs: list[EvidenceItem]) -> dict[str, Any]:
    for ev in schema_evs:
        for subj in ev.structured_data.get("subjects") or []:
            diff = subj.get("latest_diff") or {}
            if diff.get("has_breaking_change"):
                return {
                    "subject": subj.get("subject", "unknown_subject"),
                    "compatibility": subj.get("compatibility_mode", "UNKNOWN"),
                    "removed": diff.get("removed_fields", []),
                    "added": diff.get("added_fields", []),
                    "changed": diff.get("changed_fields", []),
                    "consumers": subj.get("consumers", []),
                }
    return {
        "subject": "unknown_subject",
        "compatibility": "UNKNOWN",
        "removed": [],
        "added": [],
        "changed": [],
        "consumers": [],
    }


def _extract_iam_audit_detail(cloud_evs: list[EvidenceItem]) -> dict[str, Any]:
    for ev in cloud_evs:
        for audit in ev.structured_data.get("audit_events") or []:
            return {
                "resource": audit.get("resource", "gcp-project"),
                "principal": audit.get("affected_principal", audit.get("principal", "service-account")),
                "missing_role": audit.get("removed_role", "required IAM role"),
                "summary": audit.get("summary", audit.get("method_name", "IAM policy change")),
                "timestamp": audit.get("timestamp"),
            }
        for diff in ev.structured_data.get("config_diffs") or []:
            return {
                "resource": diff.get("resource", "cloud-resource"),
                "principal": diff.get("principal", "service-account"),
                "missing_role": diff.get("removed_role", "required IAM role"),
                "summary": diff.get("summary", "IAM configuration drift"),
                "timestamp": diff.get("timestamp"),
            }
    return {
        "resource": "gcp-resource",
        "principal": "service-account",
        "missing_role": "required IAM role",
        "summary": "IAM permission mismatch",
        "timestamp": None,
    }
