"""Stage 2: Investigate — Dynamic Hypothesis-Driven Read-Only Investigation Loop."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from src.agent.detector import DOMAIN_FIRST_CHECKS, score_failure_domains
from src.agent.llm_client import LLMClient
from src.agent.prompts import INVESTIGATE_PROMPT
from src.config import InvestigationConfig
from src.schemas.enums import FailureDomain, HypothesisStatus, normalize_failure_domain
from src.schemas.evidence import EvidenceItem, EvidenceStore
from src.schemas.hypothesis import (
    DependencyEdge,
    Hypothesis,
    HypothesisUpdateRecord,
    InvestigationResult,
    InvestigationStepTrace,
    TimelineEvent,
)
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.tools.registry import ReadOnlyToolRegistry, ToolBudgetExceededError


def _clamp(val: float, low: float = 0.02, high: float = 0.98) -> float:
    return round(max(low, min(high, val)), 3)


def _domain_hypothesis_statement(domain: str, service: str) -> str:
    statements: dict[str, str] = {
        FailureDomain.SCHEMA_DATA_CONTRACT.value: (
            f"An upstream schema or data-contract change broke field expectations in '{service}'."
        ),
        FailureDomain.SQL_TRANSFORMATION_ERROR.value: (
            f"A recent SQL query or transformation logic defect is causing runtime failures in '{service}'."
        ),
        FailureDomain.AUTH_IAM_CONNECTIVITY.value: (
            f"An IAM permission revocation, credential failure, or connectivity change is blocking '{service}'."
        ),
        FailureDomain.GCP_SERVICE_DEGRADATION.value: (
            f"A GCP managed-service degradation, quota exhaustion, or platform misconfiguration is impairing '{service}'."
        ),
        FailureDomain.DATA_PIPELINE_FAILURE.value: (
            f"A pipeline orchestration, dependency, or execution-runtime error caused '{service}' to fail."
        ),
        FailureDomain.INFRA_CONFIG_DRIFT.value: (
            f"An infrastructure configuration drift or resource-limit change destabilized '{service}'."
        ),
        FailureDomain.API_RATE_LIMIT_UPSTREAM.value: (
            f"An upstream API failure, throttling (HTTP 429), or gateway timeout is degrading '{service}'."
        ),
        FailureDomain.DATA_QUALITY_SOURCE.value: (
            f"Unexpected source-data anomalies (nulls, duplicates, malformed records) triggered failures in '{service}'."
        ),
        FailureDomain.APP_FRAMEWORK_DEFECT.value: (
            f"An application or framework code regression introduced unhandled errors in '{service}'."
        ),
        FailureDomain.FALSE_ALARM_TRANSIENT.value: (
            f"The alert on '{service}' is a transient spike or false alarm that recovered without lasting impact."
        ),
        FailureDomain.UNKNOWN.value: (
            f"An undetermined operational issue or incomplete telemetry condition is affecting '{service}'."
        ),
    }
    if domain in statements:
        return statements[domain]
    readable = domain.replace("_", " ")
    return f"A '{readable}' condition is causing runtime errors or degradation in '{service}'."


class HypothesisInvestigator:
    """Iterative hypothesis-driven investigator invoking strictly read-only tools."""

    def __init__(
        self,
        llm_client: LLMClient,
        registry: ReadOnlyToolRegistry,
        config: InvestigationConfig,
    ) -> None:
        self.llm_client = llm_client
        self.registry = registry
        self.config = config
        self.llm_client.register_local_handler("stage_2_investigate", self._analytical_plan_step)

    def investigate(
        self,
        signal: AbnormalSignal,
        detection: DetectionResult,
        evidence_store: EvidenceStore,
        *,
        reviewer_feedback: str | None = None,
    ) -> InvestigationResult:
        """Run the bounded hypothesis-driven read-only investigation loop."""
        hypotheses = self._initialize_hypotheses(signal, detection)
        steps: list[InvestigationStepTrace] = []
        timeline: list[TimelineEvent] = []
        dependencies: list[DependencyEdge] = []
        tools_invoked: list[str] = []
        missing_sources: list[str] = []
        queried_tools: set[str] = set()
        converged = False
        stop_reason = "max_steps_reached"
        conflicting_signals = False

        for step_num in range(1, self.config.max_steps + 1):
            step_start = time.perf_counter()

            user_prompt = INVESTIGATE_PROMPT.user_template.format(
                step_number=step_num,
                max_steps=self.config.max_steps,
                signal_summary=f"{signal.signal_id} | {signal.service} | {signal.title}: {signal.description}",
                reviewer_feedback=reviewer_feedback or "None",
                hypotheses_json=json.dumps([h.model_dump(mode="json") for h in hypotheses], indent=2),
                tools_json=json.dumps(self.registry.tool_catalog(), indent=2),
                evidence_json=json.dumps(
                    [s.model_dump(mode="json") for s in evidence_store.summaries(max_snippet_chars=240)],
                    indent=2,
                ),
            )
            plan_resp = self.llm_client.generate_json(
                stage="stage_2_investigate",
                system_prompt=INVESTIGATE_PROMPT.system_prompt,
                user_prompt=user_prompt,
                local_context={
                    "step_number": step_num,
                    "signal": signal,
                    "detection": detection,
                    "hypotheses": hypotheses,
                    "queried_tools": queried_tools,
                    "available_tools": self.registry.list_names(),
                    "evidence_store": evidence_store,
                    "missing_sources": missing_sources,
                    "conflicting_signals": conflicting_signals,
                    "reviewer_feedback": reviewer_feedback,
                    "config": self.config,
                },
            )
            plan = plan_resp.parsed_json

            # Apply any live-LLM spawned novel hypotheses or evidence-cited hypothesis updates
            llm_updates = self._apply_llm_hypothesis_guidance(
                plan=plan,
                hypotheses=hypotheses,
                evidence_store=evidence_store,
                step_num=step_num,
            )

            action = str(plan.get("action", "STOP")).upper()
            thought = str(plan.get("thought") or "Evaluating next highest-value read-only check.")

            if action == "STOP":
                stop_reason = str(plan.get("stop_reason") or "converged_or_exhausted")
                converged = stop_reason.startswith("converged")
                break

            tool_name = str(plan.get("tool_name") or "")
            tool_params = plan.get("tool_params") if isinstance(plan.get("tool_params"), dict) else {}

            if tool_name not in self.registry.list_names():
                remaining = [t for t in self.registry.list_names() if t not in queried_tools]
                if not remaining:
                    stop_reason = "all_tools_queried"
                    break
                tool_name = remaining[0]
                tool_params = {}

            try:
                new_items = self.registry.invoke(
                    tool_name, tool_params, evidence_store=evidence_store
                )
            except ToolBudgetExceededError:
                stop_reason = "tool_budget_exhausted"
                break

            queried_tools.add(tool_name)
            tools_invoked.append(tool_name)

            updates, new_timeline, new_deps, new_missing, step_conflict = (
                self._evaluate_evidence_and_update_hypotheses(
                    step_num=step_num,
                    signal=signal,
                    hypotheses=hypotheses,
                    new_items=new_items,
                    all_items=evidence_store.all_items(),
                )
            )
            updates = llm_updates + updates
            timeline.extend(new_timeline)
            dependencies.extend(new_deps)
            for ms in new_missing:
                if ms not in missing_sources:
                    missing_sources.append(ms)
            if step_conflict:
                conflicting_signals = True

            hypotheses.sort(key=lambda h: h.confidence, reverse=True)

            masked_snippet = " | ".join(
                f"{item.evidence_id}: {item.summary}" for item in new_items
            )[:380]

            top_h = hypotheses[0] if hypotheses else None
            independent_sources = len(
                {
                    ev.source_system
                    for ev in evidence_store.all_items()
                    if ev.structured_data.get("available", True)
                    and not ev.artifact_type.endswith("_empty")
                    and not ev.artifact_type.endswith("_unavailable")
                }
            )
            step_decision = "CONTINUE_INVESTIGATION"
            # When reviewer feedback requested deeper checks on SEND_BACK, require >= 4 tools
            min_tools_for_early_stop = 4 if reviewer_feedback else 3
            if (
                top_h is not None
                and top_h.confidence >= self.config.convergence_confidence_threshold
                and independent_sources >= self.config.min_independent_sources_for_high_confidence
                and not conflicting_signals
                and len(queried_tools) >= min_tools_for_early_stop
            ):
                converged = True
                stop_reason = "converged_high_confidence_corroborated"
                step_decision = "CONVERGED_STOP"
            elif len(queried_tools) >= len(self.registry.list_names()):
                stop_reason = "all_read_only_sources_inspected"
                step_decision = "ALL_SOURCES_INSPECTED_STOP"

            step_latency = (time.perf_counter() - step_start) * 1000.0
            steps.append(
                InvestigationStepTrace(
                    step_number=step_num,
                    thought=thought,
                    selected_tool=tool_name,
                    tool_params=tool_params,
                    evidence_ids_collected=[item.evidence_id for item in new_items],
                    masked_snippet=masked_snippet,
                    hypothesis_updates=updates,
                    decision=step_decision,
                    latency_ms=round(step_latency, 2),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )

            if step_decision.endswith("_STOP"):
                break

        for idx, h in enumerate(hypotheses):
            if idx == 0 and h.confidence >= 0.72 and not conflicting_signals:
                h.status = HypothesisStatus.SUPPORTED
            elif h.confidence <= 0.25:
                h.status = HypothesisStatus.REFUTED
            elif h.status in {HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING}:
                h.status = HypothesisStatus.INCONCLUSIVE

        timeline = self._deduplicate_and_sort_timeline(timeline)
        dependencies = self._deduplicate_dependencies(dependencies)

        return InvestigationResult(
            hypotheses=hypotheses,
            timeline=timeline,
            dependencies=dependencies,
            steps=steps,
            converged=converged,
            stop_reason=stop_reason,
            tools_invoked=tools_invoked,
            missing_sources=missing_sources,
            conflicting_signals_detected=conflicting_signals,
        )

    @staticmethod
    def _apply_llm_hypothesis_guidance(
        *,
        plan: dict[str, Any],
        hypotheses: list[Hypothesis],
        evidence_store: EvidenceStore,
        step_num: int,
    ) -> list[HypothesisUpdateRecord]:
        """Merge optional live-LLM hypothesis spawns and updates with strict citation checking."""
        valid_ids = evidence_store.all_ids()
        applied: list[HypothesisUpdateRecord] = []

        for raw_new in plan.get("new_hypotheses") or []:
            if not isinstance(raw_new, dict):
                continue
            dom = normalize_failure_domain(str(raw_new.get("failure_domain") or "unknown"))
            stmt = str(raw_new.get("statement") or "").strip()
            if len(stmt) < 5 or any(h.failure_domain == dom for h in hypotheses):
                continue
            hypotheses.append(
                Hypothesis(
                    hypothesis_id=f"H-{len(hypotheses) + 1:02d}",
                    statement=stmt,
                    failure_domain=dom,
                    confidence=_clamp(float(raw_new.get("confidence", 0.40))),
                    status=HypothesisStatus.INVESTIGATING,
                    reasoning_notes=[f"Spawned dynamically by LLM at step {step_num}."],
                    last_updated_step=step_num,
                )
            )

        hyp_by_id = {h.hypothesis_id: h for h in hypotheses}
        for upd in plan.get("hypothesis_updates") or []:
            if not isinstance(upd, dict):
                continue
            hid = str(upd.get("hypothesis_id") or "")
            target = hyp_by_id.get(hid)
            if target is None:
                continue
            cited = [
                str(eid)
                for eid in (upd.get("cited_evidence_ids") or [])
                if str(eid) in valid_ids
            ]
            if not cited:
                continue
            prev = target.confidence
            new_conf = _clamp(float(upd.get("new_confidence", prev)))
            target.confidence = new_conf
            target.last_updated_step = step_num
            for eid in cited:
                if new_conf >= prev and eid not in target.supporting_evidence_ids:
                    target.supporting_evidence_ids.append(eid)
                elif new_conf < prev and eid not in target.refuting_evidence_ids:
                    target.refuting_evidence_ids.append(eid)
            raw_status = str(upd.get("new_status") or "").upper()
            if raw_status in {s.value for s in HypothesisStatus}:
                target.status = HypothesisStatus(raw_status)
            reason = str(upd.get("reason") or f"LLM updated {hid} from {cited}.")
            target.reasoning_notes.append(reason)
            applied.append(
                HypothesisUpdateRecord(
                    hypothesis_id=hid,
                    previous_confidence=prev,
                    new_confidence=new_conf,
                    new_status=target.status,
                    reason=reason,
                    cited_evidence_ids=cited,
                )
            )
        return applied

    @staticmethod
    def _initialize_hypotheses(
        signal: AbnormalSignal, detection: DetectionResult
    ) -> list[Hypothesis]:
        domains: list[str] = [detection.failure_domain]
        for sec in detection.secondary_domains:
            if sec not in domains:
                domains.append(sec)
        if FailureDomain.FALSE_ALARM_TRANSIENT.value not in domains:
            domains.append(FailureDomain.FALSE_ALARM_TRANSIENT.value)
        if len(domains) < 3 and FailureDomain.INFRA_CONFIG_DRIFT.value not in domains:
            domains.append(FailureDomain.INFRA_CONFIG_DRIFT.value)

        hypotheses: list[Hypothesis] = []
        base_confs = [max(0.45, min(0.68, detection.initial_confidence)), 0.35, 0.25, 0.20]
        for idx, domain in enumerate(domains[:4]):
            hypotheses.append(
                Hypothesis(
                    hypothesis_id=f"H-{idx + 1:02d}",
                    statement=_domain_hypothesis_statement(domain, signal.service),
                    failure_domain=domain,
                    confidence=round(base_confs[min(idx, len(base_confs) - 1)], 3),
                    status=HypothesisStatus.PROPOSED,
                    reasoning_notes=[
                        f"Initial hypothesis from Stage 1 detection ({detection.classification.value})."
                    ],
                    last_updated_step=0,
                )
            )
        return hypotheses

    @staticmethod
    def _analytical_plan_step(context: dict[str, Any]) -> dict[str, Any]:
        signal: AbnormalSignal = context["signal"]
        detection: DetectionResult = context["detection"]
        hypotheses: list[Hypothesis] = context["hypotheses"]
        queried: set[str] = context["queried_tools"]
        available: list[str] = context["available_tools"]
        evidence_store: EvidenceStore = context["evidence_store"]
        reviewer_feedback: str | None = context.get("reviewer_feedback")

        remaining = [t for t in available if t not in queried]
        if not remaining:
            return {
                "action": "STOP",
                "thought": "All registered read-only telemetry sources have been inspected.",
                "tool_name": "",
                "tool_params": {},
                "stop_reason": "all_read_only_sources_inspected",
                "hypothesis_updates": [],
                "new_hypotheses": [],
            }

        priority: list[str] = []
        top_domain = hypotheses[0].failure_domain if hypotheses else detection.failure_domain
        priority.extend(
            DOMAIN_FIRST_CHECKS.get(
                top_domain, DOMAIN_FIRST_CHECKS[FailureDomain.UNKNOWN.value]
            )
        )

        # Incorporate human SEND_BACK reviewer focus hints dynamically
        fb_lower = (reviewer_feedback or "").lower()
        if "schema" in fb_lower:
            priority.insert(0, "schema_registry_tool")
        if "iam" in fb_lower or "cloud" in fb_lower or "gcp" in fb_lower:
            priority.insert(0, "cloud_config_tool")
        if "git" in fb_lower or "commit" in fb_lower or "sql" in fb_lower:
            priority.insert(0, "repo_git_tool")
        if "history" in fb_lower or "past" in fb_lower:
            priority.insert(0, "incident_history_tool")

        collected_blob = " ".join(ev.content.lower() for ev in evidence_store.all_items())
        if any(k in collected_blob for k in ("schema", "column", "field", "keyerror", "contract", "avro")):
            priority.insert(0, "schema_registry_tool")
            priority.insert(1, "repo_git_tool")
        if any(k in collected_blob for k in ("permission_denied", "403", "iam", "serviceaccount", "role", "quota", "gcp", "certificate")):
            priority.insert(0, "cloud_config_tool")
        if any(k in collected_blob for k in ("sql", "division by zero", "syntax error", "commit", "transform", "dbt")):
            priority.insert(0, "repo_git_tool")
        if any(k in collected_blob for k in ("recovered_transient", "auto-resolved", "false alarm")):
            priority.insert(0, "incident_history_tool")

        for tool in (
            "logs_tool",
            "metrics_tool",
            "repo_git_tool",
            "schema_registry_tool",
            "cloud_config_tool",
            "incident_history_tool",
        ):
            if tool not in priority:
                priority.append(tool)

        chosen = next((t for t in priority if t in remaining), remaining[0])

        params: dict[str, Any] = {}
        if chosen == "logs_tool":
            params = {"service": signal.service, "limit": 50}
        elif chosen == "metrics_tool":
            params = {"service": signal.service}
        elif chosen == "repo_git_tool":
            params = {"action": "inspect"}
        elif chosen == "schema_registry_tool":
            params = {}
        elif chosen == "cloud_config_tool":
            params = {"resource": signal.service, "include_audit_logs": True}
        elif chosen == "incident_history_tool":
            params = {"query": f"{signal.service} {signal.title}", "limit": 5}

        top_h = hypotheses[0] if hypotheses else None
        thought = (
            f"Testing leading hypothesis {top_h.hypothesis_id} ({top_h.failure_domain}, "
            f"conf={top_h.confidence:.2f}) by querying read-only '{chosen}' for corroborating or refuting evidence."
            if top_h
            else f"Querying read-only '{chosen}' to gather baseline telemetry."
        )
        return {
            "action": "CALL_TOOL",
            "thought": thought,
            "tool_name": chosen,
            "tool_params": params,
            "stop_reason": "",
            "hypothesis_updates": [],
            "new_hypotheses": [],
        }

    def _evaluate_evidence_and_update_hypotheses(
        self,
        *,
        step_num: int,
        signal: AbnormalSignal,
        hypotheses: list[Hypothesis],
        new_items: list[EvidenceItem],
        all_items: list[EvidenceItem],
    ) -> tuple[
        list[HypothesisUpdateRecord],
        list[TimelineEvent],
        list[DependencyEdge],
        list[str],
        bool,
    ]:
        updates: list[HypothesisUpdateRecord] = []
        timeline: list[TimelineEvent] = []
        dependencies: list[DependencyEdge] = []
        missing_sources: list[str] = []
        conflict_detected = False

        domain_deltas: dict[str, float] = {}
        domain_supporting_evs: dict[str, list[str]] = {}
        domain_refuting_evs: dict[str, list[str]] = {}
        domain_reasons: dict[str, list[str]] = {}

        def _add_delta(dom: str, delta: float, ev_id: str, reason: str, support: bool = True) -> None:
            domain_deltas[dom] = domain_deltas.get(dom, 0.0) + delta
            if support:
                domain_supporting_evs.setdefault(dom, []).append(ev_id)
            else:
                domain_refuting_evs.setdefault(dom, []).append(ev_id)
            if reason:
                domain_reasons.setdefault(dom, []).append(reason)

        for item in new_items:
            sd = item.structured_data
            content_lower = item.content.lower()

            if sd.get("available") is False or item.artifact_type.endswith("_unavailable"):
                missing_sources.append(f"{item.tool_name} ({item.source_system})")
                continue

            if item.tool_name == "logs_tool":
                entries = sd.get("entries") or []
                error_count = int(sd.get("error_count", 0))
                if not entries:
                    missing_sources.append("logs_tool (0 matching log entries)")
                for rec in entries:
                    lvl = str(rec.get("level", "")).upper()
                    if lvl in {"ERROR", "CRITICAL", "FATAL", "WARN", "WARNING"} and rec.get("timestamp"):
                        timeline.append(
                            TimelineEvent(
                                timestamp=str(rec["timestamp"]),
                                source=f"logs:{rec.get('service', signal.service)}",
                                event_type=lvl,
                                summary=str(rec.get("message", ""))[:180],
                                evidence_ids=[item.evidence_id],
                            )
                        )
                    if rec.get("upstream_service"):
                        dependencies.append(
                            DependencyEdge(
                                upstream=str(rec["upstream_service"]),
                                downstream=str(rec.get("service", signal.service)),
                                relationship="calls_or_consumes",
                                evidence_ids=[item.evidence_id],
                            )
                        )

                if error_count > 0:
                    _add_delta(
                        FailureDomain.FALSE_ALARM_TRANSIENT.value,
                        -0.25,
                        item.evidence_id,
                        f"Logs show {error_count} active ERROR/FATAL entries ({item.evidence_id}).",
                        support=False,
                    )
                    scored = score_failure_domains(item.content)
                    for dom, score in scored[:3]:
                        if dom == FailureDomain.FALSE_ALARM_TRANSIENT.value:
                            continue
                        boost = min(0.24, 0.08 + 0.04 * score)
                        _add_delta(
                            dom,
                            boost,
                            item.evidence_id,
                            f"Log error signatures align with {dom} ({item.evidence_id}).",
                            support=True,
                        )
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                else:
                    _add_delta(
                        FailureDomain.FALSE_ALARM_TRANSIENT.value,
                        0.16,
                        item.evidence_id,
                        f"Logs show 0 ERROR/FATAL entries ({item.evidence_id}).",
                        support=True,
                    )
                    if signal.metrics_snapshot.get("error_rate", 0) and float(signal.metrics_snapshot.get("error_rate", 0)) > 0.05:
                        conflict_detected = True

            elif item.tool_name == "metrics_tool":
                series = sd.get("series") or []
                sustained = int(sd.get("sustained_breach_count", 0))
                recovered = int(sd.get("recovered_count", 0))
                if not series:
                    missing_sources.append("metrics_tool (0 metric series)")
                for s in series:
                    if s.get("window_start"):
                        state = (
                            "sustained breach"
                            if s.get("sustained_breach")
                            else ("recovered to baseline" if s.get("recovered_to_baseline") else "normal")
                        )
                        timeline.append(
                            TimelineEvent(
                                timestamp=str(s["window_start"]),
                                source=f"metrics:{s.get('service', signal.service)}",
                                event_type="METRIC_OBSERVATION",
                                summary=(
                                    f"{s.get('metric_name')}: baseline={s.get('baseline')}, "
                                    f"peak={s.get('peak')}, latest={s.get('latest')} ({state})."
                                ),
                                evidence_ids=[item.evidence_id],
                            )
                        )
                if sustained > 0:
                    _add_delta(
                        FailureDomain.FALSE_ALARM_TRANSIENT.value,
                        -0.25,
                        item.evidence_id,
                        f"Metrics show {sustained} sustained threshold breach(es) ({item.evidence_id}).",
                        support=False,
                    )
                    for h in hypotheses:
                        if h.failure_domain != FailureDomain.FALSE_ALARM_TRANSIENT.value:
                            _add_delta(h.failure_domain, 0.06, item.evidence_id, "", support=True)
                elif recovered > 0 and sustained == 0:
                    _add_delta(
                        FailureDomain.FALSE_ALARM_TRANSIENT.value,
                        0.30,
                        item.evidence_id,
                        f"Metrics fully recovered to baseline with 0 sustained breaches ({item.evidence_id}).",
                        support=True,
                    )
                    for h in hypotheses:
                        if h.failure_domain != FailureDomain.FALSE_ALARM_TRANSIENT.value:
                            _add_delta(h.failure_domain, -0.14, item.evidence_id, "", support=False)
                elif series and sustained == 0 and recovered == 0:
                    any_log_errors = any(
                        int(ev.structured_data.get("error_count", 0)) > 0
                        for ev in all_items
                        if ev.tool_name == "logs_tool"
                    )
                    if any_log_errors:
                        conflict_detected = True

            elif item.tool_name == "schema_registry_tool":
                breaking = int(sd.get("breaking_change_count", 0))
                subjects = sd.get("subjects") or []
                for subj in subjects:
                    for consumer in subj.get("consumers") or []:
                        dependencies.append(
                            DependencyEdge(
                                upstream=str(subj.get("subject")),
                                downstream=str(consumer),
                                relationship="schema_contract",
                                evidence_ids=[item.evidence_id],
                            )
                        )
                    diff = subj.get("latest_diff") or {}
                    if diff.get("has_breaking_change"):
                        ts = str(subj.get("latest_updated_at") or signal.timestamp)
                        timeline.append(
                            TimelineEvent(
                                timestamp=ts,
                                source=f"schema_registry:{subj.get('subject')}",
                                event_type="SCHEMA_BREAKING_CHANGE",
                                summary=(
                                    f"Breaking schema change on '{subj.get('subject')}': "
                                    f"removed={diff.get('removed_fields')}, changed={diff.get('changed_fields')}."
                                ),
                                evidence_ids=[item.evidence_id],
                            )
                        )
                if breaking > 0:
                    dom = FailureDomain.SCHEMA_DATA_CONTRACT.value
                    self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                    _add_delta(
                        dom,
                        0.34,
                        item.evidence_id,
                        f"Schema registry confirms {breaking} breaking contract change(s) ({item.evidence_id}).",
                        support=True,
                    )
                    _add_delta(
                        FailureDomain.FALSE_ALARM_TRANSIENT.value,
                        -0.25,
                        item.evidence_id,
                        "",
                        support=False,
                    )
                else:
                    _add_delta(
                        FailureDomain.SCHEMA_DATA_CONTRACT.value,
                        -0.14,
                        item.evidence_id,
                        f"No breaking schema drift found ({item.evidence_id}).",
                        support=False,
                    )

            elif item.tool_name == "repo_git_tool":
                commits = sd.get("commits") or []
                files_map = sd.get("files") or {}
                for c in commits:
                    ts = str(c.get("timestamp") or signal.timestamp)
                    timeline.append(
                        TimelineEvent(
                            timestamp=ts,
                            source=f"git:{str(c.get('sha', 'commit'))[:8]}",
                            event_type="CODE_COMMIT",
                            summary=f"Commit {str(c.get('sha', ''))[:8]}: {c.get('message', '')} (files={c.get('files_changed', [])})",
                            evidence_ids=[item.evidence_id],
                        )
                    )
                    diff_blob = f"{c.get('message', '')} {c.get('diff', '')} {' '.join(c.get('files_changed', []))}".lower()
                    if any(ext in diff_blob for ext in (".sql", "select ", "divide", "nullif", "safe_divide", "dbt", "query")):
                        dom = FailureDomain.SQL_TRANSFORMATION_ERROR.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.28,
                            item.evidence_id,
                            f"Recent SQL commit {str(c.get('sha', ''))[:8]} directly modifies transformation logic ({item.evidence_id}).",
                            support=True,
                        )
                    if any(k in diff_blob for k in ("schema", "avro", "rename", "drop field", "contract", "column")):
                        dom = FailureDomain.SCHEMA_DATA_CONTRACT.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.22,
                            item.evidence_id,
                            f"Recent commit {str(c.get('sha', ''))[:8]} altered schema/field definitions ({item.evidence_id}).",
                            support=True,
                        )
                    if any(k in diff_blob for k in ("terraform", ".tf", "iam", "helm", "config", "yaml", "memory")):
                        dom = FailureDomain.INFRA_CONFIG_DRIFT.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.20,
                            item.evidence_id,
                            f"Recent commit {str(c.get('sha', ''))[:8]} modified infrastructure/config ({item.evidence_id}).",
                            support=True,
                        )

                if isinstance(files_map, dict) and files_map:
                    all_logs_lower = " ".join(
                        ev.content.lower() for ev in all_items if ev.tool_name == "logs_tool"
                    )
                    for fname, fcontent in files_map.items():
                        fl = fcontent.lower()
                        if fname.endswith(".sql"):
                            if (
                                ("division by zero" in all_logs_lower or "divide by zero" in all_logs_lower)
                                and "/" in fl
                                and "nullif" not in fl
                                and "safe_divide" not in fl
                            ):
                                _add_delta(
                                    FailureDomain.SQL_TRANSFORMATION_ERROR.value,
                                    0.20,
                                    item.evidence_id,
                                    f"SQL file '{fname}' performs unguarded division matching log error ({item.evidence_id}).",
                                    support=True,
                                )

            elif item.tool_name == "cloud_config_tool":
                audit_events = sd.get("audit_events") or []
                config_diffs = sd.get("config_diffs") or []
                service_health = sd.get("service_health") or []

                for ev in audit_events:
                    ts = str(ev.get("timestamp") or signal.timestamp)
                    action = str(ev.get("method_name") or ev.get("action") or "CLOUD_AUDIT")
                    timeline.append(
                        TimelineEvent(
                            timestamp=ts,
                            source=f"cloud_audit:{ev.get('resource', 'gcp')}",
                            event_type=action,
                            summary=str(ev.get("summary") or ev.get("details") or action)[:180],
                            evidence_ids=[item.evidence_id],
                        )
                    )
                    ev_blob = json.dumps(ev, default=str).lower()
                    if any(k in ev_blob for k in ("iam", "role", "policy", "removed", "revoked", "permission", "binding")):
                        dom = FailureDomain.AUTH_IAM_CONNECTIVITY.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.34,
                            item.evidence_id,
                            f"Cloud audit event confirms IAM policy/role modification ({item.evidence_id}).",
                            support=True,
                        )
                        _add_delta(FailureDomain.FALSE_ALARM_TRANSIENT.value, -0.25, item.evidence_id, "", support=False)

                for diff in config_diffs:
                    diff_blob = json.dumps(diff, default=str).lower()
                    if any(k in diff_blob for k in ("iam", "role", "serviceaccount")):
                        dom = FailureDomain.AUTH_IAM_CONNECTIVITY.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(dom, 0.24, item.evidence_id, "", support=True)
                    else:
                        dom = FailureDomain.INFRA_CONFIG_DRIFT.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.22,
                            item.evidence_id,
                            f"Cloud configuration drift detected ({item.evidence_id}).",
                            support=True,
                        )

                for health in service_health:
                    status = str(health.get("status", "")).lower()
                    if status in {"degraded", "outage", "incident", "disrupted"}:
                        dom = FailureDomain.GCP_SERVICE_DEGRADATION.value
                        self._ensure_hypothesis_for_domain(hypotheses, dom, signal.service, step_num)
                        _add_delta(
                            dom,
                            0.30,
                            item.evidence_id,
                            f"Cloud service health reports '{status}' ({item.evidence_id}).",
                            support=True,
                        )

                if not audit_events and not config_diffs and not any(
                    str(h.get("status", "")).lower() in {"degraded", "outage"} for h in service_health
                ):
                    _add_delta(
                        FailureDomain.AUTH_IAM_CONNECTIVITY.value,
                        -0.10,
                        item.evidence_id,
                        "",
                        support=False,
                    )

                for res in sd.get("resources") or []:
                    for dep in res.get("downstream_consumers") or []:
                        dependencies.append(
                            DependencyEdge(
                                upstream=str(res.get("name", signal.service)),
                                downstream=str(dep),
                                relationship="cloud_resource_dependency",
                                evidence_ids=[item.evidence_id],
                            )
                        )

            elif item.tool_name == "incident_history_tool":
                incidents = sd.get("incidents") or []
                for inc in incidents:
                    dom_str = normalize_failure_domain(str(inc.get("failure_domain", "")))
                    res_type = str(inc.get("resolution_type", "")).lower()
                    if res_type == "false_alarm" or dom_str == FailureDomain.FALSE_ALARM_TRANSIENT.value:
                        _add_delta(
                            FailureDomain.FALSE_ALARM_TRANSIENT.value,
                            0.14,
                            item.evidence_id,
                            f"Matches historical false-alarm pattern {inc.get('incident_id')} ({item.evidence_id}).",
                            support=True,
                        )
                    elif dom_str and dom_str != FailureDomain.UNKNOWN.value:
                        self._ensure_hypothesis_for_domain(hypotheses, dom_str, signal.service, step_num)
                        _add_delta(
                            dom_str,
                            0.10,
                            item.evidence_id,
                            f"Corroborated by historical incident {inc.get('incident_id')} ({item.evidence_id}).",
                            support=True,
                        )

            if "conflicting" in content_lower or "telemetry gap" in content_lower:
                conflict_detected = True

        for h in hypotheses:
            delta = domain_deltas.get(h.failure_domain, 0.0)
            sup = domain_supporting_evs.get(h.failure_domain, [])
            ref = domain_refuting_evs.get(h.failure_domain, [])
            if delta == 0.0 and not sup and not ref:
                continue

            prev = h.confidence
            new_conf = _clamp(prev + delta)
            h.confidence = new_conf
            h.last_updated_step = step_num
            for eid in sup:
                if eid not in h.supporting_evidence_ids:
                    h.supporting_evidence_ids.append(eid)
            for eid in ref:
                if eid not in h.refuting_evidence_ids:
                    h.refuting_evidence_ids.append(eid)

            if new_conf >= 0.75:
                h.status = HypothesisStatus.SUPPORTED
            elif new_conf <= 0.25:
                h.status = HypothesisStatus.REFUTED
            else:
                h.status = HypothesisStatus.INVESTIGATING

            reason = " ".join(domain_reasons.get(h.failure_domain, [])) or (
                f"Updated confidence {prev:.2f} -> {new_conf:.2f} from step {step_num} evidence."
            )
            h.reasoning_notes.append(reason)
            updates.append(
                HypothesisUpdateRecord(
                    hypothesis_id=h.hypothesis_id,
                    previous_confidence=prev,
                    new_confidence=new_conf,
                    new_status=h.status,
                    reason=reason,
                    cited_evidence_ids=sorted(set(sup + ref)),
                )
            )

        return updates, timeline, dependencies, missing_sources, conflict_detected

    @staticmethod
    def _ensure_hypothesis_for_domain(
        hypotheses: list[Hypothesis],
        domain: str,
        service: str,
        step_num: int,
    ) -> None:
        if any(h.failure_domain == domain for h in hypotheses):
            return
        next_num = len(hypotheses) + 1
        hypotheses.append(
            Hypothesis(
                hypothesis_id=f"H-{next_num:02d}",
                statement=_domain_hypothesis_statement(domain, service),
                failure_domain=domain,
                confidence=0.35,
                status=HypothesisStatus.INVESTIGATING,
                reasoning_notes=[
                    f"Dynamically spawned at step {step_num} from newly observed telemetry."
                ],
                last_updated_step=step_num,
            )
        )

    @staticmethod
    def _deduplicate_and_sort_timeline(events: list[TimelineEvent]) -> list[TimelineEvent]:
        seen: set[tuple[str, str, str]] = set()
        unique: list[TimelineEvent] = []
        for ev in events:
            key = (ev.timestamp, ev.source, ev.summary)
            if key not in seen:
                seen.add(key)
                unique.append(ev)
        unique.sort(key=lambda e: e.timestamp)
        return unique

    @staticmethod
    def _deduplicate_dependencies(edges: list[DependencyEdge]) -> list[DependencyEdge]:
        seen: set[tuple[str, str, str]] = set()
        unique: list[DependencyEdge] = []
        for edge in edges:
            key = (edge.upstream, edge.downstream, edge.relationship)
            if key not in seen:
                seen.add(key)
                unique.append(edge)
        return unique
