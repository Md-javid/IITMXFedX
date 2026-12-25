"""Stage 2: Investigate — Dynamic Hypothesis-Driven Read-Only Investigation Loop."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import Any

from src.agent.analysis import analyse_incident
from src.agent.llm_client import LLMClient
from src.agent.prompts import INVESTIGATE_PROMPT
from src.causal import CausalAnalysis, Candidate
from src.causal.describe import describe_change, lower_first
from src.config import InvestigationConfig
from src.facts.timeutil import humanize, iso
from src.schemas.enums import FailureDomain, HypothesisStatus, normalize_failure_domain
from src.schemas.evidence import EvidenceStore
from src.schemas.hypothesis import (
    DependencyEdge,
    Hypothesis,
    HypothesisUpdateRecord,
    InvestigationResult,
    InvestigationStepTrace,
    TimelineEvent,
)
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyViolationError
from src.tools.registry import ReadOnlyToolRegistry, ToolBudgetExceededError


def _clamp(val: float, low: float = 0.02, high: float = 0.98) -> float:
    return round(max(low, min(high, val)), 3)


def _number(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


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
        self.guard = PromptInjectionGuard()
        self.llm_client.register_local_handler("stage_2_investigate", self._analytical_plan_step)

    def investigate(
        self,
        signal: AbnormalSignal,
        detection: DetectionResult,
        evidence_store: EvidenceStore,
        *,
        reviewer_feedback: str | None = None,
    ) -> InvestigationResult:
        """Query one source at a time until a cause is established or nothing useful is left to check."""
        hypotheses = self._initialize_hypotheses(signal, detection)
        steps: list[InvestigationStepTrace] = []
        tools_invoked: list[str] = []
        queried: set[tuple[str, str]] = set()
        converged = False
        stop_reason = "max_steps_reached"
        analysis = analyse_incident(signal, evidence_store, self.config)

        for step_num in range(1, self.config.max_steps + 1):
            step_start = time.perf_counter()
            context = {
                "step_number": step_num, "signal": signal, "detection": detection, "hypotheses": hypotheses, "queried": queried,
                "available_tools": self.registry.list_names(), "analysis": analysis, "reviewer_feedback": reviewer_feedback,
            }
            plan = self._next_plan(context, signal, hypotheses, evidence_store, reviewer_feedback, step_num)
            llm_updates = self._apply_llm_hypothesis_guidance(plan=plan, hypotheses=hypotheses, evidence_store=evidence_store, step_num=step_num)
            thought = str(plan.get("thought") or "Checking the next most useful source.")
            engine_plan = self._analytical_plan_step(context)

            if str(plan.get("action", "STOP")).upper() == "STOP":
                if engine_plan["action"] == "STOP" or not self._stopping_too_early(analysis, queried):
                    stop_reason = str(plan.get("stop_reason") or engine_plan.get("stop_reason") or "all_read_only_sources_inspected")
                    converged = stop_reason.startswith("converged")
                    break
                plan = engine_plan
                thought = f"The model proposed stopping before checking what changed. Continuing: {engine_plan['thought']}"

            tool_name = str(plan.get("tool_name") or "")
            tool_params = plan.get("tool_params") if isinstance(plan.get("tool_params"), dict) else {}
            call_key = (tool_name, str(tool_params.get("service") or ""))
            if tool_name not in self.registry.list_names() or call_key in queried:
                if engine_plan["action"] == "STOP":
                    stop_reason = str(engine_plan["stop_reason"])
                    converged = stop_reason.startswith("converged")
                    break
                tool_name, tool_params, thought = engine_plan["tool_name"], engine_plan["tool_params"], engine_plan["thought"]
                call_key = (tool_name, str(tool_params.get("service") or ""))

            queried.add(call_key)
            failure = ""
            try:
                new_items = self.registry.invoke(tool_name, tool_params, evidence_store=evidence_store)
            except ToolBudgetExceededError:
                stop_reason = "tool_budget_exhausted"
                break
            except ReadOnlyViolationError as exc:
                # The guard has already recorded the event. Blocking one query must not end the investigation.
                new_items, failure = [], f"Blocked by the read-only guard: {str(exc)[:200]}"
            tools_invoked.append(tool_name)

            analysis = analyse_incident(signal, evidence_store, self.config)
            updates = llm_updates + self._refresh_hypotheses(hypotheses, analysis, signal, step_num)
            follow_up = self._analytical_plan_step({**context, "analysis": analysis, "queried": queried})
            decision = "CONTINUE_INVESTIGATION" if follow_up["action"] == "CALL_TOOL" else (
                "CONVERGED_STOP" if str(follow_up["stop_reason"]).startswith("converged") else "ALL_SOURCES_INSPECTED_STOP"
            )
            steps.append(
                InvestigationStepTrace(
                    step_number=step_num, thought=thought, selected_tool=tool_name, tool_params=tool_params,
                    evidence_ids_collected=[item.evidence_id for item in new_items],
                    masked_snippet=(failure or " | ".join(f"{item.evidence_id}: {item.summary}" for item in new_items))[:480],
                    hypothesis_updates=updates, decision=decision, latency_ms=round((time.perf_counter() - step_start) * 1000.0, 2),
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
            if decision.endswith("_STOP"):
                stop_reason, converged = str(follow_up["stop_reason"]), decision == "CONVERGED_STOP"
                break

        for hypothesis in hypotheses:
            if hypothesis.status in {HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING}:
                hypothesis.status = HypothesisStatus.INCONCLUSIVE
        return InvestigationResult(
            hypotheses=hypotheses, timeline=build_timeline(analysis, signal), dependencies=build_dependencies(analysis),
            steps=steps, converged=converged, stop_reason=stop_reason, tools_invoked=tools_invoked,
            missing_sources=[f"{name} ({self.registry.get(name).source_system})" for name in analysis.facts.unavailable if name in self.registry.list_names()],
            conflicting_signals_detected=bool(analysis.contradictions),
        )

    def _next_plan(
        self, context: dict[str, Any], signal: AbnormalSignal, hypotheses: list[Hypothesis], evidence_store: EvidenceStore,
        reviewer_feedback: str | None, step_num: int,
    ) -> dict[str, Any]:
        """Ask the configured reasoner for the next check. Everything that came from outside is fenced as data."""
        evidence = [
            {"evidence_id": e.evidence_id, "tool": e.tool_name, "summary": e.summary, "snippet": e.content[:600]} for e in evidence_store.all_items()
        ]
        prompt = INVESTIGATE_PROMPT.user_template.format(
            step_number=step_num, max_steps=self.config.max_steps,
            signal_summary=self.guard.wrap_untrusted(f"{signal.signal_id} | {signal.service} | {signal.title}: {signal.description}", "SIGNAL"),
            reviewer_feedback=self.guard.wrap_untrusted(reviewer_feedback or "None", "REVIEWER_FEEDBACK"),
            hypotheses_json=self.guard.wrap_untrusted([h.model_dump(mode="json", exclude={"reasoning_notes"}) for h in hypotheses], "HYPOTHESES"),
            tools_json=json.dumps(self.registry.tool_catalog(), indent=1),
            already_called=json.dumps(sorted(f"{t}(service={s})" if s else t for t, s in context["queried"])),
            evidence_json=self.guard.wrap_untrusted(evidence, "EVIDENCE_SUMMARIES"),
        )
        return dict(
            self.llm_client.generate_json(
                stage="stage_2_investigate", system_prompt=INVESTIGATE_PROMPT.system_prompt, user_prompt=prompt, local_context=context,
            ).parsed_json
        )

    @staticmethod
    def _stopping_too_early(analysis: CausalAnalysis, queried: set[tuple[str, str]]) -> bool:
        """A cause may not be declared before the error, its onset and the recent changes have been looked at."""
        names = {tool for tool, _ in queried}
        return not {"logs_tool", "metrics_tool", "repo_git_tool", "cloud_config_tool"} <= names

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
                    confidence=min(0.5, _clamp(_number(raw_new.get("confidence"), 0.40))),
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
            new_conf = _clamp(_number(upd.get("new_confidence"), prev))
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
        """Choose the check that would settle the most: what failed, when, then what changed."""
        signal: AbnormalSignal = context["signal"]
        analysis: CausalAnalysis = context["analysis"]
        queried: set[tuple[str, str]] = context["queried"]
        available: list[str] = context["available_tools"]
        feedback = (context.get("reviewer_feedback") or "").lower()
        done = {tool for tool, _ in queried}

        def call(tool: str, thought: str, **params: Any) -> dict[str, Any]:
            return {"action": "CALL_TOOL", "thought": thought, "tool_name": tool, "tool_params": params, "stop_reason": ""}

        def stop(reason: str, thought: str) -> dict[str, Any]:
            return {"action": "STOP", "thought": thought, "tool_name": "", "tool_params": {}, "stop_reason": reason}

        requested = [
            tool for words, tool in (
                (("schema", "contract"), "schema_registry_tool"), (("iam", "cloud", "gcp", "permission", "audit", "infra"), "cloud_config_tool"),
                (("git", "commit", "sql", "code", "deploy"), "repo_git_tool"), (("history", "past", "previous"), "incident_history_tool"),
                (("metric", "latency"), "metrics_tool"), (("log", "trace"), "logs_tool"),
            ) if any(re.search(rf"\b{word}", feedback) for word in words)
        ]
        if "logs_tool" in available and "logs_tool" not in done:
            return call("logs_tool", f"What is failing? Reading the errors logged by '{signal.service}'.", service=signal.service, limit=50)
        if "metrics_tool" in available and "metrics_tool" not in done:
            return call("metrics_tool", "When did it start, and is it still happening? Reading metrics to fix the onset time.", service=signal.service)
        for upstream in analysis.next_services:
            if "logs_tool" in available and ("logs_tool", upstream) not in queried:
                return call("logs_tool", f"The errors point to '{upstream}', which is also failing. Following the failure upstream.", service=upstream, limit=50)

        history_terms = f"{signal.service} {signal.title} {' '.join((analysis.symptom.sample if analysis.symptom else '').split())[:300]}"
        mechanism = analysis.mechanism
        effects = set(mechanism.explained_by) if mechanism else set()
        title = lower_first(mechanism.title) if mechanism else "this failure"
        order: list[str] = []
        if effects & {"field_removed", "field_renamed", "field_type_changed", "field_required"}:
            order.append("schema_registry_tool")
        cloud_first = bool(effects & {"permission_removed", "credential_changed", "network_rule_changed", "identity_changed"}) or not mechanism or "gcp" in mechanism.domain
        order += ["cloud_config_tool", "repo_git_tool"] if cloud_first else ["repo_git_tool", "cloud_config_tool"]
        reasons = {
            "schema_registry_tool": f"A data-contract change can cause {title}. Comparing schema versions.",
            "cloud_config_tool": f"What changed in the platform? Checking IAM, audit log, configuration and service health for causes of {title}.",
            "repo_git_tool": f"What changed in the code? Checking recent commits for causes of {title}.",
            "incident_history_tool": "Has this happened before? Past incidents inform the reviewer but are not treated as proof.",
        }
        if analysis.status == "false_alarm":
            order = ["incident_history_tool"]
        order = [t for t in requested if t in reasons] + order
        for tool in order:
            if tool in available and tool not in done:
                thought = "The reviewer asked for this check. " + reasons[tool] if tool in requested else reasons[tool]
                if tool == "repo_git_tool":
                    return call(tool, thought, action="inspect")
                if tool == "cloud_config_tool":
                    return call(tool, thought, resource=signal.service, include_audit_logs=True)
                if tool == "incident_history_tool":
                    return call(tool, thought, terms=history_terms, limit=5)
                return call(tool, thought)
        if analysis.status == "false_alarm" or (analysis.status == "determined" and analysis.confidence >= 0.6):
            lead = analysis.leading.description if analysis.leading else "The alert recovered on its own"
            return stop("converged_cause_established", f"{lead}. The remaining sources could not change this conclusion.")
        for tool in ("schema_registry_tool", "incident_history_tool"):
            if tool in available and tool not in done:
                params = {"terms": history_terms, "limit": 5} if tool == "incident_history_tool" else {}
                return call(tool, "No cause is established yet. " + reasons[tool], **params)
        return stop("all_read_only_sources_inspected", "Every available source has been checked.")

    def _refresh_hypotheses(
        self, hypotheses: list[Hypothesis], analysis: CausalAnalysis, signal: AbnormalSignal, step_num: int
    ) -> list[HypothesisUpdateRecord]:
        """Re-score every hypothesis from the current analysis and record what moved, and why."""
        best: dict[str, Candidate] = {}
        refuted: dict[str, Candidate] = {}
        for candidate in analysis.candidates:
            table = refuted if candidate.verdict == "refuted" else best
            if candidate.domain not in table or candidate.score > table[candidate.domain].score:
                if candidate.verdict not in {"unrelated", "not_applicable"} or candidate.verdict == "refuted":
                    table[candidate.domain] = candidate
        for domain, candidate in best.items():
            if candidate.score >= 0.45:
                self._ensure_hypothesis_for_domain(hypotheses, domain, signal.service, step_num)

        updates: list[HypothesisUpdateRecord] = []
        symptom_ids = [analysis.symptom.evidence_id] if analysis.symptom else []
        for hypothesis in hypotheses:
            domain = hypothesis.failure_domain
            candidate, against = best.get(domain), refuted.get(domain)
            supporting: list[str] = []
            refuting: list[str] = []
            unsupported = False
            if domain == FailureDomain.FALSE_ALARM_TRANSIENT.value:
                if analysis.status == "false_alarm":
                    confidence, reason, supporting = analysis.confidence, " ".join(analysis.rationale), [m.evidence_id for m in analysis.metrics]
                elif symptom_ids or any(m.sustained for m in analysis.metrics):
                    confidence, reason = 0.05, "Errors or a sustained metric breach show a real, continuing failure."
                    refuting = symptom_ids + [m.evidence_id for m in analysis.metrics if m.sustained]
                else:
                    confidence, reason = hypothesis.confidence, ""
            elif analysis.status == "false_alarm":
                confidence, reason, refuting = 0.05, "The alert recovered without errors, so there is no failure to explain.", [m.evidence_id for m in analysis.metrics]
            elif candidate:
                leading = candidate is analysis.leading
                confidence = analysis.confidence if leading else min(candidate.score, 0.6)
                reason = f"{candidate.description}. {' '.join(candidate.reasons)}"
                supporting = [*candidate.evidence_ids, *symptom_ids]
                if candidate.score >= 0.45 and candidate.kind != "symptom":
                    hypothesis.statement = candidate.description
            elif against:
                confidence, reason, refuting = 0.08, f"{against.description}. {against.reasons[0]}", list(against.evidence_ids)
            elif len(analysis.facts.healthy_sources) >= 3:
                confidence, reason, unsupported = min(hypothesis.confidence, 0.12), "No retrieved change or error supports this explanation.", True
            else:
                continue
            confidence = _clamp(confidence)
            # Absence of support is not disproof, so only contrary evidence marks a hypothesis as refuted.
            status = (
                HypothesisStatus.INCONCLUSIVE if unsupported else
                HypothesisStatus.SUPPORTED if confidence >= 0.72 else HypothesisStatus.REFUTED if confidence <= 0.15 else HypothesisStatus.INVESTIGATING
            )
            hypothesis.supporting_evidence_ids = list(dict.fromkeys(supporting)) or hypothesis.supporting_evidence_ids
            hypothesis.refuting_evidence_ids = list(dict.fromkeys([*hypothesis.refuting_evidence_ids, *refuting]))
            if confidence == hypothesis.confidence and status == hypothesis.status:
                continue
            previous, hypothesis.confidence, hypothesis.status, hypothesis.last_updated_step = hypothesis.confidence, confidence, status, step_num
            hypothesis.reasoning_notes.append(reason)
            updates.append(
                HypothesisUpdateRecord(
                    hypothesis_id=hypothesis.hypothesis_id, previous_confidence=previous, new_confidence=confidence, new_status=status,
                    reason=reason[:600], cited_evidence_ids=list(dict.fromkeys([*supporting, *refuting])),
                )
            )
        hypotheses.sort(key=lambda h: h.confidence, reverse=True)
        return updates

    @staticmethod
    def _ensure_hypothesis_for_domain(hypotheses: list[Hypothesis], domain: str, service: str, step_num: int) -> None:
        if any(h.failure_domain == domain for h in hypotheses):
            return
        hypotheses.append(
            Hypothesis(
                hypothesis_id=f"H-{len(hypotheses) + 1:02d}", statement=_domain_hypothesis_statement(domain, service), failure_domain=domain,
                confidence=0.35, status=HypothesisStatus.INVESTIGATING,
                reasoning_notes=[f"Raised at step {step_num} by newly retrieved evidence."], last_updated_step=step_num,
            )
        )


def build_timeline(analysis: CausalAnalysis, signal: AbnormalSignal, limit: int = 40) -> list[TimelineEvent]:
    """Order everything with a known time, keeping undated records out rather than guessing."""
    dated: list[tuple[Any, TimelineEvent]] = []

    def add(when: Any, source: str, kind: str, summary: str, evidence_id: str) -> None:
        if when is not None and evidence_id:
            dated.append((when, TimelineEvent(timestamp=iso(when) or "", source=source, event_type=kind, summary=summary[:300], evidence_ids=[evidence_id])))

    kinds = {"commit": "CODE_COMMIT", "schema": "SCHEMA_CHANGE", "audit": "ADMIN_ACTION", "config": "CONFIG_CHANGE", "flag": "FEATURE_FLAG", "deployment": "DEPLOYMENT"}
    for change in analysis.facts.changes:
        add(change.when, f"{change.source}:{change.ref}", kinds.get(change.source, "CHANGE"), describe_change(change, change.effects[0] if change.effects else None), change.evidence_id)
    for condition in analysis.facts.conditions:
        add(condition.since, f"cloud:{condition.component}", condition.kind.upper(), condition.detail, condition.evidence_id)
    for symptom in analysis.facts.symptoms:
        repeat = f" (seen {symptom.count} times" + (f" over {humanize(symptom.last - symptom.first)})" if symptom.first and symptom.last and symptom.last > symptom.first else ")") if symptom.count > 1 else ""
        add(symptom.first, f"logs:{symptom.service or signal.service}", symptom.level, f"{symptom.sample[:240]}{repeat}", symptom.evidence_id)
    for metric in analysis.facts.metrics:
        if metric.onset:
            state = "and has not recovered" if metric.sustained else "and later recovered"
            limit_text = f" (threshold {metric.threshold:g})" if metric.threshold is not None else ""
            add(metric.onset, f"metrics:{metric.service or signal.service}", "METRIC_BREACH", f"{metric.name} moved from {metric.baseline:g} to {metric.peak:g}{limit_text} {state}.", metric.evidence_id)
    dated.sort(key=lambda pair: pair[0])
    return [event for _, event in dated[-limit:]]


def build_dependencies(analysis: CausalAnalysis) -> list[DependencyEdge]:
    edges: dict[tuple[str, str], DependencyEdge] = {}
    for fact in analysis.facts.dependencies:
        if fact.upstream and fact.downstream:
            edges.setdefault((fact.upstream, fact.downstream), DependencyEdge(upstream=fact.upstream, downstream=fact.downstream, relationship="calls_or_consumes", evidence_ids=[fact.evidence_id]))
    for change in analysis.facts.changes:
        for consumer in change.consumers:
            edges.setdefault((change.component, consumer), DependencyEdge(upstream=change.component, downstream=consumer, relationship="schema_contract", evidence_ids=[change.evidence_id]))
    return list(edges.values())
