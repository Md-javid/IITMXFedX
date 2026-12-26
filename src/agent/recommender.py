"""Stage 4: Recommend. Builds an advisory plan. Nothing in this module can carry one out."""

from __future__ import annotations

import textwrap
from typing import Any

from pydantic import ValidationError

from src.agent.analysis import analyse_incident
from src.agent.llm_client import LLMClient
from src.agent.prompts import RECOMMEND_PROMPT
from src.config import InvestigationConfig
from src.remediation import PolicyLinter, build_plan
from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import RiskLevel
from src.schemas.evidence import EvidenceStore
from src.schemas.hypothesis import InvestigationResult
from src.schemas.remediation import RemediationPlan, ValidationCheck
from src.schemas.signal import AbnormalSignal
from src.security.injection_guard import PromptInjectionGuard

_MODEL_NOTE = "Suggested by the language model."


class RemediationRecommender:
    """The planner writes the plan from observed values. A language model, when configured, can add to it."""

    def __init__(self, llm_client: LLMClient, injection_guard: PromptInjectionGuard, config: InvestigationConfig | None = None) -> None:
        self.llm_client = llm_client
        self.injection_guard = injection_guard
        self.config = config or InvestigationConfig()
        self.linter = PolicyLinter()
        self.llm_client.register_local_handler("stage_4_recommend", self._plan)

    def _plan(self, context: dict[str, Any]) -> dict[str, Any]:
        analysis = analyse_incident(context["signal"], context["evidence_store"], self.config)
        return build_plan(context["signal"], context["diagnosis"], analysis, context["evidence_store"])

    def recommend(
        self, signal: AbnormalSignal, diagnosis: DiagnosisResult, investigation: InvestigationResult, evidence_store: EvidenceStore, *, reviewer_feedback: str | None = None,
    ) -> RemediationPlan:
        """Return a plan that has passed the safety policy and cites only retrieved evidence."""
        context = {"signal": signal, "diagnosis": diagnosis, "evidence_store": evidence_store}
        plan = self._plan(context)
        response = self.llm_client.generate_json(
            stage="stage_4_recommend", system_prompt=RECOMMEND_PROMPT.system_prompt,
            user_prompt=self._prompt(diagnosis, investigation, evidence_store, plan, reviewer_feedback) if self.llm_client.uses_model else "", local_context=context,
        )
        if response.source == "model":
            self._merge_model_suggestions(plan, dict(response.parsed_json), evidence_store)

        plan["policy_findings"] = [*(plan.get("policy_findings") or []), *self.linter.enforce(plan)]
        for finding in plan["policy_findings"]:
            if finding["action_taken"] == "Command withheld":
                self._record(evidence_store, f"Withheld a proposed command ({finding['location']}): {finding['rule']}.", [finding["rule"]], RiskLevel(finding["severity"]))
        valid = evidence_store.all_ids()
        plan["evidence_ids"] = [e for e in plan.get("evidence_ids") or [] if e in valid] or [e for e in diagnosis.root_cause_evidence_ids if e in valid]
        for step in plan["steps"]:
            step["evidence_ids"] = [e for e in step.get("evidence_ids") or [] if e in valid]
        return RemediationPlan.model_validate(plan)

    def _prompt(self, diagnosis: DiagnosisResult, investigation: InvestigationResult, store: EvidenceStore, plan: dict[str, Any], feedback: str | None) -> str:
        wrap = self.injection_guard.wrap_untrusted
        brief = diagnosis.model_dump(mode="json", include={"primary_root_cause", "failure_domain", "severity", "confidence_score", "analysis_status", "root_cause_change", "missing_evidence"})
        draft = {k: plan[k] for k in ("summary", "strategy", "steps", "risk_assessment", "validation_checks", "rollback_plan")}
        return RECOMMEND_PROMPT.user_template.format(
            diagnosis_json=wrap(brief, "DIAGNOSIS"), plan_json=wrap(draft, "DRAFT_PLAN"),
            dependencies_json=wrap([d.model_dump(mode="json") for d in investigation.dependencies], "DEPENDENCIES"), reviewer_feedback=wrap(feedback or "None", "REVIEWER_FEEDBACK"),
            wrapped_evidence="\n\n".join(e.wrapped_for_llm[:5000] for e in store.all_items() if e.evidence_id in diagnosis.root_cause_evidence_ids) or "(No evidence available)",
        )

    def _merge_model_suggestions(self, plan: dict[str, Any], raw: dict[str, Any], store: EvidenceStore) -> None:
        """Add a model's risks, checks and prevention ideas. It cannot replace the fix or add a production change."""
        safe, violations = self.injection_guard.enforce_output_policy(raw)
        for violation in violations:
            self._record(store, violation, ["OUTPUT_POLICY_GUARD"], RiskLevel.CRITICAL)

        def texts(value: Any, limit: int = 3) -> list[str]:
            items = [textwrap.shorten(v, 400, placeholder=" …") for v in value if isinstance(v, str) and v.strip()] if isinstance(value, list) else []
            return [f"{v if v.endswith('…') else v.rstrip('.') + '.'} ({_MODEL_NOTE.rstrip('.')})" for v in items[:limit]]

        risk = safe.get("risk_assessment") if isinstance(safe.get("risk_assessment"), dict) else {}
        plan["risk_assessment"]["risk_factors"] += texts(safe.get("additional_risks") or risk.get("risk_factors"))
        plan["risk_assessment"]["mitigations"] += texts(safe.get("additional_mitigations") or risk.get("mitigations"))
        existing = {c["check_name"].lower() for c in plan["validation_checks"]}
        for raw_check in (safe.get("additional_checks") or safe.get("validation_checks") or [])[:3]:
            if not isinstance(raw_check, dict):
                continue
            try:
                check = ValidationCheck.model_validate({k: v for k, v in raw_check.items() if k in ValidationCheck.model_fields}).model_dump(mode="json")
            except ValidationError:
                continue
            blocked = [r for r in self.linter.check(check["verification_query_or_command"]) if r.block]
            if check["check_name"].lower() not in existing and not blocked:
                plan["validation_checks"].append({**check, "method": f"{check['method']} ({_MODEL_NOTE.rstrip('.')})"})
            for rule in blocked:
                plan.setdefault("policy_findings", []).append({"rule": rule.id, "severity": rule.severity.value, "location": f"model check: {check['check_name'][:60]}", "detail": rule.detail, "action_taken": "Command withheld"})
        plan["residual_unknowns"] += texts(safe.get("objections"), 2)

    @staticmethod
    def _record(store: EvidenceStore, description: str, patterns: list[str], severity: RiskLevel) -> None:
        store.record_security_event(event_type="OUTPUT_POLICY_VIOLATION_BLOCKED", severity=severity, tool_name="remediation_recommender", description=description, matched_patterns=patterns)
