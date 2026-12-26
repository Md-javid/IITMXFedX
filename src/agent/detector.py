"""Stage 1: Observe & Detect — Signal triage, domain classification, and severity grading."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import ValidationError

from src.agent.llm_client import LLMClient
from src.agent.prompts import DETECT_PROMPT
from src.knowledge import load_catalog
from src.schemas.enums import FailureDomain, RiskLevel, Severity, SignalClassification
from src.schemas.evidence import EvidenceStore
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.security.injection_guard import PromptInjectionGuard
from src.security.redactor import SecretPIIRedactor

DOMAIN_FIRST_CHECKS: dict[str, list[str]] = {
    FailureDomain.SCHEMA_DATA_CONTRACT.value: ["logs_tool", "schema_registry_tool", "repo_git_tool", "metrics_tool"],
    FailureDomain.SQL_TRANSFORMATION_ERROR.value: ["logs_tool", "repo_git_tool", "metrics_tool", "schema_registry_tool"],
    FailureDomain.AUTH_IAM_CONNECTIVITY.value: ["logs_tool", "cloud_config_tool", "metrics_tool", "incident_history_tool"],
    FailureDomain.GCP_SERVICE_DEGRADATION.value: ["cloud_config_tool", "logs_tool", "metrics_tool", "incident_history_tool"],
    FailureDomain.DATA_PIPELINE_FAILURE.value: ["logs_tool", "metrics_tool", "repo_git_tool", "schema_registry_tool"],
    FailureDomain.INFRA_CONFIG_DRIFT.value: ["cloud_config_tool", "repo_git_tool", "logs_tool", "metrics_tool"],
    FailureDomain.API_RATE_LIMIT_UPSTREAM.value: ["metrics_tool", "logs_tool", "cloud_config_tool", "incident_history_tool"],
    FailureDomain.DATA_QUALITY_SOURCE.value: ["logs_tool", "metrics_tool", "schema_registry_tool", "incident_history_tool"],
    FailureDomain.APP_FRAMEWORK_DEFECT.value: ["logs_tool", "repo_git_tool", "metrics_tool", "incident_history_tool"],
    FailureDomain.FALSE_ALARM_TRANSIENT.value: ["metrics_tool", "logs_tool", "incident_history_tool", "cloud_config_tool"],
    FailureDomain.UNKNOWN.value: ["logs_tool", "metrics_tool", "cloud_config_tool", "repo_git_tool"],
}


def score_failure_domains(text: str) -> list[tuple[str, float]]:
    """Rank failure classes by how strongly the text matches known failure mechanisms."""
    return load_catalog().domain_scores(text)


_FAILURE_WORD_RE = re.compile(
    r"(?i)\b(?:fail(?:ed|ing|s|ure|ures)?|error(?:s|ed)?|exception|crash\w*|down|outage|denied|refused|rejected|expired|unavailable|"
    r"timed out|timeout|aborted|stuck|unreachable|broken|5\d\d|40[0-9]|429)\b"
)
_TRANSIENT_WORD_RE = re.compile(r"(?i)\b(?:transient|flapping|synthetic|canary|brief|momentary|blip|spike)\b")


def _as_float(value: Any) -> float | None:
    try:
        return None if value is None or isinstance(value, bool) else float(str(value).rstrip("%"))
    except (TypeError, ValueError):
        return None


class IncidentDetector:
    """Stage 1 component: scrubs & sanitizes incoming signal/ticket text and classifies it."""

    def __init__(
        self,
        llm_client: LLMClient,
        redactor: SecretPIIRedactor,
        injection_guard: PromptInjectionGuard | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.redactor = redactor
        self.injection_guard = injection_guard or PromptInjectionGuard()
        self.llm_client.register_local_handler("stage_1_detect", self._analytical_detect)

    def detect(
        self,
        signal: AbnormalSignal,
        *,
        evidence_store: EvidenceStore | None = None,
        reviewer_feedback: str | None = None,
    ) -> tuple[AbnormalSignal, DetectionResult]:
        """Redact PII/secrets AND neutralize prompt injections in incoming alerts/tickets before Stage 1."""
        raw_dict = signal.model_dump(mode="json")

        # 1. Secret & PII Redaction on incoming alert/ticket payload
        redacted_dict, red_count, red_cats = self.redactor.redact_structure(raw_dict)
        if red_count > 0 and evidence_store is not None:
            evidence_store.record_security_event(
                event_type="REDACTION_APPLIED",
                severity=RiskLevel.MEDIUM,
                tool_name="signal_ingestion_guard",
                description=(
                    f"Masked {red_count} sensitive token(s) in incoming alert/ticket payload "
                    f"across {sorted(red_cats.keys())} before Stage 1 LLM ingestion."
                ),
                matched_patterns=sorted(red_cats.keys()),
            )

        # 2. Prompt Injection Defense on incoming alert/ticket text (Data != Instructions)
        serialized_signal = json.dumps(redacted_dict, indent=2, default=str)
        inj_res = self.injection_guard.sanitize_and_wrap(
            serialized_signal,
            evidence_id="SIGNAL-INPUT",
            source_system=str(redacted_dict.get("source", "alert_ingress")),
            artifact_type="incoming_signal_or_ticket",
        )
        if inj_res.injection_detected:
            redacted_dict = _neutralize_signal_dict(redacted_dict, self.injection_guard)
            if evidence_store is not None:
                evidence_store.record_security_event(
                    event_type="PROMPT_INJECTION_DETECTED",
                    severity=RiskLevel.HIGH,
                    tool_name="signal_ingestion_guard",
                    description=(
                        f"Detected and neutralized prompt injection patterns "
                        f"{inj_res.matched_patterns} inside incoming alert/ticket payload."
                    ),
                    matched_patterns=inj_res.matched_patterns,
                )

        clean_signal = AbnormalSignal.model_validate(redacted_dict)

        user_prompt = DETECT_PROMPT.user_template.format(
            wrapped_signal=inj_res.wrapped_text,
            taxonomy_values=", ".join(d.value for d in FailureDomain),
            reviewer_feedback=reviewer_feedback or "None",
        )
        response = self.llm_client.generate_json(
            stage="stage_1_detect",
            system_prompt=DETECT_PROMPT.system_prompt,
            user_prompt=user_prompt,
            local_context={"signal": clean_signal, "reviewer_feedback": reviewer_feedback},
            expected_schema=DetectionResult,
            known_fields={"signal_id": clean_signal.signal_id},
        )
        parsed = {k: v for k, v in dict(response.parsed_json).items() if k in DetectionResult.model_fields}
        parsed["signal_id"] = clean_signal.signal_id
        try:
            result = DetectionResult.model_validate(parsed)
        except ValidationError as exc:
            # A model answer that breaks the contract is replaced, never patched into shape.
            self.llm_client.fallbacks.append({"stage": "stage_1_detect", "provider": self.llm_client.config.provider, "error": f"invalid output: {exc.error_count()} schema error(s)"})
            result = DetectionResult.model_validate(self._analytical_detect({"signal": clean_signal}))
        return clean_signal, result

    @staticmethod
    def _analytical_detect(context: dict[str, Any]) -> dict[str, Any]:
        signal: AbnormalSignal = context["signal"]
        blob = " ".join(
            [
                signal.title,
                signal.description,
                signal.alert_type,
                signal.service,
                json.dumps(signal.metrics_snapshot, default=str),
                json.dumps(signal.tags, default=str),
            ]
        )
        domain_scores = score_failure_domains(blob)

        metrics = signal.metrics_snapshot or {}
        auto_resolved = bool(
            metrics.get("auto_resolved")
            or metrics.get("recovered")
            or str(signal.tags.get("state", "")).lower() in {"resolved", "ok", "recovered"}
        )
        duration_sec = _as_float(metrics.get("duration_seconds"))
        error_rate = _as_float(metrics.get("error_rate"))
        current_val = _as_float(metrics.get("current_value"))
        threshold = _as_float(metrics.get("threshold"))
        currently_below_threshold = current_val is not None and threshold is not None and current_val <= threshold
        active_failure_markers = bool(domain_scores) or bool(_FAILURE_WORD_RE.search(f"{signal.title} {signal.description}"))
        if (auto_resolved or currently_below_threshold) and error_rate == 0.0 and not domain_scores:
            active_failure_markers = False

        transient_score = 0
        indicators: list[str] = []
        if auto_resolved:
            transient_score += 2
            indicators.append("Signal payload indicates auto-resolution or recovery.")
        if currently_below_threshold:
            transient_score += 2
            indicators.append(
                f"Current metric value ({current_val}) is already at or below threshold ({threshold})."
            )
        if duration_sec is not None and duration_sec <= 120:
            transient_score += 1
            indicators.append(
                f"Short anomaly duration ({duration_sec:g}s) suggests possible transient spike."
            )
        if error_rate == 0.0:
            transient_score += 1
            indicators.append("Observed error_rate is 0.0%.")
        if _TRANSIENT_WORD_RE.search(blob):
            transient_score += 1
            indicators.append("Alert metadata contains transient/noise descriptors.")

        if active_failure_markers:
            indicators.append("Active failure/error descriptors detected in alert payload.")
        if error_rate:
            indicators.append(f"Non-zero error_rate reported ({error_rate}).")

        if transient_score >= 3 and not active_failure_markers:
            classification = SignalClassification.FALSE_ALARM
            is_true_incident = False
            primary_domain = FailureDomain.FALSE_ALARM_TRANSIENT.value
            secondary_domains = [
                d for d, _ in domain_scores if d != FailureDomain.FALSE_ALARM_TRANSIENT.value
            ][:2]
            severity = Severity.NONE
            initial_conf = 0.72
            rationale = (
                "Signal exhibits strong transient/self-resolved indicators without active error "
                "markers; tentatively classified as FALSE_ALARM pending read-only verification of "
                "metrics recovery, logs, and recent changes."
            )
        elif not active_failure_markers and len(domain_scores) == 0:
            classification = SignalClassification.INDETERMINATE
            is_true_incident = True
            primary_domain = FailureDomain.UNKNOWN.value
            secondary_domains = []
            severity = _infer_severity(signal, blob.lower(), default=Severity.P3)
            initial_conf = 0.45
            rationale = (
                "Signal lacks specific technical error signatures; classified as INDETERMINATE "
                "and escalated to read-only multi-source investigation."
            )
        else:
            classification = SignalClassification.TRUE_INCIDENT
            is_true_incident = True
            non_false = [
                (d, s)
                for d, s in domain_scores
                if d != FailureDomain.FALSE_ALARM_TRANSIENT.value
            ]
            if non_false:
                primary_domain = non_false[0][0]
                secondary_domains = [d for d, _ in non_false[1:3]]
            else:
                primary_domain = FailureDomain.UNKNOWN.value
                secondary_domains = []
            severity = _infer_severity(signal, blob.lower(), default=Severity.P2)
            initial_conf = min(0.78, 0.55 + 0.06 * (non_false[0][1] if non_false else 0))
            rationale = (
                f"Signal indicates an active anomaly affecting '{signal.service}' in "
                f"'{signal.environment}' with primary domain alignment '{primary_domain}'. "
                "Proceeding to iterative read-only hypothesis verification."
            )

        first_checks = list(
            DOMAIN_FIRST_CHECKS.get(primary_domain, DOMAIN_FIRST_CHECKS[FailureDomain.UNKNOWN.value])
        )
        return {
            "signal_id": signal.signal_id,
            "classification": classification.value,
            "is_true_incident": is_true_incident,
            "failure_domain": primary_domain,
            "secondary_domains": secondary_domains,
            "severity": severity.value,
            "rationale": rationale,
            "initial_confidence": round(initial_conf, 3),
            "indicators_observed": indicators
            or [f"Alert type '{signal.alert_type}' received from '{signal.source}'."],
            "recommended_first_checks": first_checks,
        }


def _neutralize_signal_dict(node: Any, guard: PromptInjectionGuard) -> Any:
    if isinstance(node, str):
        return guard.neutralize_directives(node)
    if isinstance(node, dict):
        return {k: _neutralize_signal_dict(v, guard) for k, v in node.items()}
    if isinstance(node, list):
        return [_neutralize_signal_dict(v, guard) for v in node]
    return node


def _infer_severity(signal: AbnormalSignal, lower_blob: str, default: Severity) -> Severity:
    hint = (signal.severity_hint or "").upper().strip()
    if hint in {"P1", "CRITICAL", "SEV1", "SEV-1"}:
        return Severity.P1
    if hint in {"P2", "HIGH", "SEV2", "SEV-2"}:
        return Severity.P2
    if hint in {"P3", "MEDIUM", "WARNING", "WARN", "SEV3", "SEV-3"}:
        return Severity.P3
    if hint in {"P4", "LOW", "INFO", "SEV4", "SEV-4"}:
        return Severity.P4

    if signal.environment.lower() in {"prod", "production"}:
        if any(
            k in lower_blob
            for k in ("outage", "100%", "data loss", "all jobs failing", "sla breach", "certificate expired")
        ):
            return Severity.P1
        if any(k in lower_blob for k in ("failed", "error", "degraded", "timeout")):
            return Severity.P2
    return default
