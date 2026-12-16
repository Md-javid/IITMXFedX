"""Stage 1: Observe & Detect — Signal triage, domain classification, and severity grading."""

from __future__ import annotations

import json
import re
from typing import Any

from src.agent.llm_client import LLMClient
from src.agent.prompts import DETECT_PROMPT
from src.schemas.enums import FailureDomain, RiskLevel, Severity, SignalClassification
from src.schemas.evidence import EvidenceStore
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.security.injection_guard import PromptInjectionGuard
from src.security.redactor import SecretPIIRedactor

# Domain-agnostic technical keyword profiles covering all 10 canonical failure classes.
# Used ONLY as generalizable lexical priors by the offline local_analytical adapter.
DOMAIN_PROFILES: dict[str, tuple[str, ...]] = {
    FailureDomain.SCHEMA_DATA_CONTRACT.value: (
        "schema",
        "column",
        "field",
        "contract",
        "avro",
        "protobuf",
        "parquet",
        "deserialization",
        "missing field",
        "keyerror",
        "type mismatch",
        "incompatible",
        "drift",
    ),
    FailureDomain.SQL_TRANSFORMATION_ERROR.value: (
        "sql",
        "dbt",
        "bigquery",
        "query",
        "division by zero",
        "divide by zero",
        "syntax error",
        "transform",
        "etl",
        "join",
        "cast",
        "aggregation",
        "materialization",
    ),
    FailureDomain.AUTH_IAM_CONNECTIVITY.value: (
        "iam",
        "permission",
        "permission_denied",
        "403",
        "401",
        "unauthorized",
        "forbidden",
        "credentials",
        "service account",
        "token",
        "connection refused",
        "auth",
    ),
    FailureDomain.GCP_SERVICE_DEGRADATION.value: (
        "gcp",
        "bigquery",
        "dataflow",
        "pubsub",
        "gcs",
        "cloud storage",
        "cloud run",
        "gke",
        "quota",
        "service unavailable",
        "503",
        "region",
    ),
    FailureDomain.DATA_PIPELINE_FAILURE.value: (
        "pipeline",
        "dag",
        "airflow",
        "composer",
        "batch",
        "job failed",
        "ingestion",
        "spark",
        "beam",
        "worker",
        "task failed",
    ),
    FailureDomain.INFRA_CONFIG_DRIFT.value: (
        "terraform",
        "config",
        "helm",
        "kubernetes",
        "k8s",
        "env var",
        "oom",
        "memory limit",
        "cpu throttle",
        "deployment",
        "rollout",
        "drift",
    ),
    FailureDomain.API_RATE_LIMIT_UPSTREAM.value: (
        "429",
        "rate limit",
        "throttle",
        "upstream",
        "502",
        "504",
        "gateway timeout",
        "api error",
        "webhook",
        "external api",
    ),
    FailureDomain.DATA_QUALITY_SOURCE.value: (
        "null",
        "duplicate",
        "anomaly",
        "row count",
        "freshness",
        "completeness",
        "corrupt",
        "malformed",
        "source data",
        "unexpected value",
    ),
    FailureDomain.APP_FRAMEWORK_DEFECT.value: (
        "nullpointer",
        "attributeerror",
        "typeerror",
        "traceback",
        "unhandled exception",
        "500",
        "segfault",
        "crashloop",
        "regression",
        "bug",
    ),
    FailureDomain.FALSE_ALARM_TRANSIENT.value: (
        "transient",
        "recovered",
        "self-healed",
        "auto-resolved",
        "flapping",
        "spike",
        "brief",
        "canary",
        "synthetic",
        "noise",
    ),
}

# Extensible novel failure detectors (demonstrating zero-confinement beyond the 10 canonical classes)
NOVEL_DOMAIN_PROFILES: dict[str, tuple[str, ...]] = {
    "tls_certificate_expiry": ("certificate expired", "x509", "ssl_cert", "tls handshake", "cert expiry"),
    "dns_resolution_failure": ("nxdomain", "dns resolution", "servfail", "name or service not known", "coredns"),
    "storage_disk_exhaustion": ("no space left on device", "enospc", "disk full", "pvc full", "inode exhausted"),
    "message_broker_rebalance": ("consumer group rebalance", "kafka rebalance", "offset commit failed", "partition lag storm"),
}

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
    """Compute normalized relevance scores across canonical AND extensible custom failure classes."""
    lower = text.lower()
    scores: list[tuple[str, float]] = []
    for domain, keywords in DOMAIN_PROFILES.items():
        hits = sum(1 for kw in keywords if kw in lower)
        if hits > 0:
            scores.append((domain, float(hits)))
    for custom_domain, keywords in NOVEL_DOMAIN_PROFILES.items():
        hits = sum(1 for kw in keywords if kw in lower)
        if hits > 0:
            # Give specific novel technical signatures slightly higher specificity weight
            scores.append((custom_domain, float(hits) * 1.5))
    scores.sort(key=lambda pair: pair[1], reverse=True)
    return scores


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
        )
        parsed = dict(response.parsed_json)
        parsed.setdefault("signal_id", clean_signal.signal_id)
        result = DetectionResult.model_validate(parsed)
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
        lower = blob.lower()
        domain_scores = score_failure_domains(blob)

        # Evaluate transient / false-alarm indicators dynamically
        metrics = signal.metrics_snapshot or {}
        auto_resolved = bool(
            metrics.get("auto_resolved")
            or metrics.get("recovered")
            or signal.tags.get("state", "").lower() in {"resolved", "ok", "recovered"}
        )
        duration_sec = metrics.get("duration_seconds")
        error_rate = metrics.get("error_rate")
        current_val = metrics.get("current_value")
        threshold = metrics.get("threshold")
        currently_below_threshold = (
            current_val is not None
            and threshold is not None
            and float(current_val) <= float(threshold)
        )
        active_failure_markers = any(
            marker in lower
            for marker in (
                "job failed",
                "task failed",
                "exception",
                "permission_denied",
                "403",
                "500",
                "503",
                "outage",
                "division by zero",
                "schema",
                "crash",
                "down",
                "failed",
                "expired",
                "nxdomain",
                "enospc",
                "rebalance",
            )
        )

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
        if duration_sec is not None and float(duration_sec) <= 120:
            transient_score += 1
            indicators.append(
                f"Short anomaly duration ({duration_sec}s) suggests possible transient spike."
            )
        if error_rate is not None and float(error_rate) == 0.0:
            transient_score += 1
            indicators.append("Observed error_rate is 0.0%.")
        if any(w in lower for w in ("transient", "flapping", "synthetic", "canary", "brief spike")):
            transient_score += 1
            indicators.append("Alert metadata contains transient/noise descriptors.")

        if active_failure_markers:
            indicators.append("Active failure/error descriptors detected in alert payload.")
        if error_rate is not None and float(error_rate) > 0:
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
            severity = _infer_severity(signal, lower, default=Severity.P3)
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
            severity = _infer_severity(signal, lower, default=Severity.P2)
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
            for k in ("outage", "100%", "data loss", "permission_denied", "all jobs failing", "sla breach", "certificate expired")
        ):
            return Severity.P1
        if any(k in lower_blob for k in ("failed", "error", "degraded", "timeout")):
            return Severity.P2
    return default
