"""Multi-format Alert & Signal Normalizer for live data platforms.

Converts heterogeneous alert payloads (GCP Cloud Monitoring, Prometheus
Alertmanager, PagerDuty, Datadog, Airflow/Cloud Composer callbacks, or generic
JSON events) into a strict AbnormalSignal schema.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from src.schemas.signal import AbnormalSignal


class SignalNormalizer:
    """Normalizes raw platform alerts into canonical AbnormalSignal instances."""

    @classmethod
    def normalize(cls, raw: dict[str, Any]) -> AbnormalSignal:
        """Auto-detect raw alert envelope format and convert to AbnormalSignal."""
        if not isinstance(raw, dict):
            raise ValueError("Signal payload must be a JSON object.")

        # 1. Already canonical AbnormalSignal format
        required_canonical = {"signal_id", "source", "title", "description", "timestamp", "service"}
        if required_canonical.issubset(raw.keys()):
            return AbnormalSignal.model_validate(raw)

        now_iso = datetime.now(timezone.utc).isoformat()

        # 2. GCP Cloud Monitoring Webhook format
        if "incident" in raw and isinstance(raw["incident"], dict):
            inc = raw["incident"]
            resource = inc.get("resource") or {}
            labels = resource.get("labels") or {}
            service = (
                inc.get("resource_name")
                or labels.get("service_name")
                or labels.get("job_name")
                or labels.get("dataset_id")
                or inc.get("policy_name")
                or "gcp-service"
            )
            started = inc.get("started_at")
            if isinstance(started, (int, float)):
                ts = datetime.fromtimestamp(started, tz=timezone.utc).isoformat()
            else:
                ts = str(started or now_iso)
            return AbnormalSignal(
                signal_id=str(inc.get("incident_id") or f"GCP-{uuid.uuid4().hex[:8]}"),
                source="gcp_cloud_monitoring",
                title=str(inc.get("policy_name") or inc.get("condition_name") or "GCP Monitoring Incident"),
                description=str(inc.get("summary") or inc.get("documentation", {}).get("content") or "GCP alert triggered."),
                timestamp=ts,
                service=str(service),
                environment=str(labels.get("env") or labels.get("environment") or "production"),
                severity_hint=str(inc.get("severity") or "P2"),
                alert_type="gcp_monitoring_alert",
                metrics_snapshot={
                    "observed_value": inc.get("observed_value"),
                    "threshold": inc.get("threshold_value"),
                    "state": inc.get("state"),
                },
                tags={str(k): str(v) for k, v in labels.items()},
                raw_payload=raw,
            )

        # 3. Prometheus Alertmanager Webhook format
        if "alerts" in raw and isinstance(raw["alerts"], list) and raw["alerts"]:
            alert = raw["alerts"][0]
            labels = alert.get("labels") or {}
            annotations = alert.get("annotations") or {}
            state = str(alert.get("status") or raw.get("status") or "firing")
            return AbnormalSignal(
                signal_id=str(alert.get("fingerprint") or f"PROM-{uuid.uuid4().hex[:8]}"),
                source="prometheus_alertmanager",
                title=str(annotations.get("summary") or labels.get("alertname") or "Prometheus Alert"),
                description=str(annotations.get("description") or annotations.get("summary") or "Alertmanager event."),
                timestamp=str(alert.get("startsAt") or now_iso),
                service=str(labels.get("service") or labels.get("job") or labels.get("app") or "unknown-service"),
                environment=str(labels.get("env") or labels.get("environment") or "production"),
                severity_hint=str(labels.get("severity") or "P2"),
                alert_type="prometheus_alert",
                metrics_snapshot={"auto_resolved": state.lower() == "resolved"},
                tags={**{str(k): str(v) for k, v in labels.items()}, "state": state},
                raw_payload=raw,
            )

        # 4. PagerDuty v3 Webhook format
        if "event" in raw and isinstance(raw["event"], dict) and isinstance(raw["event"].get("data"), dict):
            ev = raw["event"]
            data = ev["data"]
            svc = data.get("service") or {}
            return AbnormalSignal(
                signal_id=str(data.get("id") or ev.get("id") or f"PD-{uuid.uuid4().hex[:8]}"),
                source="pagerduty",
                title=str(data.get("title") or "PagerDuty Incident"),
                description=str(data.get("description") or data.get("title") or "PagerDuty alert triggered."),
                timestamp=str(ev.get("occurred_at") or data.get("created_at") or now_iso),
                service=str(svc.get("summary") or svc.get("name") or "pagerduty-service"),
                environment="production",
                severity_hint="P1" if str(data.get("urgency", "")).lower() == "high" else "P2",
                alert_type=str(ev.get("event_type") or "incident.triggered"),
                tags={"urgency": str(data.get("urgency") or "high")},
                raw_payload=raw,
            )

        # 5. Airflow / Cloud Composer DAG failure callback
        if "dag_id" in raw:
            dag_id = str(raw["dag_id"])
            task_id = str(raw.get("task_id") or "task")
            return AbnormalSignal(
                signal_id=str(raw.get("run_id") or f"DAG-{dag_id}-{uuid.uuid4().hex[:6]}"),
                source="airflow_cloud_composer",
                title=f"DAG '{dag_id}' task '{task_id}' failed",
                description=str(raw.get("exception") or raw.get("message") or f"Task {task_id} in DAG {dag_id} failed."),
                timestamp=str(raw.get("execution_date") or raw.get("timestamp") or now_iso),
                service=dag_id,
                environment=str(raw.get("environment") or "production"),
                severity_hint=str(raw.get("severity") or "P2"),
                alert_type="dag_task_failure",
                metrics_snapshot={"error_rate": 1.0},
                tags={"dag_id": dag_id, "task_id": task_id},
                raw_payload=raw,
            )

        # 6. Datadog or Generic JSON Alert fallback
        return AbnormalSignal(
            signal_id=str(raw.get("signal_id") or raw.get("id") or raw.get("alert_id") or f"ALT-{uuid.uuid4().hex[:8]}"),
            source=str(raw.get("source") or raw.get("provider") or "generic_platform_alert"),
            title=str(raw.get("title") or raw.get("alert_title") or raw.get("summary") or "Platform Anomaly Detected"),
            description=str(raw.get("description") or raw.get("body") or raw.get("message") or str(raw)[:400]),
            timestamp=str(raw.get("timestamp") or raw.get("created_at") or now_iso),
            service=str(raw.get("service") or raw.get("component") or raw.get("host") or "unknown-service"),
            environment=str(raw.get("environment") or raw.get("env") or "production"),
            severity_hint=str(raw.get("severity_hint") or raw.get("severity") or raw.get("priority") or "P2"),
            alert_type=str(raw.get("alert_type") or raw.get("type") or "anomaly"),
            metrics_snapshot=raw.get("metrics_snapshot") if isinstance(raw.get("metrics_snapshot"), dict) else {},
            tags=raw.get("tags") if isinstance(raw.get("tags"), dict) else {},
            raw_payload=raw,
        )
