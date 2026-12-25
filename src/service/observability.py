"""Structured logs and Prometheus metrics."""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

from src.security.redactor import SecretPIIRedactor
from src.service.store import StateStore

_STANDARD = set(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}


class JsonFormatter(logging.Formatter):
    """One JSON object per line, in the shape Cloud Logging understands, with secrets and personal data masked."""

    def __init__(self) -> None:
        super().__init__()
        self._redactor = SecretPIIRedactor()

    def format(self, record: logging.LogRecord) -> str:
        entry = {"time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(), "severity": record.levelname, "logger": record.name, "message": record.getMessage()}
        entry |= {k: v for k, v in vars(record).items() if k not in _STANDARD}
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps({k: self._redactor.redact_text(v).redacted_text if isinstance(v, str) and k != "time" else v for k, v in entry.items()}, ensure_ascii=False, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("incident")
    logger.handlers, logger.propagate = [handler], False
    logger.setLevel(level)


class RequestMetrics:
    """Request counts and durations for this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count: dict[tuple[str, str, int], int] = defaultdict(int)
        self._seconds: dict[tuple[str, str], float] = defaultdict(float)

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        with self._lock:
            self._count[(method, route, status)] += 1
            self._seconds[(method, route)] += seconds

    def render(self) -> list[str]:
        with self._lock:
            lines = ["# HELP incident_http_requests_total Requests handled.", "# TYPE incident_http_requests_total counter"]
            lines += [f'incident_http_requests_total{{method="{m}",route="{r}",status="{s}"}} {n}' for (m, r, s), n in sorted(self._count.items())]
            lines += ["# HELP incident_http_request_seconds_total Time spent on requests.", "# TYPE incident_http_request_seconds_total counter"]
            lines += [f'incident_http_request_seconds_total{{method="{m}",route="{r}"}} {t:.6f}' for (m, r), t in sorted(self._seconds.items())]
        return lines


def platform_metrics(store: StateStore) -> list[str]:
    """Metrics from the shared database, so every process reports the same values."""

    def group(name: str, help_text: str, kind: str, table: str, column: str, known: tuple[str, ...]) -> list[str]:
        counts = {**dict.fromkeys(known, 0), **{r[0]: r[1] for r in store.read(f"SELECT {column}, COUNT(*) FROM {table} GROUP BY {column}")}}
        return [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}", *[f'{name}{{{column}="{k}"}} {v}' for k, v in sorted(counts.items())]]

    lines = group("incident_jobs", "Jobs by status.", "gauge", "jobs", "status", ("queued", "running", "done", "dead"))
    lines += group("incident_packages", "Approval packages by status.", "gauge", "packages", "status", ("PENDING_HUMAN_APPROVAL", "APPROVED", "REJECTED", "SENT_BACK"))
    lines += group("incident_decisions_total", "Human decisions recorded.", "counter", "decisions", "decision", ("APPROVE", "REJECT", "SEND_BACK"))
    oldest = store.read("SELECT MIN(created_at) FROM jobs WHERE status='queued'")[0][0]
    lines += ["# HELP incident_oldest_queued_job_seconds Age of the oldest waiting job.", "# TYPE incident_oldest_queued_job_seconds gauge", f"incident_oldest_queued_job_seconds {max(0.0, time.time() - oldest) if oldest else 0:.1f}"]
    records = store.read("SELECT COALESCE(MAX(seq), 0) FROM audit")[0][0]
    return [*lines, "# HELP incident_audit_records_total Records in the audit chain.", "# TYPE incident_audit_records_total counter", f"incident_audit_records_total {records}"]
