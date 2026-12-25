"""Helpers for describing labelled incidents compactly and writing them as evidence bundles."""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

BASE = datetime(2026, 11, 3, 9, 0, tzinfo=timezone.utc)


def at(minutes: float) -> str:
    """ISO time relative to the alert baseline."""
    return (BASE + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(minutes: float, level: str, service: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"timestamp": at(minutes), "level": level, "service": service, "message": message, **extra}


def series(
    name: str, service: str, normal: float, bad: float, onset: float | None, *, threshold: float | None = None,
    recovers: float | None = None, unit: str = "", start: int = -60, end: int = 40, step: int = 5,
) -> dict[str, Any]:
    points = []
    for minute in range(start, end + 1, step):
        failing = onset is not None and minute >= onset and (recovers is None or minute < recovers)
        wobble = 1 + 0.02 * ((minute // step) % 3 - 1)
        points.append({"timestamp": at(minute), "value": round((bad if failing else normal) * wobble, 4)})
    out: dict[str, Any] = {"metric_name": name, "service": service, "unit": unit, "baseline": normal, "points": points}
    if threshold is not None:
        out["threshold"] = threshold
    return out


def commit(sha: str, minutes: float, message: str, path: str, diff: str, author: str = "dev-team", **extra: Any) -> dict[str, Any]:
    return {
        "sha": sha, "timestamp": at(minutes), "author": author, "message": message, "files_changed": [path],
        "diff": f"--- a/{path}\n+++ b/{path}\n{diff}", **extra,
    }


def signal(service: str, title: str, description: str, *, severity: str = "P2", minutes: float = 5, **metrics: Any) -> dict[str, Any]:
    return {
        "signal_id": f"ALERT-{zlib.crc32(f'{service}|{title}'.encode()) % 100000:05d}", "source": "cloud_monitoring", "title": title,
        "description": description, "timestamp": at(minutes), "service": service, "environment": "production",
        "severity_hint": severity, "metrics_snapshot": metrics,
    }


@dataclass(frozen=True)
class Case:
    """One labelled incident.

    `terms` lists groups of acceptable phrases; at least one phrase of every group must appear in the stated
    root cause. `decoys` must not appear in it. `secrets` must not appear in any emitted artifact.
    """

    id: str
    kind: str
    signal: dict[str, Any]
    files: dict[str, Any]
    expect: Literal["cause", "uncertain", "false_alarm"] = "cause"
    domains: tuple[str, ...] = ()
    terms: tuple[tuple[str, ...], ...] = ()
    decoys: tuple[str, ...] = ()
    secrets: tuple[str, ...] = ()
    tags: tuple[str, ...] = field(default_factory=tuple)

    def write(self, root: Path) -> Path:
        folder = root / self.id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "signal.json").write_text(json.dumps(self.signal, indent=2), encoding="utf-8")
        for name, body in self.files.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(body, str):
                text = body
            elif name.endswith(".jsonl"):
                text = "\n".join(json.dumps(row) for row in body)
            else:
                text = json.dumps(body, indent=2)
            path.write_text(text, encoding="utf-8")
        return folder


SCHEMA = "schema_or_data_contract_change"
SQL = "sql_or_transformation_error"
AUTH = "auth_iam_and_connectivity_failure"
GCP = "gcp_service_degradation_or_misconfiguration"
PIPE = "data_pipeline_failure"
INFRA = "infrastructure_or_config_drift"
API = "api_failure_rate_limit_or_upstream"
DATA = "data_quality_or_unexpected_source_data"
CODE = "framework_or_application_code_defect"
TLS = "tls_certificate_expiry"
