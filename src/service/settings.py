"""Service settings, read from environment variables so that one image runs everywhere."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number, not {raw!r}.") from None
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}, not {value}.")
    return value


@dataclass(frozen=True)
class ServiceSettings:
    bundle_root: Path = Path("sandbox_scenarios")
    git_repo: str | None = None
    gcp_project: str | None = None
    workers: int = 1
    dedupe_minutes: int = 30
    max_attempts: int = 4
    lease_seconds: int = 120
    max_body_bytes: int = 1_048_576
    requests_per_minute: int = 240
    allowed_hosts: tuple[str, ...] = field(default=())

    @classmethod
    def from_env(cls, bundle_root: str | Path = "sandbox_scenarios") -> "ServiceSettings":
        return cls(
            bundle_root=Path(os.getenv("INCIDENT_BUNDLE_ROOT") or bundle_root), git_repo=os.getenv("INCIDENT_GIT_REPO") or None, gcp_project=os.getenv("INCIDENT_GCP_PROJECT") or None,
            workers=_int("INCIDENT_WORKERS", 1, 0, 16), dedupe_minutes=_int("INCIDENT_DEDUPE_MINUTES", 30, 0, 1440), max_attempts=_int("INCIDENT_MAX_ATTEMPTS", 4, 1, 20),
            lease_seconds=_int("INCIDENT_LEASE_SECONDS", 120, 10, 3600), max_body_bytes=_int("INCIDENT_MAX_BODY_BYTES", 1_048_576, 1024, 33_554_432),
            requests_per_minute=_int("INCIDENT_REQUESTS_PER_MINUTE", 240, 1, 100_000),
            allowed_hosts=tuple(h.strip().lower() for h in os.getenv("INCIDENT_ALLOWED_HOSTS", "").split(",") if h.strip()),
        )
