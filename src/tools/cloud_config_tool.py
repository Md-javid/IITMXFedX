"""Read-only Cloud / GCP Configuration & IAM Audit Investigation Tool."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class CloudConfigTool(ReadOnlyTool):
    """Inspects cloud/GCP service configs, IAM policy bindings, quotas, and audit events read-only."""

    def __init__(self, root_dir: Path) -> None:
        super().__init__(
            name="cloud_config_tool",
            source_system="gcp_cloud_asset_and_iam_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only query interface over GCP/cloud IAM policy bindings, service accounts, "
                "cloud audit logs, resource quotas, and infrastructure configuration drift."
            ),
            root_dir=root_dir,
        )

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "resource": {"type": "string", "description": "Optional resource or project filter"},
                "include_audit_logs": {"type": "boolean", "default": True},
            },
        }

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        cfg_dir = self.root_dir / "cloud_config"
        if not cfg_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_unavailable",
                    summary="Cloud/GCP configuration telemetry is absent in target environment.",
                    content="No cloud configuration or IAM audit snapshots are available.",
                    structured_data={"available": False, "configs": [], "audit_events": []},
                )
            ]

        combined: dict[str, Any] = {
            "available": True,
            "files": [],
            "iam_bindings": [],
            "audit_events": [],
            "resources": [],
            "service_health": [],
            "config_diffs": [],
        }
        lines: list[str] = []
        first_ts: str | None = None

        for fp in sorted(cfg_dir.glob("*")):
            if not fp.is_file():
                continue
            combined["files"].append(fp.name)
            text = guard.safe_read_text(fp, self.root_dir)
            if fp.suffix == ".json":
                data = json.loads(text)
                if isinstance(data, dict):
                    for key in ("iam_bindings", "audit_events", "resources", "service_health", "config_diffs"):
                        if key in data and isinstance(data[key], list):
                            combined[key].extend(data[key])
                    for ev in data.get("audit_events", []):
                        if isinstance(ev, dict) and ev.get("timestamp") and first_ts is None:
                            first_ts = str(ev["timestamp"])
                    lines.append(f"=== {fp.name} ===\n{json.dumps(data, indent=2)}")
                else:
                    lines.append(f"=== {fp.name} ===\n{text}")
            else:
                lines.append(f"=== {fp.name} ===\n{text}")

        if not combined["files"]:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_empty",
                    summary="Cloud config store queried: 0 configuration files found.",
                    content="No cloud configuration records present.",
                    structured_data=combined,
                )
            ]

        summary = (
            f"Inspected {len(combined['files'])} cloud config file(s): "
            f"{len(combined['iam_bindings'])} IAM binding(s), "
            f"{len(combined['audit_events'])} audit event(s), "
            f"{len(combined['config_diffs'])} config diff(s)."
        )

        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="cloud_config_and_iam_state",
                summary=summary,
                content="\n\n".join(lines),
                timestamp=first_ts,
                structured_data=combined,
            )
        ]
