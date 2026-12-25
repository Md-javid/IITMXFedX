"""Read-only cloud configuration, IAM, audit and service-health connector."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import BundleLoader

_COLLECTIONS = (
    "iam_bindings", "audit_events", "resources", "service_health", "config_diffs", "deployments", "quotas",
    "feature_flags", "dependencies", "certificates",
)
_MAX_RAW_CHARS = 14_000


class CloudConfigTool(ReadOnlyTool):
    """Inspects IAM bindings, audit events, configuration drift, quotas, deployments and service health."""

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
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
        self._loader = loader or BundleLoader(root_dir)

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "resource": {"type": "string", "description": "Optional resource or project filter"},
                "include_audit_logs": {"type": "boolean", "default": True},
            },
        }

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("cloud")
        files = sorted(set(bundle.read_files.get("cloud", [])))
        combined: dict[str, Any] = {"available": True, "files": files, "problems": problems}
        for name in _COLLECTIONS:
            combined[name] = list(bundle.cloud.get(name, []))
        combined["documents"] = {name: text[:_MAX_RAW_CHARS] for name, text in list(bundle.cloud_raw.items())[:40] if name not in bundle.change_files}
        if "cloud" not in bundle.present or (problems and not files):
            detail = "; ".join(f"{p['file']}: {p['error']}" for p in problems)
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_unavailable",
                    summary=(
                        "Cloud configuration could not be read." if problems
                        else "Cloud/GCP configuration telemetry is absent in target environment."
                    ),
                    content=detail or "No cloud configuration or IAM audit snapshots are available.",
                    structured_data={**combined, "available": False},
                )
            ]
        if not files:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_empty",
                    summary="Cloud config store queried: 0 configuration files found.",
                    content="No cloud configuration records present.",
                    structured_data=combined,
                )
            ]
        labels = {
            "iam_bindings": "IAM binding(s)", "audit_events": "audit event(s)", "config_diffs": "config diff(s)",
            "service_health": "service health record(s)", "deployments": "deployment(s)", "quotas": "quota record(s)",
            "certificates": "certificate(s)",
        }
        counts = [f"{len(combined[k])} {label}" for k, label in labels.items() if combined[k] or k in {"iam_bindings", "audit_events", "config_diffs"}]
        summary = f"Inspected {len(files)} cloud config file(s): {', '.join(counts)}."
        if problems:
            summary += f" {len(problems)} file(s) could not be read."
        content = "\n\n".join(f"=== {name} ===\n{text[:_MAX_RAW_CHARS]}" for name, text in bundle.cloud_raw.items())
        embedded = [e for e in combined["audit_events"] if str(e.get("summary", "")) and str(e.get("summary")) not in content]
        if embedded:
            content += "\n\n=== audit events found in logs ===\n" + "\n".join(f"[{e.get('timestamp')}] {e.get('actor', '')}: {e.get('summary')}" for e in embedded)
        first = min((str(e["timestamp"]) for e in combined["audit_events"] if e.get("timestamp")), default=None)
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="cloud_config_and_iam_state",
                summary=summary,
                content=content.strip() or "No raw configuration text.",
                timestamp=first,
                structured_data=combined,
            )
        ]
