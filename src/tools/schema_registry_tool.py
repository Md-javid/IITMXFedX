"""Read-only Schema & Data Contract Registry Investigation Tool."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class SchemaRegistryTool(ReadOnlyTool):
    """Inspects schema versions, data contracts, and computes schema drift diffs read-only."""

    def __init__(self, root_dir: Path) -> None:
        super().__init__(
            name="schema_registry_tool",
            source_system="schema_registry_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only query interface over table/event schemas, version history, "
                "and consumer data contracts to detect breaking schema drift."
            ),
            root_dir=root_dir,
        )

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "subject": {"type": "string", "description": "Optional schema subject or table name"},
            },
        }

    @staticmethod
    def _compute_schema_diff(
        previous_fields: dict[str, Any],
        current_fields: dict[str, Any],
    ) -> dict[str, Any]:
        prev_keys = set(previous_fields.keys())
        curr_keys = set(current_fields.keys())
        removed = sorted(prev_keys - curr_keys)
        added = sorted(curr_keys - prev_keys)
        type_changes: list[dict[str, Any]] = []
        for col in sorted(prev_keys & curr_keys):
            if previous_fields[col] != current_fields[col]:
                type_changes.append(
                    {"field": col, "previous": previous_fields[col], "current": current_fields[col]}
                )
        return {
            "removed_fields": removed,
            "added_fields": added,
            "changed_fields": type_changes,
            "has_breaking_change": bool(removed or type_changes),
        }

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        schemas_dir = self.root_dir / "schemas"
        if not schemas_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="schema_unavailable",
                    summary="No schema registry artifacts found in target environment.",
                    content="Schema registry metadata is unavailable for this environment.",
                    structured_data={"available": False, "subjects": []},
                )
            ]

        subject_filter = str(params.get("subject") or "").lower().strip()
        subjects: list[dict[str, Any]] = []

        for fp in sorted(schemas_dir.glob("*.json")):
            data = json.loads(guard.safe_read_text(fp, self.root_dir))
            if isinstance(data, dict) and "subjects" in data:
                subjects.extend(data["subjects"])
            elif isinstance(data, list):
                subjects.extend(data)
            elif isinstance(data, dict):
                subjects.append(data)

        matched = [
            s
            for s in subjects
            if not subject_filter or subject_filter in str(s.get("subject", "")).lower()
        ]
        if not matched and subjects:
            matched = subjects

        if not matched:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="schema_empty",
                    summary="Schema registry queried: 0 matching schema subjects.",
                    content="No schema records returned.",
                    structured_data={"available": True, "subjects": []},
                )
            ]

        lines: list[str] = []
        enriched_subjects: list[dict[str, Any]] = []
        first_ts: str | None = None

        for subj in matched:
            versions = subj.get("versions") or []
            diff_info: dict[str, Any] = {
                "removed_fields": [],
                "added_fields": [],
                "changed_fields": [],
                "has_breaking_change": False,
            }
            latest_ts = None
            if len(versions) >= 2:
                prev_v = versions[-2]
                curr_v = versions[-1]
                latest_ts = curr_v.get("updated_at")
                diff_info = self._compute_schema_diff(
                    prev_v.get("fields", {}), curr_v.get("fields", {})
                )
            elif len(versions) == 1:
                latest_ts = versions[0].get("updated_at")

            if first_ts is None and latest_ts:
                first_ts = str(latest_ts)

            record = {
                "subject": subj.get("subject", "unknown"),
                "compatibility_mode": subj.get("compatibility_mode", "UNKNOWN"),
                "owner": subj.get("owner", "unknown"),
                "consumers": subj.get("consumers", []),
                "versions": versions,
                "latest_diff": diff_info,
                "latest_updated_at": latest_ts,
            }
            enriched_subjects.append(record)
            lines.append(
                f"Subject: {record['subject']} (compatibility={record['compatibility_mode']}, "
                f"owner={record['owner']}, consumers={record['consumers']}, updated={latest_ts})\n"
                f"  breaking_change={diff_info['has_breaking_change']} | "
                f"removed={diff_info['removed_fields']} | added={diff_info['added_fields']} | "
                f"changed={diff_info['changed_fields']}"
            )

        breaking_count = sum(1 for s in enriched_subjects if s["latest_diff"]["has_breaking_change"])
        summary = (
            f"Inspected {len(enriched_subjects)} schema subject(s); "
            f"{breaking_count} exhibit breaking schema/data-contract drift."
        )

        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="schema_registry_diff",
                summary=summary,
                content="\n".join(lines),
                timestamp=first_ts,
                structured_data={
                    "available": True,
                    "breaking_change_count": breaking_count,
                    "subjects": enriched_subjects,
                },
            )
        ]
