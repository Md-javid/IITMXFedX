"""Read-only schema and data-contract connector."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import BundleLoader

_WIDENING = {
    ("int", "long"), ("int", "float"), ("int", "double"), ("long", "float"), ("long", "double"), ("float", "double"),
    ("int64", "numeric"), ("int64", "float64"), ("integer", "numeric"), ("integer", "bigint"), ("date", "datetime"),
}


class SchemaRegistryTool(ReadOnlyTool):
    """Compares every consecutive schema version and classifies each difference by consumer impact."""

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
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
        self._loader = loader or BundleLoader(root_dir)

    def parameter_schema(self) -> dict[str, Any]:
        return {"type": "object", "properties": {"subject": {"type": "string", "description": "Optional schema subject or table name"}}}

    @staticmethod
    def _compute_schema_diff(
        previous_fields: dict[str, Any],
        current_fields: dict[str, Any],
        previous_attributes: dict[str, dict[str, Any]] | None = None,
        current_attributes: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        before_attrs, after_attrs = previous_attributes or {}, current_attributes or {}
        removed = sorted(set(previous_fields) - set(current_fields))
        added = sorted(set(current_fields) - set(previous_fields))
        changed = [
            {"field": f, "previous": previous_fields[f], "current": current_fields[f]}
            for f in sorted(set(previous_fields) & set(current_fields))
            if str(previous_fields[f]).lower() != str(current_fields[f]).lower()
        ]
        tightened = [
            f for f in sorted(set(previous_fields) & set(current_fields))
            if _is_required(after_attrs.get(f)) and not _is_required(before_attrs.get(f)) and (f in before_attrs or f in after_attrs)
        ]
        new_required = [f for f in added if _is_required(after_attrs.get(f)) and "default" not in (after_attrs.get(f) or {})]
        narrowing = [c for c in changed if (str(c["previous"]).lower(), str(c["current"]).lower()) not in _WIDENING]
        renames = []
        for old in removed:
            match = max(added, key=lambda new: _name_similarity(old, new), default=None)
            if match and _name_similarity(old, match) >= 0.34 and str(previous_fields[old]).lower() == str(current_fields[match]).lower():
                renames.append({"from": old, "to": match})
        return {
            "removed_fields": removed,
            "added_fields": added,
            "changed_fields": changed,
            "newly_required_fields": sorted(set(tightened + new_required)),
            "likely_renames": renames,
            "has_breaking_change": bool(removed or narrowing or tightened or new_required),
        }

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("schemas")
        samples = [self._describe_samples(bundle.samples)] if bundle.samples else []
        if not bundle.subjects and samples:
            return samples
        if not bundle.subjects:
            missing = "schemas" not in bundle.present or bool(problems)
            detail = "; ".join(f"{p['file']}: {p['error']}" for p in problems)
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="schema_unavailable" if missing else "schema_empty",
                    summary=(
                        "Schemas could not be read." if problems
                        else "No schema registry artifacts found in target environment." if missing
                        else "Schema registry queried: 0 matching schema subjects."
                    ),
                    content=detail or "No schema records returned.",
                    structured_data={"available": not missing, "subjects": [], "problems": problems},
                )
            ]

        wanted = str(params.get("subject") or "").lower().strip()
        subjects = [s for s in bundle.subjects if not wanted or wanted in s["subject"].lower()] or bundle.subjects
        enriched, lines = [], []
        for subject in subjects:
            versions = subject["versions"]
            transitions = []
            for older, newer in zip(versions, versions[1:]):
                diff = self._compute_schema_diff(
                    older["fields"], newer["fields"], older.get("attributes"), newer.get("attributes")
                )
                transitions.append({"from_version": older["version"], "to_version": newer["version"], "updated_at": newer["updated_at"], **diff})
            latest = transitions[-1] if transitions else self._compute_schema_diff({}, {})
            record = {
                "subject": subject["subject"],
                "compatibility_mode": subject["compatibility_mode"],
                "owner": subject["owner"],
                "consumers": subject["consumers"],
                "versions": versions,
                "transitions": transitions,
                "latest_diff": latest,
                "latest_updated_at": versions[-1]["updated_at"] if versions else None,
            }
            enriched.append(record)
            lines.append(
                f"Subject: {record['subject']} (compatibility={record['compatibility_mode']}, owner={record['owner']}, "
                f"consumers={record['consumers']}, updated={record['latest_updated_at']})"
            )
            for t in transitions:
                lines.append(
                    f"  v{t['from_version']} -> v{t['to_version']} at {t['updated_at']}: breaking_change={t['has_breaking_change']} | "
                    f"removed={t['removed_fields']} | added={t['added_fields']} | changed={t['changed_fields']} | "
                    f"newly_required={t['newly_required_fields']}"
                )
            if versions:
                lines.append(f"  current fields: {versions[-1]['fields']}")

        breaking = sum(1 for s in enriched if any(t["has_breaking_change"] for t in s["transitions"]))
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="schema_registry_diff",
                summary=f"Inspected {len(enriched)} schema subject(s); {breaking} exhibit breaking schema/data-contract drift.",
                content="\n".join(lines),
                timestamp=next((s["latest_updated_at"] for s in enriched if s["latest_diff"]["has_breaking_change"]), None)
                or next((s["latest_updated_at"] for s in enriched if s["latest_updated_at"]), None),
                structured_data={"available": True, "breaking_change_count": breaking, "subjects": enriched, "problems": problems},
            )
        ] + samples

    def _describe_samples(self, samples: list[dict[str, Any]]) -> RawToolArtifact:
        lines = []
        for sample in samples:
            lines.append(f"File {sample['file']}: {sample['rows']} data row(s), {sample.get('malformed_rows', 0)} malformed, columns={sample['columns']}, empty_share={sample.get('empty_share', {})}")
            lines += [f"  line {row['line']} has {row['fields']} fields: {row['text']}" for row in sample["malformed"]]
        bad = sum(1 for s in samples if s.get("malformed_rows"))
        return RawToolArtifact(
            source_system=self.source_system, artifact_type="data_sample_profile",
            summary=f"Profiled {len(samples)} data file(s); {bad} contain rows that do not match their header.",
            content="\n".join(lines), structured_data={"available": True, "samples": samples},
        )


def _is_required(attributes: dict[str, Any] | None) -> bool:
    attrs = {str(k).lower(): v for k, v in (attributes or {}).items()}
    if str(attrs.get("mode", "")).upper() == "REQUIRED" or attrs.get("required") is True:
        return True
    return attrs.get("nullable") is False


def _name_similarity(a: str, b: str) -> float:
    ta, tb = (set(re.split(r"[^a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", n).lower())) - {""} for n in (a, b))
    return len(ta & tb) / len(ta | tb) if ta | tb else 0.0
