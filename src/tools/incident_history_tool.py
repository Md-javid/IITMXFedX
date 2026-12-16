"""Read-only Past Incident Knowledge Base & Postmortem Search Tool."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class IncidentHistoryTool(ReadOnlyTool):
    """Searches historical incident postmortems and runbooks read-only."""

    def __init__(self, root_dir: Path) -> None:
        super().__init__(
            name="incident_history_tool",
            source_system="incident_knowledge_base_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only search over past incident postmortems, known failure signatures, "
                "false-alarm patterns, and validated runbooks."
            ),
            root_dir=root_dir,
        )

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keywords, service name, or error terms"},
                "limit": {"type": "integer", "default": 5},
            },
        }

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return {tok for tok in re.findall(r"[a-z0-9_]+", text.lower()) if len(tok) >= 3}

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        kb_dir = self.root_dir / "incident_history"
        if not kb_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="incident_history_unavailable",
                    summary="No historical incident KB available in target environment.",
                    content="Past incident history store is absent.",
                    structured_data={"available": False, "incidents": []},
                )
            ]

        records: list[dict[str, Any]] = []
        for fp in sorted(kb_dir.glob("*.json")):
            data = json.loads(guard.safe_read_text(fp, self.root_dir))
            if isinstance(data, list):
                records.extend(data)
            elif isinstance(data, dict):
                if "incidents" in data and isinstance(data["incidents"], list):
                    records.extend(data["incidents"])
                else:
                    records.append(data)

        if not records:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="incident_history_empty",
                    summary="Incident knowledge base queried: 0 prior records found.",
                    content="No past incidents match the query.",
                    structured_data={"available": True, "incidents": []},
                )
            ]

        query = str(params.get("query") or "")
        limit = int(params.get("limit") or 5)
        query_tokens = self._tokenize(query)

        scored: list[tuple[int, dict[str, Any]]] = []
        for rec in records:
            blob = json.dumps(rec, default=str)
            rec_tokens = self._tokenize(blob)
            overlap = len(query_tokens & rec_tokens) if query_tokens else 1
            scored.append((overlap, rec))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        top_records = [rec for score, rec in scored[:limit] if score > 0 or not query_tokens]
        if not top_records:
            top_records = [rec for _, rec in scored[:limit]]

        lines = []
        for rec in top_records:
            lines.append(
                f"Past Incident {rec.get('incident_id', 'unknown')} ({rec.get('date', 'unknown-date')}): "
                f"{rec.get('title', '')}\n"
                f"  domain={rec.get('failure_domain', 'unknown')} | "
                f"resolution_type={rec.get('resolution_type', 'unknown')}\n"
                f"  root_cause={rec.get('root_cause', '')}\n"
                f"  validated_fix={rec.get('validated_fix', '')}"
            )

        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="historical_incidents",
                summary=f"Retrieved {len(top_records)} relevant historical incident record(s).",
                content="\n\n".join(lines),
                timestamp=str(top_records[0].get("date")) if top_records[0].get("date") else None,
                structured_data={"available": True, "incidents": top_records},
            )
        ]
