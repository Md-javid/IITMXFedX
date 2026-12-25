"""Read-only connector for past incidents, postmortems and runbooks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import BundleLoader

_STOP = frozenset("the and for with from that this was were are has had not incident service error failed failure after before into over".split())


class IncidentHistoryTool(ReadOnlyTool):
    """Ranks past incidents by shared terms. History informs the reviewer; it is never treated as proof of cause."""

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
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
        self._loader = loader or BundleLoader(root_dir)

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "terms": {"type": "string", "description": "Plain-language keywords, service name, or error terms"},
                "limit": {"type": "integer", "default": 5},
            },
        }

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return {t for t in re.findall(r"[a-z0-9_]+", text.lower()) if len(t) >= 3 and t not in _STOP}

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("history")
        if not bundle.history:
            missing = "history" not in bundle.present or bool(problems)
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="incident_history_unavailable" if missing else "incident_history_empty",
                    summary=(
                        "No historical incident KB available in target environment." if missing
                        else "Incident knowledge base queried: 0 prior records found."
                    ),
                    content="; ".join(f"{p['file']}: {p['error']}" for p in problems) or "No past incidents match the query.",
                    structured_data={"available": not missing, "incidents": [], "problems": problems},
                )
            ]
        terms = self._tokenize(str(params.get("terms") or params.get("query") or ""))
        try:
            limit = max(1, min(20, int(params.get("limit") or 5)))
        except (TypeError, ValueError):
            limit = 5
        scored = []
        for record in bundle.history:
            words = self._tokenize(json.dumps(record, default=str))
            scored.append((len(terms & words) / max(4, len(terms)) if terms else 1.0, record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        top = [{**record, "relevance": round(score, 2)} for score, record in scored[:limit] if score > 0 or not terms]
        if not top:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="incident_history_empty",
                    summary=f"Searched {len(bundle.history)} past incident(s); none share terms with this one.",
                    content="No past incidents match the query.",
                    structured_data={"available": True, "incidents": []},
                )
            ]
        content = "\n\n".join(
            f"Past Incident {r.get('incident_id', 'unknown')} ({r.get('date', 'unknown-date')}): {r.get('title', '')}\n"
            f"  domain={r.get('failure_domain', 'unknown')} | resolution_type={r.get('resolution_type', 'unknown')} | relevance={r['relevance']}\n"
            f"  root_cause={r.get('root_cause', r.get('body', ''))}\n  validated_fix={r.get('validated_fix', r.get('resolution', ''))}"
            for r in top
        )
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="historical_incidents",
                summary=f"Retrieved {len(top)} relevant historical incident record(s).",
                content=content,
                timestamp=str(top[0]["date"]) if top[0].get("date") else None,
                structured_data={"available": True, "incidents": top, "problems": problems},
            )
        ]
