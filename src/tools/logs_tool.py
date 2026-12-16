"""Read-only Logs Investigation Tool (JSONL / JSON / plain-text log adapter)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class LogsTool(ReadOnlyTool):
    """Queries structured and unstructured service/pipeline logs in read-only mode."""

    def __init__(self, root_dir: Path) -> None:
        super().__init__(
            name="logs_tool",
            source_system="cloud_logging_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only query interface over application, pipeline, and platform logs. "
                "Supports filtering by service, level, and keyword."
            ),
            root_dir=root_dir,
        )

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Optional service name filter"},
                "level": {"type": "string", "description": "Optional severity level (ERROR, WARN, INFO)"},
                "keyword": {"type": "string", "description": "Optional substring filter"},
                "limit": {"type": "integer", "description": "Maximum log entries to return", "default": 50},
            },
        }

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        logs_dir = self.root_dir / "logs"
        if not logs_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="logs_unavailable",
                    summary="No logs directory available in target environment.",
                    content="Log telemetry source is absent or unconfigured for this incident.",
                    structured_data={"available": False, "entries": []},
                )
            ]

        service_filter = str(params.get("service") or "").lower().strip()
        level_filter = str(params.get("level") or "").upper().strip()
        keyword_filter = str(params.get("keyword") or "").lower().strip()
        limit = int(params.get("limit") or 50)

        entries: list[dict[str, Any]] = []
        files_scanned: list[str] = []

        for file_path in sorted(logs_dir.glob("*")):
            if not file_path.is_file():
                continue
            files_scanned.append(file_path.name)
            text = guard.safe_read_text(file_path, self.root_dir)

            if file_path.suffix == ".jsonl":
                for line in text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        if isinstance(rec, dict):
                            rec.setdefault("log_file", file_path.name)
                            entries.append(rec)
                    except json.JSONDecodeError:
                        entries.append(
                            {"timestamp": None, "level": "INFO", "message": line, "log_file": file_path.name}
                        )
            elif file_path.suffix == ".json":
                try:
                    data = json.loads(text)
                    if isinstance(data, list):
                        for rec in data:
                            if isinstance(rec, dict):
                                rec.setdefault("log_file", file_path.name)
                                entries.append(rec)
                    elif isinstance(data, dict):
                        items = data.get("entries") or data.get("logs") or [data]
                        for rec in items:
                            if isinstance(rec, dict):
                                rec.setdefault("log_file", file_path.name)
                                entries.append(rec)
                except json.JSONDecodeError:
                    entries.append({"message": text, "level": "INFO", "log_file": file_path.name})
            else:
                for line in text.splitlines():
                    if line.strip():
                        entries.append({"message": line.strip(), "level": "INFO", "log_file": file_path.name})

        # Filter entries
        matched: list[dict[str, Any]] = []
        for rec in entries:
            rec_service = str(rec.get("service", "")).lower()
            rec_level = str(rec.get("level", "")).upper()
            rec_blob = json.dumps(rec, default=str).lower()

            if service_filter and rec_service and service_filter not in rec_service and service_filter not in rec_blob:
                continue
            if level_filter and rec_level and level_filter != rec_level:
                continue
            if keyword_filter and keyword_filter not in rec_blob:
                continue
            matched.append(rec)

        # Fallback: if strict filter matched nothing but logs exist, return all entries with note
        fallback_used = False
        if not matched and entries:
            matched = entries
            fallback_used = True

        matched.sort(key=lambda r: str(r.get("timestamp") or ""))
        matched = matched[:limit]

        if not matched:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="logs_empty",
                    summary="Log source queried successfully but returned 0 records.",
                    content="No log records found matching the query parameters.",
                    structured_data={"available": True, "files_scanned": files_scanned, "entries": []},
                )
            ]

        error_count = sum(1 for r in matched if str(r.get("level", "")).upper() in {"ERROR", "CRITICAL", "FATAL"})
        warn_count = sum(1 for r in matched if str(r.get("level", "")).upper() in {"WARN", "WARNING"})
        first_ts = next((str(r["timestamp"]) for r in matched if r.get("timestamp")), None)

        lines = []
        for rec in matched:
            ts = rec.get("timestamp", "unknown-ts")
            lvl = rec.get("level", "INFO")
            svc = rec.get("service", "unknown-svc")
            msg = rec.get("message", "")
            extra = {
                k: v
                for k, v in rec.items()
                if k not in {"timestamp", "level", "service", "message", "log_file"}
            }
            extra_str = f" | meta={json.dumps(extra, default=str)}" if extra else ""
            lines.append(f"[{ts}] [{lvl}] [{svc}] {msg}{extra_str}")

        summary = (
            f"Retrieved {len(matched)} log entries ({error_count} ERROR/FATAL, {warn_count} WARN) "
            f"from {', '.join(files_scanned)}."
        )
        if fallback_used:
            summary += " (Broadened query after strict filter returned 0 hits.)"

        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="service_logs",
                summary=summary,
                content="\n".join(lines),
                timestamp=first_ts,
                structured_data={
                    "available": True,
                    "files_scanned": files_scanned,
                    "entry_count": len(matched),
                    "error_count": error_count,
                    "warn_count": warn_count,
                    "entries": matched,
                },
            )
        ]
