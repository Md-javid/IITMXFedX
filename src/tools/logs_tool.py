"""Read-only log connector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.facts.text import mentions, message_template
from src.facts.timeutil import parse_timestamp
from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import ERROR_LEVELS, WARN_LEVELS, BundleLoader

_SAMPLES_PER_GROUP = 2


class LogsTool(ReadOnlyTool):
    """Queries application, pipeline and platform logs.

    A log window can hold thousands of routine lines before the first failure, so the result is selected, not
    truncated: every distinct error is represented by its first and last occurrence with a total count, and the
    remaining budget is spent on lines around the first error.
    """

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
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
        self._loader = loader or BundleLoader(root_dir)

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

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("logs")
        if not bundle.logs:
            if "logs" not in bundle.present or problems:
                return [self._unavailable(problems)]
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="logs_empty",
                    summary="Log source queried successfully but returned 0 records.",
                    content="No log records found matching the query parameters.",
                    structured_data={"available": True, "files_scanned": bundle.read_files.get("logs", []), "entries": []},
                )
            ]

        service = str(params.get("service") or "").strip()
        level = str(params.get("level") or "").upper().strip()
        keyword = str(params.get("keyword") or "").lower().strip()
        limit = max(5, min(200, _int(params.get("limit"), 50)))

        matched, elsewhere = [], []
        for record in bundle.logs:
            if level and record["level"] != level and not (level == "ERROR" and record["level"] == "FATAL"):
                continue
            if keyword and keyword not in json.dumps(record, default=str).lower():
                continue
            own = str(record.get("service") or "")
            if service and own and not mentions(service, own) and not mentions(service, record["message"]):
                elsewhere.append(record)
                continue
            matched.append(record)
        broadened = not matched
        if broadened:
            matched, elsewhere = (elsewhere or list(bundle.logs)), []

        groups = _error_groups(matched)
        selected = _select(matched, groups, limit)
        error_count = sum(1 for r in matched if r["level"] in ERROR_LEVELS)
        warn_count = sum(1 for r in matched if r["level"] in WARN_LEVELS)
        other_errors: dict[str, int] = {}
        for record in elsewhere:
            if record["level"] in ERROR_LEVELS and record.get("service"):
                other_errors[record["service"]] = other_errors.get(record["service"], 0) + 1

        files = sorted({str(r.get("log_file")) for r in matched})
        summary = (
            f"Retrieved {len(selected)} of {len(matched)} log entries ({error_count} ERROR/FATAL, {warn_count} WARN) "
            f"from {', '.join(files[:4])}{' and others' if len(files) > 4 else ''}."
        )
        if broadened and service:
            summary += f" No entries name '{service}'; showing all services."
        if other_errors:
            summary += f" Other services also logged errors: {', '.join(sorted(other_errors))}."
        if problems:
            summary += f" {len(problems)} log file(s) could not be fully read."

        first_error = next((r["timestamp"] for r in selected if r["level"] in ERROR_LEVELS and r.get("timestamp")), None)
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="service_logs",
                summary=summary,
                content="\n".join(_render(r) for r in selected),
                timestamp=first_error or next((r["timestamp"] for r in selected if r.get("timestamp")), None),
                structured_data={
                    "available": True,
                    "service_filter": service,
                    "files_scanned": files,
                    "entry_count": len(matched),
                    "error_count": error_count,
                    "warn_count": warn_count,
                    "error_groups": groups,
                    "entries": selected,
                    "other_services_with_errors": other_errors,
                    "problems": problems,
                },
            )
        ]

    def _unavailable(self, problems: list[dict[str, str]]) -> RawToolArtifact:
        detail = "; ".join(f"{p['file']}: {p['error']}" for p in problems)
        return RawToolArtifact(
            source_system=self.source_system,
            artifact_type="logs_unavailable",
            summary="Logs could not be read." if problems else "No logs available in target environment.",
            content=detail or "Log telemetry source is absent or unconfigured for this incident.",
            structured_data={"available": False, "entries": [], "problems": problems},
        )


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _render(record: dict[str, Any]) -> str:
    extra = {
        k: v for k, v in record.items()
        if k not in {"timestamp", "level", "service", "message", "log_file", "line", "stack", "cloud_change"} and v not in (None, "", {}, [])
    }
    text = f"[{record.get('timestamp') or 'unknown-ts'}] [{record['level']}] [{record.get('service') or 'unknown-svc'}] {record['message']}"
    if extra:
        text += f" | meta={json.dumps(extra, default=str)[:600]}"
    if record.get("stack"):
        text += "\n    " + "\n    ".join(str(record["stack"]).splitlines()[-8:])
    return text


def _error_groups(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for index, record in enumerate(records):
        if record["level"] not in ERROR_LEVELS | WARN_LEVELS:
            continue
        key = (str(record.get("service") or ""), message_template(record["message"]))
        group = groups.get(key)
        if group is None:
            groups[key] = {
                "service": key[0], "template": key[1], "level": record["level"], "count": 1,
                "first": record.get("timestamp"), "last": record.get("timestamp"), "sample": record["message"][:600],
                "_rows": [index],
            }
            continue
        group["count"] += 1
        group["_rows"].append(index)
        if record["level"] == "FATAL":
            group["level"] = "FATAL"
        when = parse_timestamp(record.get("timestamp"))
        first, last = parse_timestamp(group["first"]), parse_timestamp(group["last"])
        if when and (first is None or when < first):
            group["first"], group["sample"] = record["timestamp"], record["message"][:600]
        if when and (last is None or when > last):
            group["last"] = record["timestamp"]
    return sorted(groups.values(), key=lambda g: (g["level"] == "WARN", -g["count"]))


def _select(records: list[dict[str, Any]], groups: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    def order(index: int) -> tuple[float, int]:
        when = parse_timestamp(records[index].get("timestamp"))
        return (when.timestamp() if when else float("inf"), index)

    chosen: set[int] = set()
    for group in groups:
        rows = sorted(group.pop("_rows"), key=order)
        for row in (rows[0], rows[-1])[:_SAMPLES_PER_GROUP]:
            if len(chosen) < limit:
                chosen.add(row)
    remaining = [i for i in sorted(range(len(records)), key=order) if i not in chosen]
    if len(chosen) < limit and remaining:
        anchor = min((order(i) for i in chosen), default=None)
        if anchor is not None:
            remaining.sort(key=lambda i: abs(order(i)[0] - anchor[0]) if order(i)[0] != float("inf") else float("inf"))
        chosen.update(remaining[: limit - len(chosen)])
    return [records[i] for i in sorted(chosen, key=order)]
