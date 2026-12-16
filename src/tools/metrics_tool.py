"""Read-only Metrics Investigation Tool (time-series & anomaly summary adapter)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class MetricsTool(ReadOnlyTool):
    """Queries service/platform time-series metrics and baseline deviations in read-only mode."""

    def __init__(self, root_dir: Path) -> None:
        super().__init__(
            name="metrics_tool",
            source_system="cloud_monitoring_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only query interface over platform metrics, SLO burn rates, error rates, "
                "latency percentiles, and baseline vs current recovery status."
            ),
            root_dir=root_dir,
        )

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Optional service filter"},
                "metric_name": {"type": "string", "description": "Optional metric name substring"},
            },
        }

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        metrics_dir = self.root_dir / "metrics"
        if not metrics_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="metrics_unavailable",
                    summary="No metrics directory available in target environment.",
                    content="Metrics telemetry source is missing or unavailable.",
                    structured_data={"available": False, "series": []},
                )
            ]

        service_filter = str(params.get("service") or "").lower().strip()
        metric_filter = str(params.get("metric_name") or "").lower().strip()

        series_list: list[dict[str, Any]] = []
        for file_path in sorted(metrics_dir.glob("*.json")):
            text = guard.safe_read_text(file_path, self.root_dir)
            data = json.loads(text)
            if isinstance(data, dict) and "series" in data:
                series_list.extend(data["series"])
            elif isinstance(data, list):
                series_list.extend(data)
            elif isinstance(data, dict):
                series_list.append(data)

        filtered = [
            s
            for s in series_list
            if (not service_filter or service_filter in str(s.get("service", "")).lower())
            and (not metric_filter or metric_filter in str(s.get("metric_name", "")).lower())
        ]
        if not filtered and series_list:
            filtered = series_list

        if not filtered:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="metrics_empty",
                    summary="Metrics store queried successfully but contained 0 series.",
                    content="No metric time series found for the queried window.",
                    structured_data={"available": True, "series": []},
                )
            ]

        analyzed_series: list[dict[str, Any]] = []
        lines: list[str] = []
        first_ts: str | None = None

        for s in filtered:
            points = s.get("points") or []
            values = [float(p["value"]) for p in points if isinstance(p, dict) and "value" in p]
            baseline = float(s.get("baseline", values[0] if values else 0.0))
            peak = max(values) if values else baseline
            latest = values[-1] if values else baseline
            first_point_ts = points[0].get("timestamp") if points else None
            last_point_ts = points[-1].get("timestamp") if points else None
            if first_ts is None and first_point_ts:
                first_ts = str(first_point_ts)

            threshold = s.get("threshold")
            recovered = bool(
                threshold is not None
                and latest <= float(threshold)
                and peak > float(threshold)
            )
            sustained_breach = bool(threshold is not None and latest > float(threshold))

            entry = {
                "metric_name": s.get("metric_name", "unknown_metric"),
                "service": s.get("service", "unknown_service"),
                "unit": s.get("unit", ""),
                "baseline": baseline,
                "peak": peak,
                "latest": latest,
                "threshold": threshold,
                "recovered_to_baseline": recovered,
                "sustained_breach": sustained_breach,
                "window_start": first_point_ts,
                "window_end": last_point_ts,
                "point_count": len(points),
                "points": points,
                "notes": s.get("notes", ""),
            }
            analyzed_series.append(entry)
            status_tag = (
                "SUSTAINED_BREACH"
                if sustained_breach
                else ("RECOVERED_TRANSIENT" if recovered else "NORMAL")
            )
            lines.append(
                f"Metric {entry['metric_name']} (service={entry['service']}, unit={entry['unit']}): "
                f"baseline={baseline}, peak={peak}, latest={latest}, threshold={threshold}, "
                f"state={status_tag}, window=[{first_point_ts} .. {last_point_ts}]. {entry['notes']}"
            )

        sustained_count = sum(1 for a in analyzed_series if a["sustained_breach"])
        recovered_count = sum(1 for a in analyzed_series if a["recovered_to_baseline"])
        summary = (
            f"Analyzed {len(analyzed_series)} metric series "
            f"({sustained_count} sustained breach, {recovered_count} recovered/transient)."
        )

        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="metric_timeseries",
                summary=summary,
                content="\n".join(lines),
                timestamp=first_ts,
                structured_data={
                    "available": True,
                    "series_count": len(analyzed_series),
                    "sustained_breach_count": sustained_count,
                    "recovered_count": recovered_count,
                    "series": analyzed_series,
                },
            )
        ]
