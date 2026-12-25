"""Read-only metrics connector with breach and recovery analysis."""

from __future__ import annotations

import re
from pathlib import Path
from statistics import median
from typing import Any

from src.facts.text import mentions
from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import BundleLoader

_LOWER_IS_WORSE_RE = re.compile(
    r"(?i)(?:success|(?<!un)availab|uptime|throughput|completeness|coverage|hit_?(?:rate|ratio)|free|remaining|(?<!un)healthy|"
    r"rows?_?(?:loaded|written|processed|ingested|out|count)|records?_?(?:loaded|written|processed|ingested|out|count)|"
    r"messages?_?(?:published|consumed|processed)|accuracy|(?<!un)ready_?(?:replicas|nodes|pods))"
)
_SATURATION_RE = re.compile(r"(?i)(?:utili[sz]ation|usage|used|full|saturation|percent|pct)")
_LOWER_WORDS = re.compile(r"(?i)below|lower|less|min|<")


class MetricsTool(ReadOnlyTool):
    """Queries time series and reports when each one left and re-entered its normal range."""

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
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
        self._loader = loader or BundleLoader(root_dir)

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "service": {"type": "string", "description": "Optional service filter"},
                "metric_name": {"type": "string", "description": "Optional metric name substring"},
            },
        }

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("metrics")
        if not bundle.metrics:
            unreadable = "metrics" not in bundle.present or bool(problems)
            detail = "; ".join(f"{p['file']}: {p['error']}" for p in problems)
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="metrics_unavailable" if unreadable else "metrics_empty",
                    summary=(
                        "Metrics could not be read." if problems
                        else "No metrics available in target environment." if unreadable
                        else "Metrics store queried successfully but contained 0 series."
                    ),
                    content=detail or "No metric time series found for the queried window.",
                    structured_data={"available": not unreadable, "series": [], "problems": problems},
                )
            ]

        service = str(params.get("service") or "").strip()
        metric = str(params.get("metric_name") or "").lower().strip()
        by_name = [s for s in bundle.metrics if not metric or metric in s["metric_name"].lower()]
        own = [s for s in by_name if not service or not s["service"] or mentions(service, s["service"])]
        others = [s for s in by_name if s not in own]
        chosen = own or by_name or bundle.metrics

        analysed = [analyse_series(s) for s in chosen]
        other_breaches = [a for a in (analyse_series(s) for s in others) if a["sustained_breach"] or a["breached"]] if own else []
        sustained = sum(1 for a in analysed if a["sustained_breach"])
        recovered = sum(1 for a in analysed if a["recovered_to_baseline"])
        summary = f"Analyzed {len(analysed)} metric series ({sustained} sustained breach, {recovered} recovered/transient)."
        if other_breaches:
            names = sorted({a["service"] for a in other_breaches})
            summary += f" Related services also breached: {', '.join(names)}."
        if problems:
            summary += f" {len(problems)} metric file(s) could not be read."
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="metric_timeseries",
                summary=summary,
                content="\n".join(_describe(a) for a in analysed + other_breaches),
                timestamp=next((a["breach_onset"] for a in analysed if a["breach_onset"]), None)
                or next((a["window_start"] for a in analysed if a["window_start"]), None),
                structured_data={
                    "available": True,
                    "series_count": len(analysed),
                    "sustained_breach_count": sustained,
                    "recovered_count": recovered,
                    "series": analysed,
                    "related_breaches": other_breaches,
                    "problems": problems,
                },
            )
        ]


def analyse_series(series: dict[str, Any]) -> dict[str, Any]:
    """Derive baseline, breach onset and recovery for one series."""
    points = series["points"]
    values = [p["value"] for p in points]
    if not values and series.get("value") is not None:
        values = [series["value"]]
    baseline = series.get("baseline")
    if baseline is None:
        baseline = median(values[: max(1, len(values) // 3)]) if values else 0.0
    threshold = series.get("threshold")
    direction = str(series.get("direction") or "")
    lower_is_worse = bool(_LOWER_WORDS.search(direction)) if direction else bool(_LOWER_IS_WORSE_RE.search(series["metric_name"]))
    if not direction and threshold is not None and baseline is not None and baseline != threshold:
        # The healthy side of the threshold is the side the baseline sits on.
        lower_is_worse = baseline > threshold

    inferred = False
    if threshold is None and values:
        inferred = True
        spread = max((abs(v - baseline) for v in values[: max(1, len(values) // 3)]), default=0.0)
        margin = max(abs(baseline) * 0.5, spread * 3, 0.02 if abs(baseline) <= 1 else 1.0)
        threshold = baseline - margin if lower_is_worse else baseline + margin
        if _SATURATION_RE.search(series["metric_name"]) and not lower_is_worse:
            # A resource that fills up is in trouble near its limit, however slowly it got there.
            full = 90.0 if 1.5 < baseline < 90 else 0.9 if 0 < baseline < 0.9 else None
            threshold = min(threshold, full) if full else threshold

    def bad(value: float) -> bool:
        return threshold is not None and (value < threshold if lower_is_worse else value > threshold)

    flags = [bad(v) for v in values]
    breached = any(flags)
    sustained = bool(flags) and flags[-1]
    onset = None
    if breached and points:
        index = len(flags) - 1
        if sustained:
            while index > 0 and flags[index - 1]:
                index -= 1
        else:
            index = flags.index(True)
        onset = points[index]["timestamp"]
    worst = (min(values) if lower_is_worse else max(values)) if values else baseline
    return {
        "metric_name": series["metric_name"],
        "service": series["service"] or "unknown_service",
        "unit": series["unit"],
        "baseline": round(baseline, 6),
        "peak": worst,
        "latest": values[-1] if values else baseline,
        "threshold": round(threshold, 6) if threshold is not None else None,
        "threshold_inferred": inferred,
        "lower_is_worse": lower_is_worse,
        "breached": breached,
        "breach_onset": onset,
        "recovered_to_baseline": breached and not sustained,
        "sustained_breach": sustained,
        "window_start": points[0]["timestamp"] if points else None,
        "window_end": points[-1]["timestamp"] if points else None,
        "point_count": len(points),
        "points": points if len(points) <= 60 else points[:: max(1, len(points) // 60)],
        "notes": series.get("notes", ""),
    }


def _describe(a: dict[str, Any]) -> str:
    state = "SUSTAINED_BREACH" if a["sustained_breach"] else "RECOVERED_TRANSIENT" if a["recovered_to_baseline"] else "NORMAL"
    limit = f"threshold={a['threshold']}{' (inferred from baseline)' if a['threshold_inferred'] else ''}"
    onset = f", breach_onset={a['breach_onset']}" if a["breach_onset"] else ""
    return (
        f"Metric {a['metric_name']} (service={a['service']}, unit={a['unit']}): baseline={a['baseline']}, "
        f"peak={a['peak']}, latest={a['latest']}, {limit}, state={state}{onset}, "
        f"window=[{a['window_start']} .. {a['window_end']}]. {a['notes']}"
    ).rstrip()
