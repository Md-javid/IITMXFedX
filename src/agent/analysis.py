"""Runs the causal engine over everything retrieved so far."""

from __future__ import annotations

from src.causal import CausalAnalysis, CausalEngine
from src.config import InvestigationConfig
from src.facts.extract import extract_facts
from src.schemas.evidence import EvidenceStore
from src.schemas.signal import AbnormalSignal


def analyse_incident(signal: AbnormalSignal, evidence_store: EvidenceStore, config: InvestigationConfig) -> CausalAnalysis:
    """Deterministic: the same evidence always gives the same analysis."""
    items = evidence_store.all_items()
    snapshot = signal.metrics_snapshot or {}
    try:
        claimed = float(snapshot["error_rate"]) if snapshot.get("error_rate") is not None else None
    except (TypeError, ValueError):
        claimed = None
    recovered = bool(snapshot.get("auto_resolved") or snapshot.get("recovered") or str(signal.tags.get("state", "")).lower() in {"resolved", "ok", "recovered"})
    engine = CausalEngine(weak_ceiling=config.weak_evidence_confidence_ceiling, min_sources=config.min_independent_sources_for_high_confidence)
    return engine.analyse(
        extract_facts(items), service=signal.service, signal_text=f"{signal.title}\n{signal.description}", signal_time=signal.timestamp,
        claimed_error_rate=claimed, claims_recovery=recovered, queried={item.tool_name for item in items},
    )
