"""Stage 3: Diagnose. States the cause, proves each claim against retrieved evidence, and says what is not known."""

from __future__ import annotations

import json
import re
import textwrap
from typing import Any

from src.agent.analysis import analyse_incident
from src.agent.llm_client import LLMClient
from src.agent.prompts import DIAGNOSE_PROMPT
from src.causal import CausalAnalysis, Candidate
from src.causal.describe import lower_first, relative_time, telling_line
from src.config import InvestigationConfig
from src.facts.text import identifiers
from src.facts.timeutil import iso
from src.knowledge import load_catalog
from src.schemas.diagnosis import CitationVerificationReport, DiagnosisResult
from src.schemas.enums import (
    EpistemicStatus,
    FailureDomain,
    HypothesisStatus,
    RiskLevel,
    Severity,
    normalize_failure_domain,
)
from src.schemas.evidence import EvidenceStore
from src.schemas.hypothesis import InvestigationResult
from src.schemas.signal import AbnormalSignal, DetectionResult
from src.security.injection_guard import PromptInjectionGuard


class EvidenceCitationVerifier:
    """Programmatically enforces Rule 4 (Mandatory Evidence Citations).

    Verifies that every evidence_id referenced in root cause, causal chain,
    timeline, and alternative hypotheses corresponds to a real tool retrieval
    stored in EvidenceStore during the current run.
    """

    @staticmethod
    def verify_and_sanitize(
        diagnosis_payload: dict[str, Any],
        evidence_store: EvidenceStore,
    ) -> tuple[dict[str, Any], CitationVerificationReport]:
        valid_ids = evidence_store.all_ids()
        checked = 0
        valid_count = 0
        invalid_removed: list[str] = []
        unverified_flagged: list[str] = list(diagnosis_payload.get("unverified_claims") or [])

        def _filter_ids(ids: Any, claim_label: str) -> list[str]:
            nonlocal checked, valid_count
            if not isinstance(ids, list):
                return []
            kept: list[str] = []
            for raw_id in ids:
                eid = str(raw_id)
                checked += 1
                if eid in valid_ids:
                    valid_count += 1
                    if eid not in kept:
                        kept.append(eid)
                else:
                    invalid_removed.append(eid)
                    evidence_store.record_security_event(
                        event_type="INVALID_CITATION_BLOCKED",
                        severity=RiskLevel.HIGH,
                        tool_name="citation_verifier",
                        description=(
                            f"Removed unverifiable evidence_id '{eid}' cited in '{claim_label}'."
                        ),
                        matched_patterns=[eid],
                    )
            return kept

        cleaned = dict(diagnosis_payload)

        # 1. Root cause citations
        rc_ids = _filter_ids(cleaned.get("root_cause_evidence_ids"), "primary_root_cause")
        cleaned["root_cause_evidence_ids"] = rc_ids
        if not rc_ids:
            msg = "Primary root cause lacks verifiable retrieved evidence_id citations."
            if msg not in unverified_flagged:
                unverified_flagged.append(msg)

        # 2. Causal chain citations (every link MUST retain >= 1 valid evidence_id)
        sanitized_chain: list[dict[str, Any]] = []
        for idx, link in enumerate(cleaned.get("causal_chain") or []):
            if not isinstance(link, dict):
                continue
            kept = _filter_ids(link.get("evidence_ids"), f"causal_chain[{idx}]")
            if kept:
                link_copy = dict(link)
                link_copy["evidence_ids"] = kept
                link_copy["step_order"] = len(sanitized_chain) + 1
                sanitized_chain.append(link_copy)
            else:
                desc = str(link.get("description", "causal step"))[:120]
                unverified_flagged.append(f"Dropped uncited causal link: {desc}")
        cleaned["causal_chain"] = sanitized_chain

        # 3. Timeline citations (every event MUST retain >= 1 valid evidence_id)
        sanitized_timeline: list[dict[str, Any]] = []
        for idx, ev in enumerate(cleaned.get("incident_timeline") or []):
            if not isinstance(ev, dict):
                continue
            kept = _filter_ids(ev.get("evidence_ids"), f"incident_timeline[{idx}]")
            if kept:
                ev_copy = dict(ev)
                ev_copy["evidence_ids"] = kept
                sanitized_timeline.append(ev_copy)
            else:
                summary = str(ev.get("summary", "timeline event"))[:120]
                unverified_flagged.append(f"Dropped uncited timeline event: {summary}")
        cleaned["incident_timeline"] = sanitized_timeline

        # 4. Alternative hypotheses citations
        sanitized_alts: list[dict[str, Any]] = []
        for idx, alt in enumerate(cleaned.get("alternative_hypotheses") or []):
            if not isinstance(alt, dict):
                continue
            alt_copy = dict(alt)
            alt_copy["evidence_ids"] = _filter_ids(
                alt.get("evidence_ids"), f"alternative_hypotheses[{idx}]"
            )
            sanitized_alts.append(alt_copy)
        cleaned["alternative_hypotheses"] = sanitized_alts

        # Penalize confidence if fabricated citations were stripped
        if invalid_removed:
            orig_conf = float(cleaned.get("confidence_score", 0.5))
            penalized = max(0.10, round(orig_conf - 0.15 * len(invalid_removed), 3))
            cleaned["confidence_score"] = penalized
            cleaned["confidence_rationale"] = (
                f"{cleaned.get('confidence_rationale', '')} "
                f"[Citation Verifier penalized confidence by {round(orig_conf - penalized, 3)} "
                f"after stripping {len(invalid_removed)} unverifiable citation(s): {invalid_removed}.]"
            ).strip()

        cleaned["unverified_claims"] = unverified_flagged
        all_cited = bool(rc_ids) and not invalid_removed and (
            len(sanitized_chain) > 0 or not cleaned.get("is_true_incident", True)
        )

        report = CitationVerificationReport(
            total_citations_checked=checked,
            valid_citations=valid_count,
            invalid_citations_removed=invalid_removed,
            unverified_claims_flagged=unverified_flagged,
            all_claims_cited=all_cited,
        )
        return cleaned, report

    @staticmethod
    def verify_claims(payload: dict[str, Any], evidence_store: EvidenceStore, *, own_names: set[str]) -> tuple[dict[str, Any], int, int, list[str]]:
        """Check that quotes occur verbatim in the evidence they cite, and that the cause names nothing the evidence does not.

        An existing evidence id proves only that something was retrieved. This proves that it says what is claimed.
        """
        def text_of(evidence_id: str) -> str:
            item = evidence_store.get(evidence_id)
            if item is None:
                return ""
            return _flat(f"{item.summary}\n{item.content}\n{json.dumps(item.structured_data, default=str, ensure_ascii=False)}")

        quotes, verified = [], 0
        for quote in payload.get("evidence_quotes") or []:
            haystack = text_of(str(quote.get("evidence_id")))
            needle = _flat(str(quote.get("quote") or ""))
            escaped = _flat(json.dumps(str(quote.get("quote") or ""), ensure_ascii=False)[1:-1])
            ok = bool(needle) and (needle in haystack or escaped in haystack)
            verified += ok
            quotes.append({**quote, "verified": ok})
        cited = " ".join(text_of(e) for e in payload.get("root_cause_evidence_ids") or []).lower()
        known = {n.lower() for n in own_names}
        retrieved = {e.lower() for e in evidence_store.all_ids()}  # A model may cite inside the sentence. An invented id is still reported.
        terms = sorted(
            t for t in identifiers(str(payload.get("primary_root_cause") or ""))
            if t not in cited and t not in retrieved and t not in known and not any(t in n or n in t for n in known)
        )
        return {**payload, "evidence_quotes": quotes}, len(quotes), verified, terms


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


class RootCauseDiagnoser:
    """Stage 3 component. The causal engine decides; a language model, when configured, reviews and may lower confidence."""

    def __init__(self, llm_client: LLMClient, config: InvestigationConfig) -> None:
        self.llm_client = llm_client
        self.config = config
        self.guard = PromptInjectionGuard()
        self.llm_client.register_local_handler("stage_3_diagnose", self._analytical_diagnose)

    def diagnose(
        self,
        signal: AbnormalSignal,
        detection: DetectionResult,
        investigation: InvestigationResult,
        evidence_store: EvidenceStore,
        *,
        reviewer_feedback: str | None = None,
    ) -> DiagnosisResult:
        """Produce a diagnosis whose every claim has been checked against retrieved evidence."""
        context = {"signal": signal, "detection": detection, "investigation": investigation, "evidence_store": evidence_store, "config": self.config}
        engine_payload = self._analytical_diagnose(context)
        model_payload: dict[str, Any] | None = None
        response = self.llm_client.generate_json(
            stage="stage_3_diagnose",
            system_prompt=DIAGNOSE_PROMPT.system_prompt,
            user_prompt=self._prompt(signal, detection, investigation, evidence_store, engine_payload, reviewer_feedback) if self.llm_client.uses_model else "",
            local_context=context,
        )
        if response.source == "model":
            model_payload = dict(response.parsed_json)

        own_names = {signal.service, str(engine_payload.get("fault_service") or "")}
        payload, report = EvidenceCitationVerifier.verify_and_sanitize(engine_payload, evidence_store)
        payload, checked, verified, unsupported = EvidenceCitationVerifier.verify_claims(payload, evidence_store, own_names=own_names)
        report.quotes_checked, report.quotes_verified, report.unsupported_terms = checked, verified, unsupported
        if model_payload is not None:
            payload, report = self._merge_model_review(payload, report, model_payload, evidence_store, own_names)
        payload["citation_verification"] = report.model_dump(mode="json")
        return DiagnosisResult.model_validate(payload)

    # ------------------------------------------------------------------ language model review

    def _prompt(
        self, signal: AbnormalSignal, detection: DetectionResult, investigation: InvestigationResult, evidence_store: EvidenceStore,
        engine: dict[str, Any], reviewer_feedback: str | None,
    ) -> str:
        analysis = {k: engine[k] for k in ("primary_root_cause", "failure_domain", "analysis_status", "confidence_score", "root_cause_evidence_ids", "missing_evidence")}
        analysis["candidates"] = [{k: c[k] for k in ("candidate_id", "description", "score", "verdict", "reasons")} for c in engine["cause_candidates"][:6]]
        return DIAGNOSE_PROMPT.user_template.format(
            signal_json=self.guard.wrap_untrusted(signal.model_dump(mode="json", exclude={"raw_payload"}), "SIGNAL"),
            detection_json=self.guard.wrap_untrusted(detection.model_dump(mode="json"), "DETECTION"),
            engine_json=self.guard.wrap_untrusted(analysis, "CAUSAL_ANALYSIS"),
            reviewer_feedback=self.guard.wrap_untrusted(reviewer_feedback or "None", "REVIEWER_FEEDBACK"),
            wrapped_evidence="\n\n".join(e.wrapped_for_llm[:7000] for e in evidence_store.all_items()) or "(No evidence items retrieved)",
            missing_sources=json.dumps(investigation.missing_sources),
        )

    def _merge_model_review(
        self, payload: dict[str, Any], report: CitationVerificationReport, model: dict[str, Any], evidence_store: EvidenceStore, own_names: set[str]
    ) -> tuple[dict[str, Any], CitationVerificationReport]:
        """Fold a model's opinion in without letting it overrule evidence.

        A model can lower confidence, raise an alternative or name missing evidence. It cannot raise confidence, replace
        an established cause or cite evidence that was never retrieved.
        """
        checked, model_report = EvidenceCitationVerifier.verify_and_sanitize(
            {k: v for k, v in model.items() if k in {"primary_root_cause", "root_cause_evidence_ids", "causal_chain", "confidence_score", "alternative_hypotheses", "is_true_incident"}},
            evidence_store,
        )
        _, _, _, unsupported = EvidenceCitationVerifier.verify_claims(checked, evidence_store, own_names=own_names)
        statement = " ".join(str(model.get("primary_root_cause") or "").split())[:900]
        domain = normalize_failure_domain(str(model.get("failure_domain") or "unknown"))
        family = {payload["failure_domain"], payload["canonical_class"], *payload["contributing_domains"]}
        agrees = domain in family
        notes: list[str] = []
        if model_report.invalid_citations_removed:
            notes.append(f"Cited evidence that was never retrieved: {', '.join(model_report.invalid_citations_removed)}.")
        if not checked.get("root_cause_evidence_ids"):
            notes.append("Gave no valid citation for its root cause.")
        if unsupported:
            notes.append(f"Named items that do not occur in the cited evidence: {', '.join(unsupported[:5])}.")
        accepted = bool(statement) and not notes
        notes += [textwrap.shorten(n, 400, placeholder=" …") for n in (model.get("objections") or []) if isinstance(n, str)][:3]
        if not agrees:
            notes.append(f"Classified the failure as '{domain}', which differs from the evidence-based class '{payload['failure_domain']}'.")

        try:
            model_confidence = float(checked.get("confidence_score", payload["confidence_score"]))
        except (TypeError, ValueError):
            model_confidence = payload["confidence_score"]
        settled = payload["analysis_status"] in {"determined", "false_alarm"}
        lowered = min(payload["confidence_score"], max(model_confidence, 0.6 if settled else 0.1))
        if lowered < payload["confidence_score"]:
            payload["confidence_rationale"] += f" Lowered from {payload['confidence_score']:.2f} to {lowered:.2f} after the model review."
            payload["confidence_score"] = round(lowered, 2)
            if payload["epistemic_status"] == EpistemicStatus.HIGH_CONFIDENCE.value and lowered < 0.8:
                payload["epistemic_status"] = EpistemicStatus.MODERATE_CONFIDENCE.value
        if accepted and not agrees:
            payload["alternative_hypotheses"].append(
                {
                    "hypothesis_id": "MODEL-01", "statement": statement, "status": HypothesisStatus.INCONCLUSIVE.value,
                    "rationale": "Raised by the language model with valid citations. The causal analysis does not support it more than the stated cause.",
                    "evidence_ids": checked["root_cause_evidence_ids"],
                }
            )
        payload["model_review"] = {
            "model": self.llm_client.resolved_model_version, "statement": statement or "(no statement)", "failure_domain": domain,
            "agrees_with_engine": agrees, "accepted": accepted, "notes": notes,
        }
        report.total_citations_checked += model_report.total_citations_checked
        report.valid_citations += model_report.valid_citations
        report.invalid_citations_removed += model_report.invalid_citations_removed
        return payload, report

    # ------------------------------------------------------------------ deterministic diagnosis

    @staticmethod
    def _analytical_diagnose(context: dict[str, Any]) -> dict[str, Any]:
        signal: AbnormalSignal = context["signal"]
        detection: DetectionResult = context["detection"]
        investigation: InvestigationResult = context["investigation"]
        store: EvidenceStore = context["evidence_store"]
        analysis = analyse_incident(signal, store, context["config"])

        is_incident = analysis.status != "false_alarm"
        severity = Severity.NONE if not is_incident else detection.severity if detection.severity != Severity.NONE else Severity.P3
        catalog = load_catalog()
        mechanism = analysis.mechanism
        lead_mechanism = catalog.get(analysis.leading.mechanism_id) if analysis.leading and analysis.leading.mechanism_id else mechanism
        domain = analysis.domain
        canonical = next((m.canonical_class for m in catalog.mechanisms if m.domain == domain), domain)
        evidence_ids = _root_cause_evidence(analysis)
        if not evidence_ids:
            evidence_ids = [e.evidence_id for e in store.all_items() if e.structured_data.get("available", True)][:2] or [e.evidence_id for e in store.all_items()][:1]

        unverified: list[str] = []
        if is_incident and analysis.status not in {"determined"}:
            unverified.append(f"What triggered the failure in '{analysis.fault_service}' is not established.")
        if analysis.leading and analysis.leading.kind == "symptom" and is_incident:
            unverified.append("No retrieved change explains the failure. The stated condition may have a cause outside the retrieved evidence.")
        if any(e.injection_detected for e in store.all_items()):
            unverified.append("Some retrieved text contained instructions aimed at this agent. They were treated as data and ignored.")
        excluded = [s for s in analysis.facts.symptoms if s.untrusted_directive]
        if excluded:
            unverified.append(f"{len(excluded)} log message(s) containing such instructions were left out of the causal analysis.")

        return {
            "is_true_incident": is_incident,
            "failure_domain": domain,
            "severity": severity.value,
            "epistemic_status": _epistemic_status(analysis).value,
            "primary_root_cause": _root_cause_statement(analysis, signal),
            "root_cause_evidence_ids": evidence_ids,
            "causal_chain": _causal_chain(analysis, signal),
            "incident_timeline": [t.model_dump(mode="json") for t in investigation.timeline],
            "confidence_score": analysis.confidence,
            "confidence_rationale": " ".join(analysis.rationale) + " This is a heuristic score, not a probability.",
            "alternative_hypotheses": _alternatives(analysis, investigation),
            "unverified_claims": unverified,
            "missing_evidence": [
                {"artifact_needed": g.artifact, "source_system": g.source, "why_needed": g.why, "impact_on_confidence": g.impact} for g in analysis.gaps
            ],
            "analysis_status": analysis.status,
            "canonical_class": canonical,
            "contributing_domains": _contributing(analysis, domain),
            "mechanism": lead_mechanism.id if lead_mechanism and is_incident else "",
            "mechanism_title": lead_mechanism.title if lead_mechanism and is_incident else "",
            "fault_service": analysis.fault_service,
            "onset": {"timestamp": iso(analysis.onset), "determined_by": analysis.onset_source, "evidence_id": analysis.onset_evidence_id},
            "root_cause_change": _change_record(analysis.leading),
            "evidence_quotes": _quotes(analysis),
            "cause_candidates": [
                {
                    "candidate_id": c.key, "kind": c.kind, "description": c.description, "occurred_at": iso(c.when), "relative_to_onset": relative_time(c.when, analysis.onset),
                    "score": max(0.0, min(1.0, c.score)), "timing": c.timing, "scope": c.scope, "mechanism": min(1.0, c.mechanism), "verdict": c.verdict,
                    "reasons": c.reasons, "evidence_ids": c.evidence_ids,
                } for c in analysis.candidates[:20]
            ],
        }


def _epistemic_status(analysis: CausalAnalysis) -> EpistemicStatus:
    if analysis.status == "false_alarm":
        return EpistemicStatus.FALSE_ALARM_VERIFIED
    if analysis.status == "contradictory":
        return EpistemicStatus.CONFLICTING_EVIDENCE
    if analysis.status in {"competing", "inconclusive"} or analysis.confidence < 0.6:
        return EpistemicStatus.LOW_CONFIDENCE_NEEDS_DATA
    return EpistemicStatus.HIGH_CONFIDENCE if analysis.confidence >= 0.8 else EpistemicStatus.MODERATE_CONFIDENCE


def _error_quote(analysis: CausalAnalysis, limit: int = 220) -> str:
    text = telling_line(analysis.symptom, analysis.mechanism)
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0]


_SYSTEM = {
    "audit": "audit log", "config": "configuration history", "commit": "commit history", "schema": "schema registry", "flag": "feature flag history", "deployment": "deployment history",
}


def _root_cause_statement(analysis: CausalAnalysis, signal: AbnormalSignal) -> str:
    """One paragraph a reviewer can act on: what changed, when, and how that produced the error."""
    service, fault, lead = signal.service, analysis.fault_service, analysis.leading
    quote = _error_quote(analysis)
    error = f' The error was: "{quote}".' if quote else ""
    title = lower_first(analysis.mechanism.title) if analysis.mechanism else ""
    spread = f" '{service}' failed because it depends on '{fault}'." if fault != service else ""

    if analysis.status == "false_alarm":
        recovered = next((m for m in analysis.metrics if m.recovered), None)
        detail = f" {recovered.name} peaked at {recovered.peak:g} and returned to {recovered.latest:g}." if recovered else ""
        return f"False alarm. The alert on '{service}' was a brief change that recovered on its own.{detail} No errors were logged."
    if analysis.status == "contradictory":
        return f"The cause cannot be established because the evidence contradicts itself. {' '.join(analysis.contradictions)}" + error
    if lead is None:
        return f"The cause could not be established. '{service}' is failing, but the retrieved evidence does not show why." + error
    if analysis.status == "competing":
        rivals = [c for c in analysis.candidates if c.verdict in {"leading", "competing"} and c.kind != "symptom"][:3]
        options = " ".join(f"({chr(97 + i)}) {c.description}, {relative_time(c.when, analysis.onset)}." for i, c in enumerate(rivals))
        return f"The cause is narrowed down but not settled. {len(rivals)} changes fit almost equally well: {options}" + error
    if lead.kind == "symptom":
        if analysis.status in {"determined", "probable"}:
            return f"{lead.description}.{error} No retrieved change explains it, so what triggered it is not known.{spread}"
        shown = f"'{fault}' is failing" + (f" ({title})" if title else "")
        return f"The cause could not be established. {shown}, but no retrieved change made before the failure explains it.{error}"
    when = relative_time(lead.when, analysis.onset)
    if analysis.status == "inconclusive":
        return f"The cause could not be established. The closest match is: {lead.description}, {when}. The evidence does not show that it produced the failure.{error}"
    prefix = "" if analysis.status == "determined" else "Most likely cause: "
    effect = f" This led to a failure in '{fault}': {title}." if title else f" '{fault}' then began to fail."
    systems = dict.fromkeys(_SYSTEM.get(c.change.source, c.change.source) for c in lead.linked if c.change and lead.change and c.change.source != lead.change.source)
    linked = f" The {' and the '.join(systems)} also record{'s' if len(systems) == 1 else ''} this change." if systems else ""
    return f"{prefix}{lead.description}, {when}.{linked}{effect}{error}{spread}"


def _root_cause_evidence(analysis: CausalAnalysis) -> list[str]:
    ids: list[str] = []
    if analysis.leading:
        ids += analysis.leading.evidence_ids
        for linked in analysis.leading.linked:
            ids += linked.evidence_ids
    if analysis.status == "competing":
        ids += [e for c in analysis.candidates if c.verdict == "competing" for e in c.evidence_ids]
    if analysis.symptom:
        ids.append(analysis.symptom.evidence_id)
    ids += [s.evidence_id for _, s in analysis.hops]
    ids += [m.evidence_id for m in analysis.metrics if m.sustained or m.recovered][:1] or [m.evidence_id for m in analysis.metrics][:1]
    ids += analysis.contradiction_evidence_ids
    return list(dict.fromkeys(e for e in ids if e))


def _causal_chain(analysis: CausalAnalysis, signal: AbnormalSignal) -> list[dict[str, Any]]:
    links: list[tuple[str, str, str, Any, list[str]]] = []
    lead = analysis.leading
    settled = analysis.status in {"determined", "probable"}
    if lead and lead.kind != "symptom" and settled:
        component = lead.change.component if lead.change else lead.condition.component if lead.condition else analysis.fault_service
        links.append(("TRIGGER", component or analysis.fault_service, lead.description, lead.when, lead.evidence_ids))
    for index, (name, symptom) in enumerate(analysis.hops):
        label = "PROPAGATION" if index < len(analysis.hops) - 1 or (links and len(analysis.hops) == 1) else "IMPACT"
        repeat = f" Seen {symptom.count} times." if symptom.count > 1 else ""
        links.append((label if settled else "OBSERVATION", name, f"{' '.join(symptom.sample.split())[:300]}{repeat}", symptom.first, [symptom.evidence_id]))
    for metric in [m for m in analysis.metrics if m.sustained or m.recovered][:2]:
        state = "and has not recovered" if metric.sustained else "and later recovered"
        links.append(("SYMPTOM" if settled else "OBSERVATION", metric.service or signal.service, f"{metric.name} moved from {metric.baseline:g} to {metric.peak:g} {state}.", metric.onset, [metric.evidence_id]))
    return [
        {"step_order": i, "stage_label": label, "component": component, "description": text, "timestamp": iso(when), "evidence_ids": ids}
        for i, (label, component, text, when, ids) in enumerate(links, start=1)
    ]


def _alternatives(analysis: CausalAnalysis, investigation: InvestigationResult) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    status = {"refuted": HypothesisStatus.REFUTED, "unrelated": HypothesisStatus.REFUTED, "not_applicable": HypothesisStatus.REFUTED}
    for candidate in analysis.candidates:
        if candidate.kind == "symptom" or candidate.verdict in {"leading", "same_cause"}:
            continue
        out.append(
            {
                "hypothesis_id": candidate.key, "statement": candidate.description, "status": status.get(candidate.verdict, HypothesisStatus.INCONCLUSIVE).value,
                "rationale": " ".join(candidate.reasons), "evidence_ids": candidate.evidence_ids,
            }
        )
    covered = {c.domain for c in analysis.candidates if c.verdict in {"leading", "competing"}} | {analysis.domain}
    for hypothesis in investigation.hypotheses:
        if hypothesis.failure_domain in covered or hypothesis.failure_domain == FailureDomain.UNKNOWN.value or any(hypothesis.statement == a["statement"] for a in out):
            continue
        out.append(
            {
                "hypothesis_id": hypothesis.hypothesis_id, "statement": hypothesis.statement, "status": hypothesis.status.value,
                "rationale": hypothesis.reasoning_notes[-1] if hypothesis.reasoning_notes else "Not supported by the retrieved evidence.",
                "evidence_ids": list(dict.fromkeys(hypothesis.supporting_evidence_ids + hypothesis.refuting_evidence_ids)),
            }
        )
    return out[:10]


def _contributing(analysis: CausalAnalysis, domain: str) -> list[str]:
    """Other classes the incident belongs to, for example a schema change that surfaced as a data-quality failure."""
    found: list[str] = []
    if analysis.status == "false_alarm":
        return found
    if analysis.mechanism:
        found.append(analysis.mechanism.domain)
    effect = analysis.leading.effect if analysis.leading else None
    if effect and (effect.kind.startswith(("limit_", "config_")) or effect.kind in {"endpoint_changed", "schedule_changed", "logging_increased", "retention_changed", "cache_removed", "resource_deleted", "network_rule_changed", "enabled", "disabled"}):
        found.append(FailureDomain.INFRA_CONFIG_DRIFT.value)
    return [d for d in dict.fromkeys(found) if d != domain]


def _change_record(lead: Candidate | None) -> dict[str, Any] | None:
    if lead is None or lead.change is None:
        return None
    change, effect = lead.change, lead.effect
    consumers = list(change.consumers) or [c for item in lead.linked if item.change for c in item.change.consumers]
    return {
        "source": change.source, "reference": change.ref, "title": change.title, "component": change.component, "effect": effect.kind if effect else "unknown",
        "target": effect.target if effect else "", "before": effect.before if effect else None, "after": effect.after if effect else None,
        "path": (effect.path if effect else "") or (change.paths[0] if change.paths else ""), "principal": change.principal, "consumers": consumers,
        "occurred_at": iso(change.when), "evidence_id": change.evidence_id,
    }


def _quotes(analysis: CausalAnalysis) -> list[dict[str, Any]]:
    quotes: list[dict[str, Any]] = []
    lead = analysis.leading
    for candidate in ([lead, *lead.linked] if lead and lead.kind != "symptom" else []):
        source = candidate.change or candidate.condition
        text = (candidate.effect.quote if candidate.effect and candidate.effect.quote else source.quote) if source else ""
        if text:
            quotes.append({"claim": candidate.description, "quote": text, "evidence_id": candidate.evidence_ids[0]})
    for name, symptom in analysis.hops:
        quote = telling_line(symptom, analysis.mechanism)[:240]
        if quote:
            quotes.append({"claim": f"'{name}' was failing", "quote": quote, "evidence_id": symptom.evidence_id})
    for metric in [m for m in analysis.metrics if m.sustained or m.recovered][:1]:
        quotes.append({"claim": f"{metric.name} left its normal range", "quote": metric.name, "evidence_id": metric.evidence_id})
    return quotes
