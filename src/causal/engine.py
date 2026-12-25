"""Causal engine: which observed change or condition best explains the observed failure?

Each candidate is scored on three independent questions, and every answer is recorded:

* timing     did it happen before the failure, and how close to it?
* scope      does it touch the failing component, or something the error names?
* mechanism  can this kind of change produce this kind of symptom?

A change made after the failure began is refuted, whatever else it matches. The score is a heuristic for ranking and for
deciding when to say "not enough evidence". It is not a probability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from src.causal.describe import describe_change, describe_effect, lower_first, relative_time
from src.facts.model import ChangeFact, ConditionFact, Effect, FactSet, MetricFact, SymptomFact
from src.facts.text import identifiers, mentions, product_versions, resource_name, shared_identifiers, similar_names
from src.facts.timeutil import humanize, parse_timestamp
from src.knowledge import Mechanism, MechanismCatalog, load_catalog
from src.schemas.enums import FailureDomain

W_TIMING, W_SCOPE, W_MECHANISM = 0.25, 0.30, 0.45
DETERMINED = 0.62
PROBABLE = 0.45
MARGIN = 0.08
AFTER_TOLERANCE = timedelta(minutes=2)
BACKGROUND = timedelta(minutes=60)
LINK_WINDOW = timedelta(hours=24)
MAX_HOPS = 3

_SCHEMA = FailureDomain.SCHEMA_DATA_CONTRACT.value
_SQL = FailureDomain.SQL_TRANSFORMATION_ERROR.value
_AUTH = FailureDomain.AUTH_IAM_CONNECTIVITY.value
_INFRA = FailureDomain.INFRA_CONFIG_DRIFT.value
_CODE = FailureDomain.APP_FRAMEWORK_DEFECT.value
_PIPE = FailureDomain.DATA_PIPELINE_FAILURE.value

_EFFECT_CLASS: dict[str, str] = {
    "field_removed": _SCHEMA, "field_renamed": _SCHEMA, "field_type_changed": _SCHEMA, "field_required": _SCHEMA,
    "sql_logic_changed": _SQL, "join_changed": _SQL, "dedup_removed": _SQL, "filter_changed": _SQL, "partition_filter_removed": _SQL, "index_removed": _SQL,
    "permission_removed": _AUTH, "identity_changed": _AUTH, "credential_changed": _AUTH, "network_rule_changed": _AUTH,
    "code_logic_changed": _CODE, "schedule_changed": _PIPE, "table_locked": _SQL,
}
# Effects whose own nature names the failure class. For settings, the class comes from how the failure shows itself.
_CLASS_DEFINING = frozenset(_EFFECT_CLASS) - {"schedule_changed"}

_FAILURE_METRIC_RE = re.compile(r"(?i)error|fail|5xx|50\d|success|availab|reject|exception|crash|restart|denied|invalid|dropped")
_GENERIC_NAMES = frozenset("default production staging service services server client system project cluster database table value event events order orders data message messages request requests error errors".split())
_SETTING_FILLER = frozenset("size value name type enabled config default service the and for per count number total level mode key".split())
_HEALTHY_CLAIM_RE = re.compile(r"(?i)recovered|resolved|auto[- ]?resolved|back to normal")


def _describes(text: str, setting: str) -> bool:
    """True when an error speaks of a setting in words: "larger than the max message size" and `max.message.bytes`."""
    words = [w for w in re.split(r"[^a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", setting).lower()) if len(w) >= 3 and w not in _SETTING_FILLER]
    if len(set(words)) < 2 or "/" in setting:
        return False
    stems = [re.escape(re.sub(r"(?:imum|s)$", "", w)) for w in dict.fromkeys(words)]
    lowered = text.lower()
    return any(re.search(rf"\b{a}\w*\W+(?:\w+\W+){{0,2}}{b}", lowered) for i, a in enumerate(stems) for b in stems[i + 1:])


@dataclass
class Candidate:
    """One possible cause with its scores and the reasons behind them."""

    key: str
    kind: str  # change | condition | symptom
    description: str
    when: datetime | None
    score: float
    timing: float
    scope: float
    mechanism: float
    verdict: str = "considered"
    mechanism_id: str = ""
    effect: Effect | None = None
    change: ChangeFact | None = None
    condition: ConditionFact | None = None
    reasons: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    domain: str = FailureDomain.UNKNOWN.value
    linked: list["Candidate"] = field(default_factory=list)


@dataclass
class Gap:
    """Evidence that is missing and what it would settle."""

    artifact: str
    source: str
    why: str
    impact: str


@dataclass
class CausalAnalysis:
    status: str  # determined | competing | probable | inconclusive | contradictory | false_alarm
    confidence: float
    service: str
    fault_service: str
    onset: datetime | None
    onset_source: str
    onset_evidence_id: str
    symptom: SymptomFact | None
    mechanism: Mechanism | None
    leading: Candidate | None
    candidates: list[Candidate]
    hops: list[tuple[str, SymptomFact]]
    contradictions: list[str]
    contradiction_evidence_ids: list[str]
    gaps: list[Gap]
    metrics: list[MetricFact]
    facts: FactSet
    rationale: list[str]
    next_services: list[str]

    @property
    def domain(self) -> str:
        if self.status == "false_alarm":
            return FailureDomain.FALSE_ALARM_TRANSIENT.value
        if self.leading:
            return self.leading.domain
        return self.mechanism.domain if self.mechanism else FailureDomain.UNKNOWN.value


class CausalEngine:
    """Ranks candidate causes for one incident. Stateless and deterministic."""

    def __init__(self, catalog: MechanismCatalog | None = None, *, weak_ceiling: float = 0.55, min_sources: int = 2) -> None:
        self.catalog = catalog or load_catalog()
        self.weak_ceiling = weak_ceiling
        self.min_sources = min_sources

    def analyse(
        self, facts: FactSet, *, service: str, signal_text: str = "", signal_time: str | None = None,
        claimed_error_rate: float | None = None, claims_recovery: bool = False, queried: set[str] | None = None,
    ) -> CausalAnalysis:
        services = self._focus_chain(facts, service)
        fault_service = services[-1]
        metrics = self._own_metrics(facts, service)
        onset, onset_source, onset_ev = self._onset(facts, services, metrics, signal_time)
        strengths, symptom = self._mechanisms(facts, services, onset, metrics, signal_text)
        mechanism = max(strengths, key=lambda m: strengths[m], default=None)
        mechanism_obj = self.catalog.get(mechanism) if mechanism else None

        context = self._error_context(facts, services, symptom, signal_text)
        candidates = [self._score_change(c, facts, services, onset, strengths, context) for c in facts.changes]
        candidates += [self._score_condition(c, facts, services, onset, strengths, context) for c in facts.conditions]
        self._link(candidates)
        candidates.sort(key=lambda c: c.score, reverse=True)
        hops = self._hops(facts, services, onset)
        symptom, mechanism_obj = self._at_fault(hops, fault_service, symptom, mechanism_obj)
        intrinsic = self._intrinsic_candidate(symptom, mechanism_obj, services, facts, onset)
        confirmed_by = self._confirm_from_notices(intrinsic, facts, context)

        contradictions, contra_ids = self._contradictions(facts, metrics, service, claimed_error_rate, claims_recovery)
        gaps = self._gaps(facts, mechanism_obj, fault_service, service, queried or set())
        sources = len(facts.healthy_sources) + (1 if confirmed_by else 0)
        base = dict(
            service=service, fault_service=fault_service, onset=onset, onset_source=onset_source, onset_evidence_id=onset_ev, symptom=symptom,
            mechanism=mechanism_obj, hops=hops, contradictions=contradictions, contradiction_evidence_ids=contra_ids, metrics=metrics, facts=facts,
            next_services=self._unexplored_upstreams(facts, services),
        )

        if self._is_false_alarm(facts, metrics, services, claims_recovery, contradictions):
            for candidate in candidates:
                candidate.verdict = "not_applicable"
                candidate.reasons.append("No lasting failure was observed, so no change needs to be blamed.")
            recovered = [m.name for m in metrics if m.recovered]
            confidence = min(0.95, 0.74 + 0.06 * min(3, sources))
            rationale = [
                f"{', '.join(recovered) or 'Every metric'} returned to its normal range and stayed there.",
                "No error or fatal log entries were found in the window.",
            ]
            return CausalAnalysis(status="false_alarm", confidence=round(confidence, 2), leading=None, candidates=candidates, gaps=[], rationale=rationale, **base)  # type: ignore[arg-type]

        viable = [c for c in candidates if c.verdict not in {"refuted", "unrelated"}]
        top = viable[0] if viable else None
        rival = next((c for c in viable[1:] if top and c not in top.linked), None)
        margin = (top.score - rival.score) if top and rival else (top.score if top else 0.0)
        leading, status, rationale = top, "inconclusive", []

        if top and top.score >= DETERMINED and margin >= MARGIN:
            status = "determined"
        elif top and top.score >= DETERMINED and rival:
            status = "competing"
            rationale.append(f"Two causes fit almost equally well: {top.key} ({top.score:.2f}) and {rival.key} ({rival.score:.2f}).")
        elif intrinsic and intrinsic.score >= DETERMINED and not (top and top.score >= DETERMINED):
            leading, status = intrinsic, "determined" if intrinsic.score >= 0.8 else "probable"
            rationale.append("The failure itself identifies the faulty condition; no retrieved change explains it better.")
        elif top and top.score >= PROBABLE:
            status = "probable" if margin >= MARGIN and top.mechanism >= 0.4 else "competing" if rival and margin < MARGIN else "inconclusive"
        if status == "inconclusive":
            leading = top if top and top.score >= PROBABLE else intrinsic or top
        if contradictions:
            status = "contradictory"

        for candidate in viable:
            if candidate is leading:
                candidate.verdict = "leading"
            elif leading and candidate in leading.linked:
                candidate.verdict = "same_cause"
            elif status == "competing" and top and top.score - candidate.score < MARGIN:
                candidate.verdict = "competing"
            else:
                candidate.verdict = "less_likely"
        if intrinsic:
            candidates.append(intrinsic)
            intrinsic.verdict = "leading" if leading is intrinsic else "consistent"

        confidence = self._confidence(status, leading, margin, sources, gaps, contradictions, rationale)
        if status in {"determined"} and leading and leading.kind == "change":
            gaps = [g for g in gaps if g.artifact.startswith("Readable copy")] if confidence >= 0.8 else gaps
        return CausalAnalysis(status=status, confidence=confidence, leading=leading, candidates=candidates, gaps=gaps, rationale=rationale, **base)  # type: ignore[arg-type]

    # ------------------------------------------------------------------ where did it fail?

    def _focus_chain(self, facts: FactSet, service: str) -> list[str]:
        """Follow the failure upstream: from the alerting service to the furthest service that is itself failing."""
        chain = [service]
        for _ in range(MAX_HOPS):
            current = chain[-1]
            own = [s for s in facts.symptoms if self._belongs(s, current) and not s.untrusted_directive]
            nxt = None
            for name in self._upstream_names(facts, own, current):
                if any(similar_names(name, seen) for seen in chain):
                    continue
                errors = [s for s in facts.symptoms if s.service and similar_names(s.service, name) and s.level != "WARN" and not s.untrusted_directive]
                if errors and self._not_later(errors, own):
                    nxt = errors[0].service
                    break
            if nxt is None:
                break
            chain.append(nxt)
        return chain

    @staticmethod
    def _belongs(symptom: SymptomFact, service: str) -> bool:
        return not symptom.service or similar_names(symptom.service, service)

    @staticmethod
    def _not_later(upstream: list[SymptomFact], own: list[SymptomFact]) -> bool:
        first_up = min((s.first for s in upstream if s.first), default=None)
        first_own = min((s.first for s in own if s.first), default=None)
        return first_up is None or first_own is None or first_up <= first_own + timedelta(minutes=5)

    @staticmethod
    def _upstream_names(facts: FactSet, own: list[SymptomFact], current: str) -> list[str]:
        names: list[str] = []
        text = "\n".join(f"{s.sample}\n{s.stack}" for s in own)
        for symptom in own:
            if symptom.upstream:
                names.append(symptom.upstream)
        names += [d.upstream for d in facts.dependencies if similar_names(d.downstream, current)]
        others = {s.service for s in facts.symptoms if s.service} | set(facts.services_with_errors)
        names += [name for name in sorted(others) if mentions(name, text)]
        return list(dict.fromkeys(n for n in names if n and not similar_names(n, current)))

    def _unexplored_upstreams(self, facts: FactSet, chain: list[str]) -> list[str]:
        own = [s for s in facts.symptoms if any(self._belongs(s, name) for name in chain)]
        names = self._upstream_names(facts, own, chain[-1])
        logged = {s.service for s in facts.symptoms if s.service}
        return [n for n in names if any(similar_names(n, e) for e in facts.services_with_errors) and not any(similar_names(n, l) for l in logged)]

    def _hops(self, facts: FactSet, services: list[str], onset: datetime | None) -> list[tuple[str, SymptomFact]]:
        hops = []
        for name in reversed(services):
            own = [s for s in facts.symptoms if self._belongs(s, name) and not s.untrusted_directive and (s.service or name == services[0])]
            own = [s for s in own if not self._is_background(s, onset)] or own
            if own:
                hops.append((name, min(own, key=lambda s: (s.level == "WARN", s.first is None, s.first.timestamp() if s.first else 0.0))))
        return hops

    # ------------------------------------------------------------------ when did it start?

    def _at_fault(
        self, hops: list[tuple[str, SymptomFact]], fault_service: str, symptom: SymptomFact | None, mechanism: Mechanism | None
    ) -> tuple[SymptomFact | None, Mechanism | None]:
        """Describe the failure by the error of the service that is at fault, not by what its callers saw."""
        own = next((s for name, s in hops if name == fault_service), None)
        if own is None or own is symptom or (symptom is not None and self._belongs(symptom, fault_service) and symptom.service):
            return symptom, mechanism
        matches = self.catalog.match(f"{own.sample}\n{own.stack}")
        return (own, matches[0][0]) if matches else (symptom, mechanism)

    @staticmethod
    def _own_metrics(facts: FactSet, service: str) -> list[MetricFact]:
        own = [m for m in facts.metrics if not m.service or similar_names(m.service, service)]
        return own or facts.metrics

    def _onset(
        self, facts: FactSet, services: list[str], metrics: list[MetricFact], signal_time: str | None
    ) -> tuple[datetime | None, str, str]:
        breached = [m for m in metrics if m.onset and (m.sustained or m.recovered)]
        sustained = [m for m in breached if m.sustained] or breached
        metric = min(sustained, key=lambda m: m.onset, default=None)  # type: ignore[arg-type,return-value]
        errors = [s for s in facts.symptoms if s.first and not s.untrusted_directive and any(self._belongs(s, name) for name in services)]
        strong = [s for s in errors if s.level != "WARN"] or errors
        if metric:
            recent = [s for s in strong if metric.onset - BACKGROUND <= s.first <= metric.onset]  # type: ignore[operator]
            if recent:
                first = min(recent, key=lambda s: s.first)  # type: ignore[arg-type,return-value]
                return first.first, f"first error in {first.service or services[0]}", first.evidence_id
            return metric.onset, f"{metric.name} left its normal range", metric.evidence_id
        if strong:
            first = min(strong, key=lambda s: s.first)  # type: ignore[arg-type,return-value]
            return first.first, f"first error in {first.service or services[0]}", first.evidence_id
        return parse_timestamp(signal_time), "alert time", ""

    @staticmethod
    def _is_background(symptom: SymptomFact, onset: datetime | None) -> bool:
        return bool(onset and symptom.first and symptom.first < onset - BACKGROUND)

    # ------------------------------------------------------------------ how did it fail?

    def _mechanisms(
        self, facts: FactSet, services: list[str], onset: datetime | None, metrics: list[MetricFact], signal_text: str
    ) -> tuple[dict[str, float], SymptomFact | None]:
        """Weigh failure mechanisms by where they were seen. The service at the root of the chain counts most."""
        strengths: dict[str, float] = {}
        best: tuple[float, SymptomFact] | None = None
        for depth, name in enumerate(reversed(services)):
            weight = 1.0 if depth == 0 else 0.55
            own = [s for s in facts.symptoms if self._belongs(s, name) and not s.untrusted_directive and not self._is_background(s, onset)]
            earliest = min((s.first for s in own if s.first), default=None)
            for symptom in own:
                factor = weight * (1.0 if symptom.level != "WARN" else 0.9) * (1.1 if symptom.first and symptom.first == earliest else 1.0)
                matches = self.catalog.match(f"{symptom.sample}\n{symptom.stack}")
                for mechanism, strength in matches:
                    strengths[mechanism.id] = max(strengths.get(mechanism.id, 0.0), strength * factor)
                rank = (matches[0][1] if matches else 0.3) * factor + (0.0 if symptom.level == "WARN" else 0.2)
                if best is None or rank > best[0]:
                    best = (rank, symptom)
        if not strengths:
            for metric in metrics:
                if metric.sustained:
                    for mechanism, strength in self.catalog.match(metric.name):
                        strengths[mechanism.id] = max(strengths.get(mechanism.id, 0.0), strength * 0.6)
            for mechanism, strength in self.catalog.match(signal_text):
                strengths[mechanism.id] = max(strengths.get(mechanism.id, 0.0), strength * 0.5)
        return strengths, best[1] if best else None

    def _error_context(self, facts: FactSet, services: list[str], symptom: SymptomFact | None, signal_text: str) -> dict[str, object]:
        texts = [f"{s.sample}\n{s.stack}" for s in facts.symptoms if not s.untrusted_directive and any(self._belongs(s, n) for n in services)]
        metric_names = [m.name for m in facts.metrics if m.sustained]
        text = "\n".join(texts + metric_names) or signal_text
        own_names = {n.lower() for n in services}
        return {"text": text, "ids": {i for i in identifiers(text) if i not in own_names}}

    # ------------------------------------------------------------------ scoring

    @staticmethod
    def _timing(when: datetime | None, onset: datetime | None) -> tuple[float, str, bool]:
        if when is None or onset is None:
            return 0.5, "Its time relative to the failure is unknown.", False
        gap = onset - when
        if gap < -AFTER_TOLERANCE:
            return 0.0, f"It happened {humanize(gap)} after the failure began, so it cannot be the cause.", True
        hours = max(0.0, gap.total_seconds() / 3600)
        for limit, value in ((1, 1.0), (6, 0.9), (24, 0.8), (72, 0.6), (336, 0.4)):
            if hours <= limit:
                return value, f"It happened {humanize(gap)} before the failure began.", False
        return 0.2, f"It happened {humanize(gap)} before the failure began, which is a long delay.", False

    def _scope(self, change: ChangeFact, facts: FactSet, services: list[str], context: dict[str, object]) -> tuple[float, str]:
        own_names = {n.lower() for n in services}
        touched = identifiers(" ".join([change.component, change.principal, " ".join(change.paths), " ".join(f"{e.target} {e.before or ''} {e.after or ''}" for e in change.effects)]))
        shared = sorted(shared_identifiers({t for t in touched if t not in own_names}, context["ids"]), key=len, reverse=True)  # type: ignore[arg-type]
        if shared:
            return 1.0, f"The error names '{shared[0]}', which this change touched."
        where = f"{change.component} {change.principal} {' '.join(change.paths)} {change.title}"
        short = resource_name(change.component)
        table = short.rsplit(".", 1)[-1]
        if len(table) >= 5 and table.lower() not in own_names | _GENERIC_NAMES and re.search(rf"(?i)(?<![\w-]){re.escape(table)}(?![\w-])", str(context["text"])):
            return 1.0, f"The error names '{table}', which this change touched."
        for name in reversed(services):
            if mentions(name, where) or similar_names(change.component, name) or similar_names(short, name):
                return 0.9, f"It was made to '{name}', which is failing."
        if any(similar_names(consumer, name) for consumer in change.consumers for name in services):
            return 0.85, f"'{services[-1]}' consumes '{change.component}'."
        value = next((str(e.after) for e in change.effects if re.fullmatch(r"\d{4,}", str(e.after or "")) and not re.fullmatch(r"(?:19|20)\d\d", str(e.after))), None)
        if value and re.search(rf"(?<![\d.]){value}(?![\d.])", str(context["text"])):
            return 1.0, f"The error contains the new value {value}."
        for reference in facts.references:
            used = shared_identifiers({t for t in touched if t not in own_names}, set(reference.names))
            if used and any(mentions(name, reference.file) or mentions(name, reference.text) for name in services):
                return 0.85, f"{reference.file} shows that '{services[-1]}' uses '{max(used, key=len)}', which this change touched."
        upstreams = {d.upstream for d in facts.dependencies if any(similar_names(d.downstream, n) for n in services)}
        if any(similar_names(change.component, u) for u in upstreams):
            return 0.7, f"'{change.component}' is a dependency of '{services[0]}'."
        described = next((e.target for e in change.effects if _describes(str(context["text"]), e.target)), None)
        elsewhere = {s.service for s in facts.symptoms if s.service} | {m.service for m in facts.metrics if m.service} | set(facts.services_with_errors)
        if described and not any(similar_names(short, other) for other in elsewhere):
            return 0.5, f"The error describes the setting '{described}', but no record links '{change.component or 'its resource'}' to '{services[-1]}'."
        if change.component and change.source in {"audit", "config", "flag", "deployment", "schema"}:
            return 0.1, f"It was made to '{change.component}', which has no observed link to the failing service."
        if change.component:
            return 0.25, f"It was made to '{change.component}', which has no observed link to the failing service."
        return 0.45, "It does not say which service it affects."

    def _mechanism_fit(self, effects: list[Effect], strengths: dict[str, float]) -> tuple[float, str, Effect | None]:
        if not effects:
            return 0.0, "", None
        if not strengths:
            return 0.35, "", effects[0]
        top = max(strengths.values())
        best: tuple[float, str, Effect | None] = (0.0, "", None)
        for effect in effects:
            for mechanism_id, strength in strengths.items():
                table = self.catalog.get(mechanism_id).explained_by  # type: ignore[union-attr]
                weight = table.get(effect.kind, table.get(effect.kind.split(".")[0], 0.0))
                if effect.kind.startswith("limit_set."):  # The new limit is known, but not whether it is lower than before.
                    weight = 0.8 * table.get(effect.kind.replace("limit_set.", "limit_lowered."), 0.0)
                value = weight * (0.6 + 0.4 * strength / top)
                if value > best[0]:
                    best = (value, mechanism_id, effect)
        return best if best[2] else (0.0, "", effects[0])

    def _score_change(
        self, change: ChangeFact, facts: FactSet, services: list[str], onset: datetime | None, strengths: dict[str, float], context: dict[str, object]
    ) -> Candidate:
        timing, timing_reason, refuted = self._timing(change.when, onset)
        scope, scope_reason = self._scope(change, facts, services, context)
        fit, mechanism_id, effect = self._mechanism_fit(change.effects, strengths)
        mechanism = self.catalog.get(mechanism_id) if mechanism_id else None
        if scope == 1.0 and change.effects and fit < 0.6:
            fit = 0.6
        score = W_TIMING * timing + W_SCOPE * scope + W_MECHANISM * fit
        reasons = [timing_reason, scope_reason]
        if not change.effects:
            reasons.append("It changes nothing that runs, such as documentation, tests or labels.")
        elif mechanism and effect:
            reasons.append(f"It {describe_effect(effect)}, which can cause: {lower_first(mechanism.title)}.")
        elif strengths:
            reasons.append("This kind of change is not known to produce the observed error.")
        else:
            reasons.append("The error is too general to say which kind of change could produce it.")
        verdict = "considered"
        if refuted:
            score, verdict = 0.0, "refuted"
        elif not change.effects:
            score, verdict = min(score, 0.15), "unrelated"
        elif scope <= 0.15:
            score, verdict = min(score, 0.30), "unrelated"
        elif fit == 0.0:
            score = min(score, 0.40)
        return Candidate(
            key=change.id, kind="change", description=describe_change(change, effect), when=change.when, score=round(score, 3), timing=timing, scope=scope,
            mechanism=round(fit, 2), verdict=verdict, mechanism_id=mechanism_id, effect=effect, change=change, reasons=reasons,
            evidence_ids=[change.evidence_id], domain=self._class_of(effect, mechanism),
        )

    def _class_of(self, effect: Effect | None, mechanism: Mechanism | None) -> str:
        """Failure class of a cause: schema, SQL, access and code changes name it; for settings the symptom does."""
        if effect is None:
            return mechanism.domain if mechanism else FailureDomain.UNKNOWN.value
        if effect.kind == "guard_removed" or effect.kind == "validation_changed":
            return _SQL if effect.path.lower().endswith((".sql", ".sqlx")) else _CODE if effect.path else (mechanism.domain if mechanism else _INFRA)
        if effect.kind == "version_changed":
            return _CODE
        if effect.kind in _CLASS_DEFINING:
            return _EFFECT_CLASS[effect.kind]
        if mechanism:
            return mechanism.domain
        return _EFFECT_CLASS.get(effect.kind, _INFRA)

    def _score_condition(
        self, condition: ConditionFact, facts: FactSet, services: list[str], onset: datetime | None, strengths: dict[str, float], context: dict[str, object]
    ) -> Candidate:
        fits = {
            "platform_degraded": {"platform_unavailable": 1.0, "platform_quota": 0.5, "upstream_failure": 0.85, "deadline_exceeded": 0.8, "connection_failed": 0.7, "orchestration_failure": 0.6, "upstream_data_missing": 0.4},
            "certificate_expired": {"tls_certificate_expiry": 1.0, "authentication_failed": 0.6, "connection_failed": 0.5},
            "quota_exhausted": {"platform_quota": 1.0, "rate_limited": 0.95, "deadline_exceeded": 0.4, "query_resources_exceeded": 0.7},
            "malformed_input": {"data_unexpected_values": 1.0, "type_mismatch": 0.9, "missing_field": 0.7, "unhandled_exception": 0.5, "data_volume_anomaly": 0.5},
            "input_columns_changed": {"missing_field": 1.0, "type_mismatch": 0.8, "data_unexpected_values": 0.8, "contract_incompatible": 1.0, "unhandled_exception": 0.5},
        }[condition.kind]
        timing, timing_reason, refuted = self._timing(condition.since, onset)
        if refuted and condition.since and onset and condition.since - onset <= timedelta(minutes=30):
            # Status pages lag the fault they report.
            timing, timing_reason, refuted = 0.8, f"It was reported {humanize(condition.since - onset)} after the failure began, within normal reporting delay.", False
        if condition.until and onset and condition.until < onset - AFTER_TOLERANCE:
            timing, timing_reason, refuted = 0.0, f"It ended {humanize(onset - condition.until)} before the failure began, so it cannot be the cause.", True
        text = str(context["text"])
        plain = re.sub(r"[^a-z0-9]", "", re.sub(r"(?i)\b(?:google|cloud|amazon|aws|azure|microsoft|service)\b", "", condition.component).lower())
        named = mentions(condition.component, text) or (len(plain) >= 4 and plain in re.sub(r"[^a-z0-9]", "", text.lower()))
        scope = 1.0 if named else 0.4
        top = max(strengths.values(), default=1.0)
        fit, mechanism_id = max(((fits.get(m, 0.0) * (0.6 + 0.4 * s / top), m) for m, s in strengths.items()), default=(0.35, ""))
        score = W_TIMING * timing + W_SCOPE * scope + W_MECHANISM * fit
        verdict = "considered"
        if refuted:
            score, verdict = 0.0, "refuted"
        elif not named and fit < 0.5:
            score, verdict = min(score, 0.3), "unrelated"
        domain = {
            "platform_degraded": FailureDomain.GCP_SERVICE_DEGRADATION.value, "quota_exhausted": FailureDomain.GCP_SERVICE_DEGRADATION.value,
            "malformed_input": FailureDomain.DATA_QUALITY_SOURCE.value, "input_columns_changed": _SCHEMA,
        }.get(condition.kind, "tls_certificate_expiry")
        reasons = [timing_reason, f"The error names '{condition.component}'." if named else f"The error does not name '{condition.component}'."]
        return Candidate(
            key=condition.id, kind="condition", description=condition.detail[:1].upper() + condition.detail[1:], when=condition.since, score=round(score, 3), timing=timing,
            scope=scope, mechanism=round(fit, 2), verdict=verdict, mechanism_id=mechanism_id, condition=condition, reasons=reasons,
            evidence_ids=[condition.evidence_id], domain=domain,
        )

    @staticmethod
    def _intrinsic_candidate(
        symptom: SymptomFact | None, mechanism: Mechanism | None, services: list[str], facts: FactSet, onset: datetime | None
    ) -> Candidate | None:
        """The failing condition itself, used when nothing that changed explains it."""
        if mechanism is None or symptom is None:
            return None
        if not mechanism.hits(f"{symptom.sample}\n{symptom.stack}"):
            # Only the alert's wording or a metric name suggested this. Neither shows how the service failed.
            return Candidate(
                key="OBSERVED", kind="symptom", description=f"{mechanism.title} in '{symptom.service or services[-1]}'", when=symptom.first or onset,
                score=round(0.5 * mechanism.intrinsic, 3), timing=1.0, scope=1.0, mechanism=round(0.5 * mechanism.intrinsic, 3), mechanism_id=mechanism.id,
                reasons=["The alert text or a metric name suggests this. The retrieved errors do not show it."], evidence_ids=[symptom.evidence_id], domain=mechanism.domain,
            )
        return Candidate(
            key="OBSERVED", kind="symptom", description=f"{mechanism.title} in '{symptom.service or services[-1]}'", when=symptom.first or onset,
            score=round(mechanism.intrinsic, 3), timing=1.0, scope=1.0, mechanism=mechanism.intrinsic, mechanism_id=mechanism.id,
            reasons=["This is what the error reports directly. It describes the failing condition, not necessarily what triggered it."],
            evidence_ids=[symptom.evidence_id], domain=mechanism.domain,
        )

    @staticmethod
    def _confirm_from_notices(intrinsic: Candidate | None, facts: FactSet, context: dict[str, object]) -> bool:
        """A supplied notice that names the same version or interface as the error is a second source for it."""
        if intrinsic is None:
            return False
        named = set(context["ids"]) | product_versions(str(context["text"]))  # type: ignore[call-overload]
        for notice in facts.notices:
            shared = {n for n in named & set(notice.names)}
            if shared:
                intrinsic.reasons.append(f"The supplied document '{notice.file}' also names '{max(shared, key=len)}'.")
                intrinsic.evidence_ids.append(notice.evidence_id)
                return True
        return False

    @staticmethod
    def _link(candidates: list[Candidate]) -> None:
        """Join records of one real-world change, for example a commit and the schema version it published."""
        changes = [c for c in candidates if c.kind == "change" and c.verdict == "considered" and c.change]
        for index, left in enumerate(changes):
            for right in changes[index + 1:]:
                a, b = left.change, right.change
                if a is None or b is None:
                    continue
                if a.source == b.source:
                    # Two entries for one operation, such as adding a secret version and disabling the one before it.
                    together = a.when and b.when and abs(a.when - b.when) <= timedelta(minutes=5) and a.actor and a.actor == b.actor
                    if together and a.source == "audit" and a.component and resource_name(a.component) == resource_name(b.component):
                        left.linked.append(right)
                        right.linked.append(left)
                    continue
                if a.when and b.when and abs(a.when - b.when) > LINK_WINDOW:
                    continue
                same_resource = bool(a.component) and resource_name(a.component).lower() == resource_name(b.component).lower() and a.when and b.when and abs(a.when - b.when) <= timedelta(minutes=30)
                if same_resource and {(e.kind, e.after) for e in a.effects} & {(e.kind, e.after) for e in b.effects}:
                    left.linked.append(right)
                    right.linked.append(left)
                    continue
                targets = [identifiers(" ".join(f"{e.target} {e.before or ''} {e.after or ''}" for e in c.effects)) for c in (a, b)]
                if shared_identifiers(targets[0], targets[1]) or shared_identifiers(targets[0], identifiers(b.text)) and shared_identifiers(targets[1], identifiers(a.text)):
                    left.linked.append(right)
                    right.linked.append(left)
        for candidate in changes:
            if candidate.linked:
                candidate.score = round(min(1.0, candidate.score + 0.04), 3)
                candidate.reasons.append(f"{', '.join(c.key for c in candidate.linked)} records the same change in another system.")

    # ------------------------------------------------------------------ checks on the whole picture

    def _contradictions(
        self, facts: FactSet, metrics: list[MetricFact], service: str, claimed_error_rate: float | None, claims_recovery: bool
    ) -> tuple[list[str], list[str]]:
        found: list[str] = []
        ids: list[str] = []
        errors = [s for s in facts.symptoms if s.level != "WARN" and self._belongs(s, service)]
        breached = [m for m in metrics if m.sustained]
        flat = metrics and not any(m.sustained or m.recovered for m in metrics)
        if claimed_error_rate and claimed_error_rate > 0.05 and flat and not errors:
            found.append(f"The alert claims an error rate of {claimed_error_rate:g}, but metrics stayed in their normal range and no errors were logged.")
            ids += [m.evidence_id for m in metrics]
        # A metric contradicts an error in the logs if it counts failures or has a limit that the team chose. A flat request rate does not.
        counting = [m for m in metrics if m.declared or _FAILURE_METRIC_RE.search(m.name)]
        if errors and flat and counting:
            found.append(f"Logs show {sum(s.count for s in errors)} error(s), but {counting[0].name} stayed in its normal range.")
            ids += [errors[0].evidence_id, counting[0].evidence_id]
        if claims_recovery and breached:
            found.append(f"The alert says it recovered, but {breached[0].name} is still outside its normal range.")
            ids.append(breached[0].evidence_id)
        return found, list(dict.fromkeys(ids))

    def _is_false_alarm(
        self, facts: FactSet, metrics: list[MetricFact], services: list[str], claims_recovery: bool, contradictions: list[str]
    ) -> bool:
        if contradictions or not metrics or any(m.sustained for m in metrics) or not any(m.recovered for m in metrics):
            return False
        if any(s.level != "WARN" for s in facts.symptoms if any(self._belongs(s, n) for n in services)):
            return False
        return "logs_tool" not in facts.unavailable and any("log" in s for s in facts.healthy_sources)

    def _gaps(self, facts: FactSet, mechanism: Mechanism | None, fault_service: str, service: str, queried: set[str]) -> list[Gap]:
        names = {
            "logs_tool": ("Error logs with stack traces for the incident window", "cloud_logging", "They show the exact error and the call that failed."),
            "metrics_tool": ("Error rate, latency and saturation metrics for the incident window", "cloud_monitoring", "They show when the failure began and whether it is still happening."),
            "repo_git_tool": ("Commits and deployments from the 72 hours before the failure", "git_repository", "They would confirm or rule out a recent code or configuration change."),
            "cloud_config_tool": ("Audit log, IAM policy and configuration history", "gcp_cloud_asset_and_iam", "They would confirm or rule out a permission, network or resource change."),
            "schema_registry_tool": ("Schema version history for the datasets involved", "schema_registry", "It would confirm or rule out a data-contract change."),
        }
        gaps = [Gap(artifact, source, why, "Without it, an alternative cause cannot be excluded.") for tool, (artifact, source, why) in names.items() if tool in facts.unavailable]
        for problem in facts.unreadable[:4]:
            gaps.append(Gap(f"Readable copy of {problem}", "evidence_bundle", "This file was supplied but could not be parsed.", "Its contents were not considered."))
        if mechanism:
            text = mechanism.needs[:1].upper() + mechanism.needs[1:]
            gaps.append(Gap(text, f"owner of {fault_service}", f"It separates possible causes of: {lower_first(mechanism.title)}.", "It would move this from likely to confirmed."))
        elif not gaps or not facts.symptoms:
            gaps.append(Gap(f"Detailed error output and stack trace from {fault_service}", "cloud_logging", "The retrieved errors do not say how the service failed.", "Without it, no cause can be identified."))
        else:
            gaps.append(Gap(f"Detailed error output and stack trace from {fault_service}", "cloud_logging", "The retrieved errors are too general to identify how the service failed.", "Without it, changes cannot be matched to the failure."))
        return gaps

    def _confidence(
        self, status: str, leading: Candidate | None, margin: float, sources: int, gaps: list[Gap], contradictions: list[str], rationale: list[str]
    ) -> float:
        """Heuristic confidence. Ceilings encode what each state of knowledge can support at most."""
        if leading is None:
            rationale.append("No candidate cause was found in the retrieved evidence.")
            return 0.2
        value = 0.33 + 0.5 * leading.score
        rationale.append(f"Best explanation scores {leading.score:.2f} (timing {leading.timing:.2f}, scope {leading.scope:.2f}, mechanism {leading.mechanism:.2f}).")
        value += 0.04 * min(3, max(0, sources - 1))
        rationale.append(f"{sources} independent source(s) returned usable data.")
        if leading.kind == "change" and margin >= 0.25:
            value += 0.05
            rationale.append("No other candidate comes close.")
        if leading.linked:
            value += 0.03
            rationale.append("The change is recorded in more than one system.")
        unavailable = sum(1 for g in gaps if g.artifact.startswith(("Error logs", "Error rate", "Commits", "Audit log")))
        if unavailable:
            value -= 0.04 * unavailable
            rationale.append(f"{unavailable} key source(s) were unavailable.")
        ceiling = {"determined": 0.95, "probable": 0.78, "competing": 0.58, "inconclusive": 0.42, "contradictory": 0.45}[status]
        if sources < self.min_sources:
            ceiling = min(ceiling, self.weak_ceiling)
            rationale.append("Only one source supports this, so confidence is capped.")
        if contradictions:
            rationale.append("The evidence contradicts itself: " + " ".join(contradictions))
        return round(max(0.1, min(ceiling, value)), 2)
