"""Typed facts. Every fact names the evidence item it came from and carries a verbatim quote."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Effect:
    """What a change did, in terms that failure mechanisms understand."""

    kind: str
    target: str = ""
    before: str | None = None
    after: str | None = None
    quote: str = ""
    path: str = ""


@dataclass
class ChangeFact:
    """A commit, schema version, audit event, configuration change, deployment or flag flip."""

    id: str
    source: str
    ref: str
    title: str
    when: datetime | None
    component: str
    evidence_id: str
    actor: str = ""
    principal: str = ""
    paths: tuple[str, ...] = ()
    effects: list[Effect] = field(default_factory=list)
    text: str = ""
    quote: str = ""
    consumers: tuple[str, ...] = ()


@dataclass
class ConditionFact:
    """A state that is a fault in itself: degraded platform, expired certificate, exhausted quota."""

    id: str
    kind: str
    component: str
    status: str
    since: datetime | None
    evidence_id: str
    quote: str
    detail: str = ""
    until: datetime | None = None


@dataclass
class SymptomFact:
    """A distinct error or warning message, with how often and when it occurred."""

    service: str
    level: str
    template: str
    sample: str
    count: int
    first: datetime | None
    last: datetime | None
    evidence_id: str
    stack: str = ""
    upstream: str = ""
    untrusted_directive: bool = False


@dataclass
class MetricFact:
    name: str
    service: str
    baseline: float
    peak: float
    latest: float
    threshold: float | None
    onset: datetime | None
    sustained: bool
    recovered: bool
    evidence_id: str
    unit: str = ""
    lower_is_worse: bool = False
    declared: bool = False  # The team set the threshold itself, so staying inside it says something about health.


@dataclass(frozen=True)
class DependencyFact:
    upstream: str
    downstream: str
    evidence_id: str


@dataclass(frozen=True)
class ReferenceFact:
    """A configuration or source file, and the names it refers to. It links a workload to the things it uses."""

    file: str
    text: str
    names: frozenset[str]
    evidence_id: str


@dataclass
class FactSet:
    changes: list[ChangeFact] = field(default_factory=list)
    conditions: list[ConditionFact] = field(default_factory=list)
    symptoms: list[SymptomFact] = field(default_factory=list)
    metrics: list[MetricFact] = field(default_factory=list)
    dependencies: list[DependencyFact] = field(default_factory=list)
    references: list[ReferenceFact] = field(default_factory=list)
    notices: list[ReferenceFact] = field(default_factory=list)
    healthy_sources: set[str] = field(default_factory=set)
    unavailable: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    services_with_errors: dict[str, str] = field(default_factory=dict)
    last_log: datetime | None = None
