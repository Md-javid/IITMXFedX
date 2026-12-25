"""Turns masked evidence items into typed facts."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Iterable

from src.facts.effects import audit_effects, diff_effects
from src.facts.model import ChangeFact, ConditionFact, DependencyFact, Effect, FactSet, MetricFact, ReferenceFact, SymptomFact
from src.facts.text import identifiers, product_versions
from src.facts.timeutil import parse_timestamp
from src.schemas.evidence import EvidenceItem
from src.security.injection_guard import PromptInjectionGuard

_BAD_HEALTH_RE = re.compile(r"(?i)degrad|outage|disrupt|incident|down\b|unavailable|unhealthy|impair|major|partial")
_GENERIC_DIRS = frozenset(
    "src app apps lib libs config configs conf models model dags dag sql infra terraform k8s kubernetes helm deploy deployment deployments "
    "composer manifests charts migrations schemas schema pipelines jobs services service scripts main common shared core platform dbt".split()
)

_guard = PromptInjectionGuard()


def extract_facts(items: Iterable[EvidenceItem]) -> FactSet:
    """Build the fact set for everything retrieved so far."""
    facts = FactSet()
    for item in items:
        data = item.structured_data
        for problem in data.get("problems") or []:
            entry = f"{problem.get('file')}: {problem.get('error')}"
            if entry not in facts.unreadable:
                facts.unreadable.append(entry)
        if data.get("available") is False or item.artifact_type.endswith("_unavailable"):
            if item.tool_name not in facts.unavailable:
                facts.unavailable.append(item.tool_name)
            continue
        if item.tool_name == "incident_history_tool":
            _from_documents(item, facts)
            continue  # Past incidents inform the reviewer. They are not evidence about this one.
        if not item.artifact_type.endswith("_empty"):
            facts.healthy_sources.add(item.source_system)
        if item.tool_name == "logs_tool":
            _from_logs(item, facts)
        elif item.tool_name == "metrics_tool":
            _from_metrics(item, facts)
        elif item.tool_name == "repo_git_tool":
            _from_commits(item, facts)
            _from_files(item, data.get("files"), facts)
        elif item.tool_name == "schema_registry_tool":
            _from_schemas(item, facts)
            _from_samples(item, facts)
        elif item.tool_name == "cloud_config_tool":
            _from_cloud(item, facts)
            _from_files(item, data.get("documents"), facts)
    for index, change in enumerate(facts.changes, start=1):
        change.id = f"CF-{index:02d}"
    for index, condition in enumerate(facts.conditions, start=1):
        condition.id = f"CN-{index:02d}"
    return facts


def _from_logs(item: EvidenceItem, facts: FactSet) -> None:
    data = item.structured_data
    for name in data.get("other_services_with_errors") or {}:
        facts.services_with_errors.setdefault(str(name), item.evidence_id)
    entries = [e for e in data.get("entries") or [] if isinstance(e, dict)]
    for entry in entries:
        when = parse_timestamp(entry.get("timestamp"))
        if when and (facts.last_log is None or when > facts.last_log):
            facts.last_log = when
        if entry.get("upstream_service"):
            edge = DependencyFact(str(entry["upstream_service"]), str(entry.get("service") or data.get("service_filter") or ""), item.evidence_id)
            if edge.downstream and not any((d.upstream, d.downstream) == (edge.upstream, edge.downstream) for d in facts.dependencies):
                facts.dependencies.append(edge)
    groups = data.get("error_groups")
    if groups is None:  # Live connectors return entries only.
        from src.tools.logs_tool import _error_groups

        groups = [{k: v for k, v in g.items() if k != "_rows"} for g in _error_groups(entries)]
    for group in groups:
        sample = str(group.get("sample") or group.get("template") or "")
        matching = next((e for e in entries if str(e.get("message", ""))[:600] == sample and str(e.get("service") or "") == str(group.get("service") or "")), {})
        key = (str(group.get("service") or ""), str(group.get("template") or ""))
        if any((s.service, s.template) == key for s in facts.symptoms):
            continue
        extra = {k: v for k, v in matching.items() if k not in {"timestamp", "level", "service", "message", "log_file", "line", "stack", "cloud_change"}}
        context = str(matching.get("stack") or "")
        if extra:
            context += "\n" + json.dumps(extra, default=str)[:800]
        facts.symptoms.append(
            SymptomFact(
                service=key[0], level=str(group.get("level") or "ERROR"), template=key[1], sample=sample, count=int(group.get("count") or 1),
                first=parse_timestamp(group.get("first")), last=parse_timestamp(group.get("last")), evidence_id=item.evidence_id,
                stack=context.strip(), upstream=str(matching.get("upstream_service") or ""),
                untrusted_directive="[NEUTRALIZED" in sample or _guard.neutralize_directives(sample) != sample,
            )
        )


def _from_metrics(item: EvidenceItem, facts: FactSet) -> None:
    data = item.structured_data
    for raw in [*(data.get("series") or []), *(data.get("related_breaches") or [])]:
        if any((m.name, m.service) == (raw.get("metric_name"), raw.get("service")) for m in facts.metrics):
            continue
        facts.metrics.append(
            MetricFact(
                name=str(raw.get("metric_name")), service="" if raw.get("service") == "unknown_service" else str(raw.get("service") or ""),
                baseline=float(raw.get("baseline") or 0), peak=float(raw.get("peak") or 0), latest=float(raw.get("latest") or 0),
                threshold=raw.get("threshold"), onset=parse_timestamp(raw.get("breach_onset")), sustained=bool(raw.get("sustained_breach")),
                recovered=bool(raw.get("recovered_to_baseline")), evidence_id=item.evidence_id, unit=str(raw.get("unit") or ""),
                lower_is_worse=bool(raw.get("lower_is_worse")), declared=raw.get("threshold") is not None and not raw.get("threshold_inferred"),
            )
        )


def _component_from_paths(paths: list[str]) -> str:
    for path in paths:
        for part in path.split("/")[:-1]:
            if part.lower() not in _GENERIC_DIRS and not part.startswith("."):
                return part
    return ""


def _from_commits(item: EvidenceItem, facts: FactSet) -> None:
    for raw in item.structured_data.get("commits") or []:
        paths = [str(p) for p in raw.get("files_changed") or []]
        sha, message, diff = str(raw.get("sha") or ""), str(raw.get("message") or ""), str(raw.get("diff") or "")
        if any(c.source == "commit" and c.ref == sha[:8] and c.title == message for c in facts.changes):
            continue
        effects = diff_effects(diff, paths) if diff.strip() else _effects_from_message(message, paths)
        facts.changes.append(
            ChangeFact(
                id="", source="commit", ref=sha[:8] or "unattributed", title=message.splitlines()[0][:160] if message else "",
                when=parse_timestamp(raw.get("deployed_at")) or parse_timestamp(raw.get("timestamp")),
                component=str(raw.get("service") or raw.get("component") or _component_from_paths(paths)), actor=str(raw.get("author") or ""),
                evidence_id=item.evidence_id, paths=tuple(paths), effects=effects, text=f"{message}\n{' '.join(paths)}\n{diff}",
                quote=effects[0].quote if effects else (message.splitlines()[0] if message else ""),
            )
        )


def _effects_from_message(message: str, paths: list[str]) -> list[Effect]:
    """A commit without a retrievable diff still says which kind of file it touched."""
    out: list[Effect] = []
    for path in paths or [""]:
        lower = path.lower()
        if re.search(r"(?:^|/)(?:docs?|tests?)/|\.(?:md|rst)$", lower):
            continue
        kind = (
            "sql_logic_changed" if lower.endswith(".sql") else
            "version_changed" if re.search(r"requirements|package\.json|pom\.xml|go\.mod|dockerfile", lower) else
            "config_value_changed" if re.search(r"\.(?:ya?ml|tf|toml|ini|conf|env|properties|json)$", lower) else
            "code_logic_changed" if lower else ""
        )
        if kind:
            out.append(Effect(kind, target=path, quote=message.splitlines()[0] if message else path, path=path))
    return out


def _from_files(item: EvidenceItem, files: Any, facts: FactSet) -> None:
    for name, text in (files or {}).items() if isinstance(files, dict) else ():
        if not any(r.file == name for r in facts.references):
            facts.references.append(ReferenceFact(str(name), str(text)[:20_000], frozenset(identifiers(str(text)[:20_000])), item.evidence_id))


def _from_documents(item: EvidenceItem, facts: FactSet) -> None:
    """Notices, tickets and messages supplied with the incident, which may confirm what an error says."""
    for record in item.structured_data.get("incidents") or []:
        text = str(record.get("body") or "")
        if text and not re.search(r"(?i)\bpost-?mortem\b|\brunbook\b", f"{record.get('incident_id')} {text[:400]}"):
            facts.notices.append(ReferenceFact(str(record.get("incident_id")), text, frozenset(identifiers(text) | product_versions(text)), item.evidence_id))


def _from_samples(item: EvidenceItem, facts: FactSet) -> None:
    """Compare the supplied data files with their own header and with earlier files of the same series."""
    samples = [s for s in item.structured_data.get("samples") or [] if s.get("columns")]
    earlier: dict[str, dict[str, Any]] = {}
    for sample in sorted(samples, key=lambda s: str(s.get("file"))):
        name = str(sample["file"]).rsplit("/", 1)[-1]
        series = re.sub(r"\d+", "#", name)
        previous = earlier.get(series)
        if sample.get("malformed_rows"):
            row = sample["malformed"][0]
            facts.conditions.append(
                ConditionFact(
                    "", "malformed_input", name, "MALFORMED", None, item.evidence_id, name,
                    f"{sample['malformed_rows']} of {sample['rows']} rows in {name} do not match its header: line {row['line']} has {row['fields']} fields and the header has {len(sample['columns'])}",
                )
            )
        if previous and previous["columns"] != sample["columns"]:
            gone = [c for c in previous["columns"] if c not in sample["columns"]]
            new = [c for c in sample["columns"] if c not in previous["columns"]]
            what = " and ".join(p for p in (f"no longer has {', '.join(gone)}" if gone else "", f"adds {', '.join(new)}" if new else "") if p) or "has its columns in a different order"
            facts.conditions.append(
                ConditionFact("", "input_columns_changed", name, "CHANGED", None, item.evidence_id, name, f"{name} {what}, compared with {str(previous['file']).rsplit('/', 1)[-1]}")
            )
        earlier[series] = sample


def _from_schemas(item: EvidenceItem, facts: FactSet) -> None:
    for subject in item.structured_data.get("subjects") or []:
        name = str(subject.get("subject"))
        transitions = subject.get("transitions")
        if transitions is None:
            transitions = [{**(subject.get("latest_diff") or {}), "updated_at": subject.get("latest_updated_at")}]
        for step in transitions:
            effects: list[Effect] = []
            renamed = {r["from"]: r["to"] for r in step.get("likely_renames") or []}
            for field_name in step.get("removed_fields") or []:
                if field_name in renamed:
                    effects.append(Effect("field_renamed", field_name, field_name, renamed[field_name], field_name))
                else:
                    effects.append(Effect("field_removed", field_name, field_name, None, field_name))
            for change in step.get("changed_fields") or []:
                effects.append(Effect("field_type_changed", str(change.get("field")), str(change.get("previous")), str(change.get("current")), str(change.get("field"))))
            for field_name in step.get("newly_required_fields") or []:
                effects.append(Effect("field_required", field_name, "optional", "required", field_name))
            if not effects:
                continue
            version = step.get("to_version")
            facts.changes.append(
                ChangeFact(
                    id="", source="schema", ref=f"version {version}" if version is not None else "latest version", title=f"Schema '{name}'",
                    when=parse_timestamp(step.get("updated_at")), component=name, evidence_id=item.evidence_id, effects=effects,
                    text=f"{name} " + " ".join(f"{e.target} {e.before} {e.after}" for e in effects), quote=name,
                    consumers=tuple(str(c) for c in subject.get("consumers") or []),
                )
            )


def _from_cloud(item: EvidenceItem, facts: FactSet) -> None:
    data = item.structured_data

    def label(raw: dict[str, Any]) -> str:
        method = str(raw.get("method_name") or raw.get("action") or raw.get("event") or "")
        return method.rsplit(".", 1)[-1] if " " not in method else method

    def add(source: str, raw: dict[str, Any], effects: list[Effect], title: str, component: str, ref: str) -> None:
        when = next((w for k in ("timestamp", "changed_at", "applied_at", "updated_at", "deployed_at", "time", "at", "date", "started_at", "created_at") if (w := parse_timestamp(raw.get(k)))), None)
        text = json.dumps({k: v for k, v in raw.items() if k not in {"actor", "changed_by", "author"}}, default=str)
        if any(c.source == source and c.text == text for c in facts.changes):
            return
        facts.changes.append(
            ChangeFact(
                id="", source=source, ref=ref, title=title[:200], when=when, component=component, evidence_id=item.evidence_id,
                actor=str(raw.get("actor") or raw.get("changed_by") or raw.get("author") or ""),
                principal=str(raw.get("affected_principal") or raw.get("principal") or raw.get("member") or ""),
                effects=effects, text=text, quote=next((e.quote for e in effects if e.quote), title)[:240],
            )
        )

    for raw in data.get("audit_events") or []:
        method = str(raw.get("method_name") or raw.get("action") or raw.get("event") or "administrative action")
        add("audit", raw, audit_effects(raw), str(raw.get("summary") or raw.get("details") or method), str(raw.get("resource") or raw.get("name") or ""), label(raw) or str(raw.get("field") or "administrative action"))
    for raw in data.get("config_diffs") or []:
        name = str(raw.get("resource") or raw.get("name") or raw.get("service") or raw.get("component") or "")
        add("config", raw, audit_effects(raw), str(raw.get("summary") or raw.get("change") or raw.get("field") or "configuration change"), name, str(raw.get("field") or raw.get("setting") or raw.get("key") or "configuration"))
    for raw in data.get("feature_flags") or []:
        when_keys = {"changed_at", "updated_at", "timestamp"} & set(raw)
        if not when_keys:
            continue
        name = str(raw.get("name") or raw.get("flag") or raw.get("key") or "flag")
        after = str(raw.get("after", raw.get("value", raw.get("enabled", "")))).lower()
        kind = "enabled" if after in {"on", "true", "enabled", "100", "100%"} else "disabled"
        effect = Effect(kind, name, None if raw.get("before") is None else str(raw["before"]), after, name)
        add("flag", raw, [effect], f"Feature flag {name}", str(raw.get("service") or raw.get("component") or ""), name)
    for raw in data.get("deployments") or []:
        name = str(raw.get("service") or raw.get("name") or raw.get("resource") or "")
        version = str(raw.get("version") or raw.get("image") or raw.get("revision") or raw.get("to_version") or "")
        previous = raw.get("previous_version") or raw.get("from_version")
        if not version:
            continue
        add("deployment", raw, [Effect("version_changed", name or version, None if previous is None else str(previous), version, version)], f"Deployment of {name} {version}".strip(), name, version)

    for raw in data.get("service_health") or []:
        status = str(raw.get("status") or raw.get("state") or "")
        if not _BAD_HEALTH_RE.search(status):
            continue
        name = str(raw.get("service") or raw.get("name") or raw.get("product") or "cloud service")
        region = str(raw.get("region") or raw.get("location") or "")
        facts.conditions.append(
            ConditionFact(
                "", "platform_degraded", name, status, parse_timestamp(raw.get("started_at") or raw.get("since") or raw.get("timestamp") or raw.get("begin")),
                item.evidence_id, status, f"{name}{f' in {region}' if region else ''} reported {status}" + (f": {raw['description']}" if raw.get("description") else ""),
                parse_timestamp(raw.get("ended_at") or raw.get("end") or raw.get("resolved_at")),
            )
        )
    for raw in data.get("certificates") or []:
        expiry = parse_timestamp(raw.get("not_after") or raw.get("expires_at") or raw.get("expiry") or raw.get("valid_until"))
        status = str(raw.get("status") or "")
        if re.search(r"(?i)expired|invalid|revoked", status) or (expiry and _latest(item) and expiry <= _latest(item)):  # type: ignore[operator]
            name = str(raw.get("domain") or raw.get("name") or "certificate")
            facts.conditions.append(ConditionFact("", "certificate_expired", name, status or "EXPIRED", expiry, item.evidence_id, name, f"certificate {raw.get('name') or name} for {name} expired" + (f" at {raw.get('not_after')}" if raw.get("not_after") else "")))
    for raw in data.get("quotas") or []:
        usage = _number(raw.get("usage", raw.get("used", raw.get("current"))))
        limit = _number(raw.get("limit", raw.get("quota", raw.get("max"))))
        if usage is not None and limit and usage >= 0.98 * limit:
            name = str(raw.get("name") or raw.get("metric") or raw.get("quota_metric") or "quota")
            facts.conditions.append(ConditionFact("", "quota_exhausted", name, "AT_LIMIT", parse_timestamp(raw.get("timestamp")), item.evidence_id, name, f"{name} usage {usage:g} of limit {limit:g}"))
    for raw in data.get("dependencies") or []:
        upstream, downstream = str(raw.get("upstream") or raw.get("from") or ""), str(raw.get("downstream") or raw.get("to") or "")
        if upstream and downstream:
            facts.dependencies.append(DependencyFact(upstream, downstream, item.evidence_id))
    for raw in data.get("resources") or []:
        for consumer in raw.get("downstream_consumers") or []:
            facts.dependencies.append(DependencyFact(str(raw.get("name") or ""), str(consumer), item.evidence_id))


def _latest(item: EvidenceItem) -> datetime | None:
    stamps = [parse_timestamp(e.get("timestamp")) for e in item.structured_data.get("audit_events") or []]
    return max((s for s in stamps if s), default=None)


def _number(value: Any) -> float | None:
    try:
        return float(str(value).replace(",", "").rstrip("%"))
    except (TypeError, ValueError):
        return None
