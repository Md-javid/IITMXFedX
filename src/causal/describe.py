"""Plain-language descriptions of effects, changes and timing, built only from observed values."""

from __future__ import annotations

import re
from datetime import datetime

from src.facts.model import ChangeFact, Effect, SymptomFact
from src.facts.timeutil import humanize
from src.knowledge import Mechanism, load_catalog


def lower_first(text: str) -> str:
    """Start a phrase in lower case unless it opens with an acronym or a name such as TLS or BigQuery."""
    word = text.split(" ", 1)[0]
    return text if any(c.isupper() for c in word[1:]) else text[:1].lower() + text[1:]


def _clip(text: str | None, limit: int = 110) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def telling_line(symptom: SymptomFact | None, mechanism: Mechanism | None = None) -> str:
    """Pick the line of a multi-line error that says what went wrong, not the first line of its stack trace."""
    lines = [" ".join(line.split()) for line in (symptom.sample if symptom else "").splitlines() if line.strip()]
    if len(lines) < 2:
        return lines[0] if lines else ""

    def rank(line: str) -> tuple[int, int, int]:
        if re.match(r"(?i)traceback\b|(?:at|file|during handling)\s", line):
            return (0, 0, 0)
        return (mechanism.hits(line) if mechanism else 0, len(load_catalog().match(line)), 1 if re.match(r"^[\w.$]*(?:Error|Exception)\b", line) else 0)

    return max(lines, key=rank)


def describe_effect(effect: Effect) -> str:
    """Say what the change did, for example "lowered maximumPoolSize from 50 to 5"."""
    t, b, a = _clip(effect.target, 90), _clip(effect.before), _clip(effect.after)
    kind = effect.kind
    t = t or "a setting"
    if kind.startswith("limit_lowered") or kind == "cache_removed" and b and a:
        return f"lowered {t} from {b} to {a}" if b and a else f"lowered the limit on {t}"
    if kind.startswith("limit_set"):
        return f"set {t} to {a} (its earlier value is not recorded)"
    if kind.startswith("limit_raised"):
        return f"raised {t} from {b} to {a}" if b and a else f"raised {t}"
    fixed = {
        "permission_removed": f"removed {t}",
        "permission_granted": f"granted {t}",
        "field_renamed": f"renamed field {b or t} to {a}" if a else f"renamed field {t}",
        "field_removed": f"removed field {t}",
        "field_type_changed": f"changed the type of field {t} from {b} to {a}" if b and a else f"changed the type of field {t}",
        "field_required": f"made field {t} required",
        "version_changed": f"changed {t} from {b} to {a}" if b and a else f"changed {t} to {a}" if a else f"changed the version of {t}",
        "config_removed": f"removed setting {t}" + (f" (was {b})" if b else ""),
        "config_added": f"added setting {t} = {a}",
        "guard_removed": f"removed the guard `{b or t}`" + (f" in {t}" if b and t else ""),
        "validation_changed": f"changed validation `{b or t}`" + (f" to {a}" if a else ""),
        "dedup_removed": f"removed deduplication `{b}` in {t}",
        "partition_filter_removed": f"removed the filter `{b}` in {t}",
        "filter_changed": (f"changed the filter in {t} from `{b}` to `{a}`" if b and a else f"added the filter `{a}` in {t}" if a else f"removed the filter `{b}` in {t}"),
        "join_changed": f"changed the join in {t}" + (f" to `{a}`" if a else ""),
        "index_removed": f"dropped index {t}",
        "table_locked": f"altered or locked table {t}",
        "resource_deleted": f"deleted {t}",
        "resource_moved": f"moved {t}",
        "network_rule_changed": f"changed network rule {t}",
        "credential_changed": f"changed credential {t}",
        "enabled": f"enabled {t}",
        "disabled": f"disabled {t}",
        "sql_logic_changed": f"changed SQL logic in {t}" + (f" to `{a}`" if a else ""),
        "code_logic_changed": f"changed code in {t}",
    }
    if kind in fixed:
        return fixed[kind]
    if b and a:
        return f"changed {t} from {b} to {a}"
    return f"changed {t}" + (f" to {a}" if a else "")


def describe_change(change: ChangeFact, effect: Effect | None) -> str:
    """Name the change and its most relevant effect."""
    action = describe_effect(effect) if effect else "was made"
    where = f" in {effect.path}" if effect and effect.path and effect.target not in effect.path else ""
    if change.source == "commit":
        title = f' ("{_clip(change.title, 80)}")' if change.title else ""
        return f"Commit {change.ref}{title} {action}{where}"
    if change.source == "schema":
        return f"Schema '{change.component}' {change.ref} {action}"
    if change.source == "flag":
        return f"Feature flag {change.ref} was switched {'on' if effect and effect.kind == 'enabled' else 'off'}" + (f" for {change.component}" if change.component else "")
    if change.source == "deployment":
        return f"{change.title} {action}"
    who = f" for {change.principal}" if change.principal else ""
    if effect and (effect.before or effect.after):
        kind = "Access change" if effect.kind.startswith("permission_") else "Configuration change"
        return f"{kind} on {change.component or change.ref} {action}{who}"
    same = effect is not None and change.component and effect.target in change.component  # The action already names it.
    return f"Administrative action {change.ref} on {change.component or 'a resource'}{'' if same else ' ' + action}{who}" + (f" ({_clip(change.title, 140)})" if change.title else "")


def relative_time(when: datetime | None, onset: datetime | None) -> str:
    if when is None:
        return "at an unrecorded time"
    if onset is None:
        return f"at {when:%Y-%m-%d %H:%M} UTC"
    gap = onset - when
    if abs(gap.total_seconds()) < 60:
        return f"at {when:%H:%M} UTC, as the failure began"
    word = "before" if gap.total_seconds() > 0 else "after"
    return f"at {when:%Y-%m-%d %H:%M} UTC, {humanize(gap)} {word} the failure began"
