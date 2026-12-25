"""Classifies what a change did, from diffs, settings, SQL, audit events and schema transitions."""

from __future__ import annotations

import re
from typing import Any

from src.facts.model import Effect

_CODE_SUFFIXES = (".py", ".java", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".scala", ".kt", ".cs", ".php", ".rs", ".cpp", ".c", ".sh")
_MANIFEST_RE = re.compile(r"(?i)(?:requirements[^/]*\.txt|constraints[^/]*\.txt|pyproject\.toml|poetry\.lock|package(?:-lock)?\.json|pom\.xml|build\.(?:gradle|sbt)(?:\.kts)?|go\.mod|gemfile|cargo\.toml)$")
_INERT_PATH_RE = re.compile(r"(?i)(?:^|/)(?:docs?|tests?|__tests__|examples?|\.github/(?:issue|pull)[^/]*)/|(?:^|/)(?:readme|changelog|contributing|license|codeowners)[^/]*$|\.(?:md|rst|adoc)$|(?:^|/)test_[^/]+$|[._-](?:test|spec)\.\w+$")
_SCHEMA_PATH_RE = re.compile(r"(?i)schema|\.avsc$|\.proto$|contract|\.ddl$")
_PAIR_RE = re.compile(r"""^\s*(?:-\s+)?(?:ENV\s+|export\s+|ARG\s+|set\s+)?["']?([A-Za-z_][\w.\-\[\]]*)["']?\s*(?::=|[:=])\s*(.+?)\s*,?\s*$""")
_REQUIREMENT_RE = re.compile(r"""^\s*["']?([A-Za-z0-9_.@/\-]+)(?:\[[^\]]*\])?["']?\s*(?:==|>=|~=|<=|=>|:|=|\s)\s*["']?[\^~v]?(\d[\w.\-+]*)["']?,?\s*$""")
_IMAGE_RE = re.compile(r"(?i)^\s*(?:FROM\s+|image:\s*)[\"']?([\w./\-]+)[:@]([\w.\-]+)")
_SQL_RE = re.compile(r"(?i)\b(?:select|from|where|join|group by|order by|insert into|merge into|create (?:or replace )?(?:table|view)|alter table|drop (?:table|index|view|column)|qualify|having)\b")
_SQL_GUARD_RE = re.compile(r"(?i)\b(?:safe_divide|nullif|coalesce|ifnull|safe_cast|safe\.|try_cast|is not null|case when)\b")
_CODE_GUARD_RE = re.compile(r"(?i)(?:(?:==|!=|===|!==|\bis\b(?: not)?)\s*(?:null|none|nil|undefined)\b|\?\.|getOrDefault|orElse|Optional\.|\bhasattr\(|\bisset\(|\bexcept\b|\bcatch\b|\btry\b|\.get\()")
_VALIDATION_RE = re.compile(r"(?i)\b(?:validat\w*|expect_\w+|assert\w*|not_null|unique|accepted_values|sanity|quarantine\w*|schema_check)\b")
_NETWORK_RE = re.compile(r"(?i)\b(?:firewall\w*|source_ranges?|ingress|egress|security_?groups?|network_?polic\w+|vpc\w*|cidr\w*|allowed_ips?|nat|route\w*table|service_?perimeters?|allowlist|denylist)\b")
_ROLE_RE = re.compile(r"roles/[\w.]+")
_COMMENT_RE = re.compile(r"(?:^|\s)(?:#|//|--).*$")
_TRUE = {"true", "on", "yes", "enabled", "enable", "1", "active"}
_FALSE = {"false", "off", "no", "disabled", "disable", "0", "inactive", "none"}
_BYTE_UNITS = {"k": 1e3, "kb": 1e3, "ki": 1024, "kib": 1024, "mb": 1e6, "mi": 1024**2, "mib": 1024**2, "g": 1e9, "gb": 1e9, "gi": 1024**3, "gib": 1024**3, "t": 1e12, "tb": 1e12, "ti": 1024**4}
_TIME_UNITS = {"ms": 1e-3, "s": 1.0, "sec": 1.0, "secs": 1.0, "seconds": 1.0, "min": 60.0, "h": 3600.0, "hours": 3600.0, "d": 86400.0, "days": 86400.0}


def snake(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()).strip("_")


def clean_value(value: Any) -> str:
    text = str(value).strip().rstrip(",;").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    return text


def _split_quantity(value: Any) -> tuple[float, str] | None:
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*([A-Za-z%]*)", clean_value(value).replace("_", "").replace(",", ""))
    return (float(match.group(1)), match.group(2).lower()) if match else None


def compare_quantities(before: Any, after: Any) -> int | None:
    """Return -1 when the value was lowered, 1 when raised, 0 when equal, None when not comparable."""
    left, right = _split_quantity(before), _split_quantity(after)
    if left is None or right is None:
        return None

    def scale(own: str, other: str) -> float | None:
        if own in _BYTE_UNITS:
            return _BYTE_UNITS[own]
        if own in _TIME_UNITS:
            return _TIME_UNITS[own]
        if own == "m":  # Mega next to bytes, minutes next to time, milli next to plain CPU counts.
            return 1e6 if other in _BYTE_UNITS else 60.0 if other in _TIME_UNITS else 1e-3 if other == "" else 1.0
        return 1.0 if own in {"", "%"} else None

    ls, rs = scale(left[1], right[1]), scale(right[1], left[1])
    if ls is None or rs is None:
        return None
    a, b = left[0] * ls, right[0] * rs
    return (b > a) - (b < a)


def classify_setting(key: str, before: Any, after: Any) -> str:
    """Name the operational effect of changing one setting."""
    name = snake(key)
    old, new = clean_value(before).lower(), clean_value(after).lower()
    trend = compare_quantities(before, after)
    lowered, raised = trend == -1, trend == 1

    if "cache" in name and (lowered or new in _FALSE):
        return "cache_removed"
    if old in _TRUE | _FALSE and new in _TRUE | _FALSE and trend is None:
        if new in _TRUE:
            return "enabled"
        return "validation_changed" if re.search(r"valid|check|strict|enforce|verify", name) else "disabled"
    heap = re.search(r"-xmx(\d+[kmgt]?)", old), re.search(r"-xmx(\d+[kmgt]?)", new)
    if heap[0] and heap[1]:
        size = compare_quantities(heap[0].group(1), heap[1].group(1))
        return "limit_lowered.memory" if size == -1 else "limit_raised.memory" if size == 1 else "config_value_changed"
    if re.search(r"retention|expir\w*_days|expiration|delete_after|lifecycle|ttl_days|keep_days", name):
        return "retention_changed"
    if re.search(r"timeout|deadline|max_wait|grace_period|initial_delay", name):
        return "limit_lowered.timeout" if lowered else "limit_raised.timeout" if raised else "config_value_changed"
    if re.search(r"mem\b|memory|heap|xmx", name):
        return "limit_lowered.memory" if lowered else "limit_raised.memory" if raised else "config_value_changed"
    if re.search(r"disk|storage|volume|pvc", name) and trend is not None:
        return "limit_lowered.storage" if lowered else "limit_raised.storage"
    if re.search(r"quota|rate_?limit|qps|rps|per_second|per_minute|requests_per|burst|throttl", name):
        return "limit_lowered.rate" if lowered else "limit_raised.load" if raised else "config_value_changed"
    if re.search(r"concurren|parallel|batch|prefetch|in_?flight|fan_?out|poll|thread|worker|pool|conn|replica|slot|cpu|instance|node|shard|partition|capacity|max_active", name) and trend is not None:
        return "limit_lowered.capacity" if lowered else "limit_raised.load" if raised else "config_value_changed"
    if trend is not None and re.search(r"(?:^|_)(?:max|maximum|limit)(?:_|$).*(?:byte|size|length|entries|depth|field)|(?:byte|size|length|body|payload|message|request)s?_(?:max|limit)", name):
        return "limit_lowered.size" if lowered else "limit_raised.load" if raised else "config_value_changed"
    if re.search(r"schedule|cron|interval|start_time|run_at", name):
        return "schedule_changed"
    if re.search(r"log_?level|^level$|verbos|debug", name):
        return "logging_increased" if new in {"debug", "trace", "all", "verbose"} | _TRUE else "config_value_changed"
    if re.search(r"service_?account|principal|run_as|identity|impersonat", name):
        return "identity_changed"
    if re.search(r"secret|credential|api_?key|token|password|cert|signing", name):
        return "credential_changed"
    if re.search(r"version|image|tag$|runtime|release", name):
        return "version_changed"
    if re.search(r"host|url|uri|endpoint|addr|dsn|base_path|bucket|topic|subscription|queue|path|prefix|region|zone|project|dataset|location|port$", name):
        return "endpoint_changed"
    if re.search(r"valid|strict|compat|expectation", name):
        return "validation_changed"
    return "config_value_changed"


def classify_new_value(key: str, after: Any) -> str:
    """Name the effect of writing a setting whose earlier value is unknown."""
    kind = classify_setting(key, re.sub(r"\d+", lambda m: str(int(m.group(0)) + 1), clean_value(after), count=1), after)
    return kind.replace("limit_lowered.", "limit_set.") if kind.startswith("limit_lowered.") else kind


def diff_effects(diff: str, files: list[str]) -> list[Effect]:
    """Read a unified diff and describe its effects, file by file."""
    current = files[0] if files else ""
    hunks: dict[str, tuple[list[str], list[str]]] = {}
    for line in diff.splitlines():
        header = re.match(r"^\+\+\+ (?:b/)?(\S+)", line)
        if header:
            current = header.group(1) if header.group(1) != "/dev/null" else current
            continue
        if line.startswith("--- ") or line.startswith("diff --git") or line.startswith("@@"):
            continue
        if line.startswith("-"):
            hunks.setdefault(current, ([], []))[0].append(line[1:])
        elif line.startswith("+"):
            hunks.setdefault(current, ([], []))[1].append(line[1:])
    effects: list[Effect] = []
    for path, (removed, added) in hunks.items():
        effects.extend(_file_effects(path, removed, added))
    return effects


def _meaningful(lines: list[str]) -> list[str]:
    return [line for line in lines if _COMMENT_RE.sub("", line).strip()]


def _file_effects(path: str, removed_raw: list[str], added_raw: list[str]) -> list[Effect]:
    if _INERT_PATH_RE.search(path):
        return []
    removed, added = _meaningful(removed_raw), _meaningful(added_raw)
    if [_COMMENT_RE.sub("", x).split() for x in removed] == [_COMMENT_RE.sub("", x).split() for x in added]:
        return []
    effects: list[Effect] = []
    lower_path = path.lower()

    for effect in _role_effects(removed, added, path) + _version_effects(removed, added, path):
        effects.append(effect)
    if _MANIFEST_RE.search(lower_path):
        return effects or [Effect("version_changed", target=path, quote=(added or removed)[0].strip(), path=path)]

    if _SCHEMA_PATH_RE.search(lower_path) and not lower_path.endswith(_CODE_SUFFIXES):
        effects.extend(_schema_text_effects(removed, added, path))

    is_sql = lower_path.endswith((".sql", ".sqlx")) or (
        not lower_path.endswith(_CODE_SUFFIXES) and bool(_SQL_RE.search("\n".join(removed + added)))
    )
    if is_sql:
        effects.extend(_sql_effects(removed, added, path))
        return effects

    is_code = lower_path.endswith(_CODE_SUFFIXES)
    settings = _setting_effects(removed, added, path, literal_only=is_code)
    effects.extend(settings)
    if _NETWORK_RE.search("\n".join(removed + added)) and not is_code:
        line = next(x for x in removed + added if _NETWORK_RE.search(x))
        effects.append(Effect("network_rule_changed", target=path, quote=line.strip(), path=path))
    if is_code:
        effects.extend(_code_effects(removed, added, path, has_setting=bool(settings)))
    elif not effects:
        quote = (removed or added)[0].strip()
        effects.append(Effect("config_value_changed", target=path, quote=quote, path=path))
    return effects


def _role_effects(removed: list[str], added: list[str], path: str) -> list[Effect]:
    before = {r: line for line in removed for r in _ROLE_RE.findall(line)}
    after = {r: line for line in added for r in _ROLE_RE.findall(line)}
    out = [Effect("permission_removed", target=r, before=r, quote=line.strip(), path=path) for r, line in before.items() if r not in after]
    out += [Effect("permission_granted", target=r, after=r, quote=line.strip(), path=path) for r, line in after.items() if r not in before]
    return out


def _version_effects(removed: list[str], added: list[str], path: str) -> list[Effect]:
    def read(lines: list[str]) -> dict[str, tuple[str, str]]:
        found: dict[str, tuple[str, str]] = {}
        for line in lines:
            image = _IMAGE_RE.match(line)
            requirement = _REQUIREMENT_RE.match(line) if _MANIFEST_RE.search(path) else None
            if image or requirement:
                match = image or requirement
                found[match.group(1)] = (match.group(2), line.strip())  # type: ignore[union-attr]
        return found

    before, after = read(removed), read(added)
    out = []
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old and new and old[0] == new[0]:
            continue
        out.append(Effect("version_changed", target=name, before=old[0] if old else None, after=new[0] if new else None, quote=(new or old)[1], path=path))  # type: ignore[index]
    return out


def _setting_effects(removed: list[str], added: list[str], path: str, *, literal_only: bool) -> list[Effect]:
    def read(lines: list[str]) -> dict[str, tuple[str, str]]:
        found: dict[str, tuple[str, str]] = {}
        for line in lines:
            if _IMAGE_RE.match(line):
                continue
            match = _PAIR_RE.match(line)
            if not match or match.group(2).endswith(("{", "(", "[")):
                continue
            key, value = match.group(1), match.group(2)
            if literal_only and not re.fullmatch(r"""(?:-?\d[\d_.]*|["'][^"']*["']|True|False|true|false|None|null)""", value.rstrip(",; ")):
                continue
            found.setdefault(key, (clean_value(value), line.strip()))
        return found

    before, after = read(removed), read(added)
    out: list[Effect] = []
    for key in [*before, *(k for k in after if k not in before)]:
        old, new = before.get(key), after.get(key)
        if old and new:
            if old[0] != new[0]:
                out.append(Effect(classify_setting(key, old[0], new[0]), key, old[0], new[0], new[1], path))
        elif old and not literal_only:
            role = _ROLE_RE.search(old[0])
            if not role:
                out.append(Effect("config_removed", key, old[0], None, old[1], path))
        elif new and not literal_only and not _ROLE_RE.search(new[0]):
            kind = classify_setting(key, "", new[0])
            out.append(Effect(kind if kind in {"logging_increased", "schedule_changed", "endpoint_changed"} else "config_added", key, None, new[0], new[1], path))
    return out


def _sql_effects(removed: list[str], added: list[str], path: str) -> list[Effect]:
    old, new = "\n".join(removed), "\n".join(added)
    out: list[Effect] = []

    def lost(pattern: str) -> str | None:
        regex = re.compile(pattern, re.IGNORECASE)
        if regex.search(old) and len(regex.findall(new)) < len(regex.findall(old)):
            return next(line.strip() for line in removed if regex.search(line))
        return None

    def first(lines: list[str], pattern: str) -> str | None:
        return next((line.strip() for line in lines if re.search(pattern, line, re.IGNORECASE)), None)

    ddl = (
        (r"\bdrop\s+index\s+(?:if exists\s+)?([\w.]+)", "index_removed"),
        (r"\bdrop\s+column\s+(?:if exists\s+)?([\w.]+)", "field_removed"),
        (r"\balter\s+column\s+([\w.]+)\s+(?:set\s+data\s+)?type\b", "field_type_changed"),
        (r"\bdrop\s+(?:table|view)\s+(?:if exists\s+)?([\w.`-]+)", "resource_deleted"),
        (r"\brevoke\s+([\w ,]+)\s+on\b", "permission_removed"),
    )
    for pattern, kind in ddl:
        match = re.search(pattern, new, re.IGNORECASE)
        if match:
            line = first(added, pattern) or ""
            out.append(Effect(kind, target=match.group(1).strip("`"), quote=line, path=path))
    renamed = re.search(r"\brename\s+(?:column\s+)?([\w.]+)\s+to\s+([\w.]+)", new, re.IGNORECASE)
    if renamed:
        out.append(Effect("field_renamed", renamed.group(1), renamed.group(1), renamed.group(2), first(added, r"\brename\s") or "", path))
    locked = re.search(r"\b(?:alter\s+table|lock\s+table|vacuum\s+full|reindex(?:\s+table)?|create\s+(?:unique\s+)?index(?!\s+concurrently)\b.*?\bon|truncate(?:\s+table)?)\s+(?:if exists\s+|only\s+)*([\w.`-]+)", new, re.IGNORECASE)
    if locked:
        out.append(Effect("table_locked", locked.group(1).strip("`"), quote=locked.group(0), path=path))
    structural = bool(out) and not old
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    before_line = removed[0].strip() if removed else None
    after_line = added[0].strip() if added else None
    dedup = lost(r"\bdistinct\b|\brow_number\s*\(|\bqualify\b|\bgroup by\b")
    if dedup:
        out.append(Effect("dedup_removed", stem, dedup, after_line, dedup, path))
    partition = lost(r"_partition(?:date|time)|\bpartition_\w+\s*[>=<]|\b\w*date\w*\s*(?:>=|>|between)")
    if partition:
        out.append(Effect("partition_filter_removed", stem, partition, None, partition, path))
    guard = next((line.strip() for line in removed if _SQL_GUARD_RE.search(line)), None)
    if guard and len(_SQL_GUARD_RE.findall(new)) < len(_SQL_GUARD_RE.findall(old)):
        out.append(Effect("guard_removed", stem, guard, after_line, after_line or guard, path))
    if re.search(r"(?i)\bjoin\b", old + new) and first(removed, r"\bjoin\b") != first(added, r"\bjoin\b"):
        line = first(added, r"\bjoin\b") or first(removed, r"\bjoin\b") or ""
        out.append(Effect("join_changed", stem, first(removed, r"\bjoin\b"), first(added, r"\bjoin\b"), line, path))
    where_old, where_new = first(removed, r"^\s*(?:where|and|having)\b"), first(added, r"^\s*(?:where|and|having)\b")
    if where_old != where_new and not partition:
        out.append(Effect("filter_changed", stem, where_old, where_new, where_new or where_old or "", path))
    if not structural and (not out or not any(e.kind in {"index_removed", "resource_deleted"} for e in out)):
        out.append(Effect("sql_logic_changed", stem, before_line, after_line, after_line or before_line or "", path))
    return out


def _code_effects(removed: list[str], added: list[str], path: str, *, has_setting: bool) -> list[Effect]:
    old, new = "\n".join(removed), "\n".join(added)
    stem = path.rsplit("/", 1)[-1]
    out: list[Effect] = []
    if _CODE_GUARD_RE.search(old) and len(_CODE_GUARD_RE.findall(new)) < len(_CODE_GUARD_RE.findall(old)):
        line = next(x.strip() for x in removed if _CODE_GUARD_RE.search(x))
        out.append(Effect("guard_removed", stem, line, None, line, path))
    if _VALIDATION_RE.search(old) and len(_VALIDATION_RE.findall(new)) < len(_VALIDATION_RE.findall(old)):
        line = next(x.strip() for x in removed if _VALIDATION_RE.search(x))
        out.append(Effect("validation_changed", stem, line, None, line, path))
    if not has_setting or out:
        before, after = (removed[0].strip() if removed else None), (added[0].strip() if added else None)
        out.append(Effect("code_logic_changed", stem, before, after, after or before or "", path))
    return out


def _schema_text_effects(removed: list[str], added: list[str], path: str) -> list[Effect]:
    def names(lines: list[str]) -> dict[str, str]:
        found: dict[str, str] = {}
        for line in lines:
            for match in re.finditer(r"""["']name["']\s*:\s*["']([\w.]+)["']""", line):
                found[match.group(1)] = line.strip()
            proto = re.match(r"^\s*(?:optional|required|repeated)?\s*[\w.]+\s+(\w+)\s*=\s*\d+\s*;", line)
            if proto:
                found[proto.group(1)] = line.strip()
            plain = re.match(r"""^\s*-?\s*["']?(\w+)["']?\s*:\s*["']?(?:string|int\w*|long|float\w*|double|bool\w*|numeric|timestamp|date\w*|bytes)\b""", line, re.IGNORECASE)
            if plain:
                found.setdefault(plain.group(1), line.strip())
        return found

    before, after = names(removed), names(added)
    gone, new = [n for n in before if n not in after], [n for n in after if n not in before]
    if len(gone) == 1 and len(new) == 1:
        return [Effect("field_renamed", gone[0], gone[0], new[0], before[gone[0]], path)]
    out = [Effect("field_removed", n, n, None, before[n], path) for n in gone]
    out += [Effect("field_type_changed", n, before[n], after[n], after[n], path) for n in before if n in after and before[n] != after[n]]
    return out


def audit_effects(event: dict[str, Any]) -> list[Effect]:
    """Describe an administrative action. Metadata-only actions have no effect."""
    method = str(event.get("method_name") or event.get("action") or event.get("change") or event.get("event") or "")
    summary = str(event.get("summary") or event.get("details") or event.get("description") or "")
    resource = str(event.get("resource") or event.get("name") or "")
    quote = summary or method
    blob = f"{method} {summary} {resource}"
    out: list[Effect] = []
    if event.get("removed_role"):
        out.append(Effect("permission_removed", str(event["removed_role"]), str(event["removed_role"]), None, str(event["removed_role"])))
    if event.get("added_role"):
        out.append(Effect("permission_granted", str(event["added_role"]), None, str(event["added_role"]), str(event["added_role"])))
    if event.get("sql") and not out:
        value = re.search(r"(?i)\bset\s+(?:global\s+|persist\s+)?(\w+)\s*(?:=|to)\s*(\S+)", str(event["sql"]))
        if value and re.search(r"(?i)^(?:alter\s+(?:system|database|role)|set\s+global)", str(event["sql"])):
            return [Effect(classify_new_value(value.group(1), value.group(2)), value.group(1), None, clean_value(value.group(2)), str(event["sql"]))]
        return _sql_effects([], [str(event["sql"])], "")
    for setting in event.get("settings") or []:
        name, old, new = str(setting.get("field") or ""), setting.get("before"), setting.get("after")
        kind = classify_setting(name, old, new) if old is not None else classify_new_value(name, new)
        out.append(Effect(kind, name, _text(old), _text(new), _text(new) or name))
    if event.get("settings") and all(e.kind == "config_value_changed" and e.before is None for e in out):
        out.clear()  # The action itself says more than values without a history.
    before, after = _before_after(event)
    key = str(event.get("field") or event.get("setting") or event.get("key") or "")
    if (before is not None or after is not None) and not out and (before is not None or key):
        name = key or resource or method
        out.append(Effect(classify_setting(name, before if before is not None else "", after if after is not None else ""), name, _text(before), _text(after), _text(after) or quote))
    if out:
        return out

    def is_(pattern: str, text: str = blob) -> bool:
        return re.search(pattern, text, re.IGNORECASE) is not None

    if is_(r"\bset\s?labels?\b|setlabels|update(?:d)? (?:labels?|tags?|description|annotation)"):
        return []
    destructive = is_(r"delete|destroy|drop(?:ped)?\b|remov(?:e|ed)\b|purge|tear ?down", f"{method} {summary}")
    if is_(r"secret|serviceaccountkey|api_?key|credential|certificate|signing|password", blob) and is_(r"disabl|destroy|rotat|version|delet|revok|expir|replac|updat|creat", f"{method} {summary}"):
        kind = "credential_changed"
    elif is_(r"firewall|route|vpc|subnet|peering|\bnat\b|\bdns\b|perimeter|securitypolic|ingress|egress|network"):
        kind = "network_rule_changed"
    elif is_(r"iampolicy|\biam\b|role|binding|permission|grant"):
        kind = "permission_removed" if destructive or is_(r"revok") else "identity_changed"
        if is_(r"\b(?:grant|add)(?:ed)?\b", summary) and not destructive:
            kind = "permission_granted"
    elif destructive:
        kind = "resource_deleted"
    elif is_(r"\bquota|limit"):
        kind = "limit_lowered.rate" if is_(r"lower|reduc|decreas") else "config_value_changed"
    elif is_(r"disabl|paus|stop|suspend", f"{method} {summary}"):
        kind = "disabled"
    elif is_(r"deploy|replaceservice|rollout|release|revision|createversion|upgrade|updatefunction|patch(?:ed)? to"):
        kind = "version_changed"
    elif is_(r"schedule|cron"):
        kind = "schedule_changed"
    elif is_(r"mov(?:e|ed)|renam(?:e|ed)|migrat"):
        kind = "resource_moved"
    else:
        kind = "config_value_changed"
    return [Effect(kind, target=resource or method, quote=quote)]


def _before_after(event: dict[str, Any]) -> tuple[Any, Any]:
    for old, new in (("before", "after"), ("old_value", "new_value"), ("old", "new"), ("previous", "current"), ("previous_value", "current_value"), ("from", "to")):
        if old in event or new in event:
            return event.get(old), event.get(new)
    return None, None


def _text(value: Any) -> str | None:
    return None if value is None else str(value)
