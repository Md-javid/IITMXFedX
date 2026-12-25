"""Readers for the text formats that operations tools export.

Log lines, tables, Terraform output, SQL history and hand-written change journals all describe the same few things: an
error, a change, or a sample of data. Each reader here turns one format into plain records. None of them raises on bad
input, and none of them guesses: a line that does not match is left as it is.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from src.facts.timeutil import find_timestamp, iso, parse_timestamp

LEVELS = {
    "WARNING": "WARN", "WARN": "WARN", "W": "WARN", "ERR": "ERROR", "ERROR": "ERROR", "E": "ERROR", "SEVERE": "ERROR",
    "FAILED": "ERROR", "FAILURE": "ERROR", "EXCEPTION": "ERROR", "CRITICAL": "FATAL", "CRIT": "FATAL", "FATAL": "FATAL", "F": "FATAL",
    "ALERT": "FATAL", "EMERGENCY": "FATAL", "EMERG": "FATAL", "PANIC": "FATAL", "INFO": "INFO", "I": "INFO", "INFORMATION": "INFO", "NORMAL": "INFO",
    "NOTICE": "INFO", "LOG": "INFO", "DEFAULT": "", "DEBUG": "DEBUG", "D": "DEBUG", "TRACE": "DEBUG", "VERBOSE": "DEBUG",
    "60": "FATAL", "50": "ERROR", "40": "WARN", "30": "INFO", "20": "DEBUG", "10": "DEBUG",  # pino and bunyan
}
_LEVEL_WORD = "TRACE|DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|ERR|SEVERE|CRITICAL|CRIT|FATAL|ALERT|EMERGENCY|EMERG|PANIC|LOG"
_LEVEL_FIRST_RE = re.compile(rf"^\W*(?:({_LEVEL_WORD})\b|(?<=[\[<(|])((?i:{_LEVEL_WORD}))(?=[\]>)|])|((?i:{_LEVEL_WORD.removesuffix('|LOG')}))(?=:))")
_LEVEL_LATER_RE = re.compile(rf"(?:^|(?<=[\s\[|<(]))({_LEVEL_WORD})(?=[\s\]|>):,]|$)")
_SERVICE_RE = re.compile(r"^(?:\[(?P<boxed>[A-Za-z][\w.-]{1,60})\]\s*(?:[:|-]\s+)?|(?P<barred>[A-Za-z][\w.-]{1,60})\s*\|\s+|(?P<plain>[A-Za-z][\w.]*[-_][\w.-]{1,60})\s*[:-]\s+)")
_COMPONENT_NAME_RE = re.compile(r"[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*|[A-Za-z][a-z0-9]+[-_][A-Za-z0-9_-]+")
# Names that say which thread, logger or host daemon wrote the line, not which service is concerned.
_NOT_A_SERVICE_RE = re.compile(
    r"(?i)^(?:main|root|default|http|https|nio|exec|pool|thread|worker|kernel|systemd\w*|dockerd|containerd|kubelet|sshd|crond?|init|audit|error|"
    r"exception|warning|traceback|caused|details?|hint|statement|query|message|reason|status|code|failed|failure)$|(?:exec|thread|pool|worker|task)-?\d|\d{4,}"
)
_SYSLOG_TAG_RE = re.compile(r"^(?P<host>[\w.-]+)\s+(?P<app>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s+")
_ACCESS_RE = re.compile(r'"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\b')
_LOGFMT_RE = re.compile(r'(?:^|\s)([A-Za-z_@][\w.@-]*)=("(?:[^"\\]|\\.)*"|\S*)')
_EXCEPTION_LINE_RE = re.compile(r"^(?:Caused by:\s*)?[\w.$]*(?:Error|Exception|Failure|Interrupt)\b")
_FRAME_RE = re.compile(r"^\s+(?:at |File |\.\.\. |in |\^|return\b|raise\b|\w+[\w.]*\()|^\s{4,}\S")
_NOTE_RE = re.compile(r"\b(?:STATEMENT|DETAIL|HINT|CONTEXT|QUERY):\s")  # PostgreSQL adds these to the error before them.
_CONTINUES_RE = re.compile(r"^(?:DETAIL|HINT|STATEMENT|CONTEXT|QUERY|Caused by|Traceback|\.\.\.)\b")

_NEGATED_ERROR_RE = re.compile(
    r"(?i)\b(?:0|no|zero|without)\s+(?:\w+\s+){0,2}(?:errors?|failures?|exceptions?|rejected|invalid)\b|\b(?:errors?|failures?|failed|rejected)\s*[:=]\s*0\b"
)
_ERROR_WORD_RE = re.compile(
    r"(?i)\b(?:error|exception|failed|failure|fatal|traceback|denied|refused|timed out|timeout|panic|unavailable|aborted|oomkilled|killed)\b"
)
# Weaker words count as an error only when the line also matches a known failure pattern.
_TROUBLE_WORD_RE = re.compile(
    r"(?i)\b(?:exceed\w*|exhaust\w*|reject\w*|invalid|cannot|could not|unable|not (?:accepted|found|permitted|allowed|supported)|no longer|expired|too (?:many|large)|unhealthy|"
    r"back-?off|crash\w*|lost|corrupt\w*|malformed|unexpected|missing|\w+(?:error|exception)|\d{3})\b|\bE(?-i:[A-Z]{4,})\b"
)


# ------------------------------------------------------------------------------------------------ log lines


def normalise_level(value: Any, message: str) -> str:
    alias = LEVELS.get(str(value if value is not None else "").strip().upper())
    if alias:
        return alias
    if _NEGATED_ERROR_RE.search(message):
        return "INFO"
    if _ERROR_WORD_RE.search(message):
        return "ERROR"
    if _TROUBLE_WORD_RE.search(message):
        from src.knowledge import load_catalog

        if load_catalog().match(message):
            return "ERROR"
    return "INFO"


def parse_logfmt(line: str) -> dict[str, str] | None:
    """Read `time=… level=… msg="…"` lines. Returns None for anything else."""
    pairs = {k.lower(): (v[1:-1].replace('\\"', '"') if v.startswith('"') and v.endswith('"') and len(v) > 1 else v) for k, v in _LOGFMT_RE.findall(line)}
    if not {"msg", "message", "error", "err"} & set(pairs) or not {"level", "lvl", "severity", "time", "ts", "timestamp"} & set(pairs):
        return None
    if "err" in pairs:
        pairs.setdefault("error", pairs.pop("err"))
    return pairs


def _service_name(raw: str | None) -> str:
    name = (raw or "").strip("[]")
    return name if _COMPONENT_NAME_RE.fullmatch(name) and not _NOT_A_SERVICE_RE.search(name) else ""


def parse_log_text(text: str, *, year: int | None = None) -> list[dict[str, Any]]:
    """Parse free-form log text. Lines without their own time or level continue the record before them.

    Structured lines (JSON or logfmt after an optional timestamp) are returned under the key `fields` for the caller to
    normalise like any other structured record.
    """
    records: list[dict[str, Any]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        found = find_timestamp(line, year=year)
        when, prefix, rest = None, "", line
        if found:
            when, prefix, rest = found[0], line[: found[1]].strip(" \t[(<|-"), line[found[2]:].lstrip(" \t])>|,").rstrip()
        structured = _structured(rest) or (_structured(line) if found else None)
        if structured:
            if when:
                structured.setdefault("timestamp", iso(when))
            records.append({"fields": {**structured, "line": number}})
            continue
        syslog = _SYSLOG_TAG_RE.match(rest) if found and _looks_like_syslog(line) else None
        head, level, body = ("", None, rest) if syslog else _split_level(rest)
        note = _NOTE_RE.search(rest[:80]) if found and level is None and records and records[-1].get("timestamp") == iso(when) else None
        if note:
            records[-1]["message"] += "\n" + rest[note.start():][:600]
            continue
        if not found and level is None and records and "fields" not in records[-1] and _is_continuation(raw, records[-1]):
            _continue(records[-1], raw)
            continue
        access = _ACCESS_RE.search(rest) if level is None else None
        extra: dict[str, Any] = {}
        service = ""
        if syslog:
            service, body, extra["host"] = _service_name(syslog["app"]), rest[syslog.end():], syslog["host"]
            if not service:
                extra["process"] = syslog["app"]
            inner = _structured(body)
            if inner:
                records.append({"fields": {"timestamp": iso(when), "service": service, **inner, "line": number}})
                continue
            nested_head, nested_level, nested_body = _split_level(body)
            if nested_level:
                level, body, head = nested_level, nested_body, nested_head
        elif access:
            status = int(access["status"])
            level = "ERROR" if status >= 500 else "WARN" if status >= 400 else "INFO"
            body = f"HTTP {status} for {access['method']} {access['path']} | {rest}"
        elif found or level:
            match = _SERVICE_RE.match(body)
            if match:
                service = _service_name(match["boxed"] or match["barred"] or match["plain"])
                if service:
                    body = body[match.end():]
        if prefix and not access and len(prefix) > 1:
            body = f"{body} ({prefix})"
        if head and not service and re.search(r"[-_]", head):
            service = _service_name(head)
        if head and head != service:
            extra["origin"] = head
        records.append({"timestamp": iso(when), "level": normalise_level(level, body), "service": service, "message": body or line, "line": number, **extra})
    return records


def _structured(text: str) -> dict[str, Any] | None:
    if text.startswith("{") and text.endswith("}"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        return data if isinstance(data, dict) else None
    return parse_logfmt(text) if "=" in text else None


def _split_level(text: str) -> tuple[str, str | None, str]:
    """Return what stands before the level, the level, and the message after it."""
    first = _LEVEL_FIRST_RE.match(text)
    if first:
        return "", first.group(1) or first.group(2) or first.group(3), text[first.end():].lstrip(" \t|>:]),-")
    later = _LEVEL_LATER_RE.search(text[:110])
    if later:
        return text[: later.start()].strip(" \t|-").rstrip("[<("), later.group(1), text[later.end():].lstrip(" \t|>:]),-")
    return "", None, text


def _looks_like_syslog(line: str) -> bool:
    return re.match(r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s", line) is not None


def _is_continuation(raw: str, previous: dict[str, Any]) -> bool:
    if previous.get("timestamp"):
        return True
    return raw[:1].isspace() or _CONTINUES_RE.match(raw) is not None or (bool(previous.get("stack")) and _EXCEPTION_LINE_RE.match(raw) is not None)


def _continue(record: dict[str, Any], raw: str) -> None:
    line = raw.strip()
    failed = _EXCEPTION_LINE_RE.match(line) is not None
    if failed:
        record["level"] = "FATAL" if record["level"] == "FATAL" else "ERROR"
    if len(record.get("stack", "")) < 6000:
        record["stack"] = f"{record.get('stack', '')}\n{raw.rstrip()}".strip("\n")
    if (failed or not _FRAME_RE.match(raw)) and len(record["message"]) < 1200:
        record["message"] += "\n" + line


# ------------------------------------------------------------------------------------------------ tables


def parse_table(text: str) -> list[dict[str, str]]:
    """Read aligned or ruled text tables, as printed by kubectl, gcloud, psql and Markdown."""
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return []
    rule = re.compile(r"^\s*\|?[\s:|+=-]{3,}\|?\s*$")
    if "|" in lines[0] and rule.match(lines[1]) and "-" in lines[1]:
        def cells(line: str) -> list[str]:
            return [c.strip() for c in line.strip().strip("|").split("|")]

        header = cells(lines[0])
        rows = [cells(line) for line in lines[2:] if "|" in line and not rule.match(line)]
    else:
        header = re.split(r"\s{2,}", lines[0].strip())
        if len(header) < 3 or not all(re.fullmatch(r"[A-Z][A-Z0-9 _()/%#-]*", h) for h in header):
            return []
        rows = [re.split(r"\s{2,}", line.strip(), maxsplit=len(header) - 1) for line in lines[1:]]
    names = [re.sub(r"\W+", "_", h.lower()).strip("_") for h in header]
    return [dict(zip(names, row)) for row in rows if len(row) == len(names)]


def workload_of(name: str) -> str:
    """Name the workload behind a pod, for example `pod/web-shop-7c9d8f-x2x4b` → `web-shop`."""
    base = name.rsplit("/", 1)[-1]
    match = re.fullmatch(r"(.+?)(?:-(?=[a-z0-9]*\d)[a-z0-9]{4,10})?-[a-z0-9]{3,5}", base) if name.lower().startswith(("pod/", "pods/", "po/")) or "/" not in name else None
    return match.group(1) if match and re.search(r"-(?=[a-z0-9]*\d)[a-z0-9]{3,10}(?:-[a-z0-9]{3,5})?$", base) else base


# ------------------------------------------------------------------------------------------------ changes in text

_CHANGE_VERB_RE = re.compile(
    r"(?i)\b(?:rotated|disabled|enabled|deployed|released|rolled (?:out|back)|upgraded|downgraded|updated|changed|modified|reduced|lowered|decreased|raised|increased|"
    r"revoked|granted|removed|deleted|dropped|destroyed|added|created|moved|migrated|renamed|replaced|switched|resized|scaled|applied|merged|patched|reconfigured|pointed|tightened|relaxed)\b"
)
_COUNTED_RE = re.compile(r"(?i)\b\d[\d,]*\s+(?:rows?|records?|files?|messages?|events?|batch(?:es)?|orders?|items?|entries|documents?|lines?|objects?|partitions?)\b")
_VALUE = r"[\"'`]?(?P<{0}>[^\s\"'`,;()]+(?:\s?(?:ms|s|sec|seconds|min|minutes|h|hours|days?|KB|MB|GB|TB|KiB|MiB|GiB|TiB|%)\b)?)[\"'`]?"
_KEY = r"[\"'`]?(?P<key>[A-Za-z_][\w.\-/]*)[\"'`]?(?:\s+(?:on|for|in|of)\s+[\"'`]?(?P<owner>[A-Za-z][\w.\-/]*)[\"'`]?)?\s*[:=]?\s*"
_FROM_TO_RE = re.compile(rf"(?i){_KEY}(?:(?:was|has been)\s+)?(?:\w+ed\s+)?from\s+{_VALUE.format('before')}\s+to\s+{_VALUE.format('after')}")
_ARROW_RE = re.compile(rf"{_KEY}{_VALUE.format('before')}\s*(?:->|=>|→)\s*{_VALUE.format('after')}")
_STATE_KEY_RE = re.compile(r"(?i)^(?:\w*(?:state|status|phase|leader|offset|progress|epoch|moved|changed|went|transition\w*))$")
_RESOURCE_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[-_./][A-Za-z0-9]+)+")
_DDL_RE = re.compile(
    r"(?is)\b(?P<verb>alter\s+(?:table|view|role|user|system|database|index)|drop\s+(?:table|view|index|role|user|schema|materialized\s+view)|create\s+(?:unique\s+)?index|"
    r"rename\s+table|truncate(?:\s+table)?|grant|revoke|set\s+global|lock\s+table|vacuum\s+full|reindex(?:\s+table)?)\s+(?:if\s+exists\s+|concurrently\s+|only\s+)*(?P<object>[\w.`\"-]+)"
)


def setting_change(text: str) -> dict[str, str] | None:
    """Find `name from A to B` or `name: A -> B`."""
    match = _FROM_TO_RE.search(text) or _ARROW_RE.search(text)
    if not match or match["before"] == match["after"]:
        return None
    change = {"field": match["key"].strip("."), "before": match["before"].rstrip("."), "after": match["after"].rstrip(".")}
    return {**change, "resource": match["owner"].strip(".")} if match["owner"] else change


def sql_change(statement: str, *, opening: bool = False) -> dict[str, str] | None:
    """Describe a statement that alters structure, access or settings. Queries and row changes return None.

    With `opening`, the text must begin with the statement, so that prose which mentions one is not taken for it.
    """
    match = _DDL_RE.search(statement)
    if not match or (opening and statement[: match.start()].strip()):
        return None
    sql = " ".join(statement[match.start():].split(";")[0].split())
    target = match["object"].strip('`"')
    on = re.search(r"(?i)\bon\s+(?:table\s+)?([\w.`\"-]+)", sql)
    if re.match(r"(?i)(?:create|grant|revoke)", match["verb"]) and on:
        target = on.group(1).strip('`"')
    return {"method_name": " ".join(match["verb"].upper().split()), "resource": target, "sql": sql, "summary": sql}


def change_from_line(message: str, when: str | None, *, journal: bool, actor: str = "") -> dict[str, Any] | None:
    """Recognise a change recorded in a line of text.

    In a journal, a plain sentence such as "rotated the relay password" is enough. In an application log only explicit
    forms count: a structural SQL statement, or a named setting that went from one value to another.
    """
    if not when or len(message) > 2000:
        return None
    statement = re.search(r"(?is)\bstatement:\s*(.+)", message)
    ddl = sql_change(statement.group(1) if statement else message, opening=True)
    if ddl:
        return {"timestamp": when, "actor": actor, **ddl}
    line = message.splitlines()[0]
    setting = setting_change(line)
    if setting and not _STATE_KEY_RE.match(setting["field"]):
        named = re.search(r"[_.-]", setting["field"]) is not None
        numeric = all(re.match(r"-?\d", setting[k]) for k in ("before", "after"))
        if journal or (named and _CHANGE_VERB_RE.search(line)) or (named and numeric):
            resource = next((r for r in _RESOURCE_RE.findall(line) if r not in setting.values()), "")
            return {"timestamp": when, "actor": actor, "resource": resource, "summary": line[:300], **setting}
    if not journal:
        return None
    opening = " ".join(line.split()[:10])
    if not _CHANGE_VERB_RE.search(opening) or _COUNTED_RE.search(line):
        return None
    if not actor:
        author = re.match(r"^\W*([A-Za-z][\w.@-]+)(?:\s{2,}|\s*[:|]\s+)", line) or re.search(r"(?i)\bby\s+([\w.@-]+)", line)
        actor = author.group(1) if author else ""
    names = [r for r in _RESOURCE_RE.findall(line) if r != actor and not re.fullmatch(r"\d[\d./-]*", r)]
    verb = _CHANGE_VERB_RE.search(line)
    return {"timestamp": when, "actor": actor, "action": verb.group(0).lower() if verb else "", "resource": names[0] if names else "", "summary": line[:300]}


def journal_changes(text: str, *, year: int | None = None) -> list[dict[str, Any]]:
    """Read dated entries of a hand-written change journal."""
    out = []
    for raw in text.splitlines():
        line = raw.strip().lstrip("-*•| ").strip()
        found = find_timestamp(line, within=12, year=year) if line else None
        if found:
            change = change_from_line(line[found[2]:].strip(" \t|:-–—]"), iso(found[0]), journal=True)
            if change:
                out.append(change)
    return out


def sql_changes(text: str, *, year: int | None = None, default_time: str | None = None) -> list[dict[str, Any]]:
    """Read structural statements from a SQL file whose comments or name say when they ran."""
    out: list[dict[str, Any]] = []
    when, actor = default_time, ""
    for part in re.split(r"(?m)(?<=;)|^(?=\s*--)", text):
        for comment in re.findall(r"(?m)--(.*)$", part):
            found = find_timestamp(comment, year=year)
            if found:
                by = re.search(r"(?i)\bby\s+([\w.@-]+)", comment)
                when, actor = iso(found[0]), by.group(1) if by else ""
        change = sql_change(re.sub(r"--.*", "", part))
        if change and when:
            out.append({"timestamp": when, "actor": actor, **change})
    return out


def terraform_changes(text: str, *, when: str | None = None) -> list[dict[str, Any]]:
    """Read resource changes from the output of `terraform plan` or `terraform apply`."""
    applied = re.search(r"(?i)\bapply complete\b", text) is not None
    drifted = re.search(r"(?i)objects have changed outside of terraform", text) is not None
    out: list[dict[str, Any]] = []
    for block in re.split(r"(?m)^(?=\s*# \S+ (?:will be|must be|has been|has changed|was|is tainted))", text):
        header = re.match(r"\s*# (\S+) (.+)", block)
        if not header:
            continue
        address, action = header.group(1), header.group(2).strip()
        name = re.search(r'(?m)^\s*[~+-]?\s*(?:name|service|bucket|dataset_id|topic|instance)\s*=\s*"([^"]+)"', block)
        base = {
            "timestamp": when, "resource": f"{name.group(1)} ({address})" if name else address, "actor": "terraform",
            "summary": f"{address} {action}" + ("" if applied or drifted else " (planned, with no record that it was applied)"),
        }
        settings = [
            {"field": m.group(1), "before": m.group(2), "after": m.group(3)}
            for m in re.finditer(r'(?m)^\s*(?:~|-/\+|\+/-)\s*"?([\w.\-/]+)"?\s*[=:]\s*"?([^"\n]*?)"?\s*->\s*"?([^"\n#]*?)"?\s*(?:#.*)?$', block)
            if "known after apply" not in m.group(3)
        ]
        method = "delete" if re.search(r"destroyed", action) else "create" if "created" in action else "replace" if "replaced" in action else "update"
        out.append({**base, "method_name": f"terraform {method}", "settings": settings[:20]})
    return out


def diff_heading(text: str, *, year: int | None = None) -> tuple[str, str | None]:
    """Read the title and time from the lines above a bare diff."""
    lines = []
    for line in text.splitlines():
        if re.match(r"(?:diff --git|--- |\+\+\+ |@@ |Index: )", line):
            break
        lines.append(line.strip().lstrip("#").strip())
    when = None
    for index, line in enumerate(lines):
        found = find_timestamp(line, within=200, year=year)
        if found:
            when = iso(found[0])
            lines[index] = f"{line[: found[1]].strip()} {line[found[2]:].strip()}".strip()
            break
    title = next((re.sub(r"^(?:Subject|Title):\s*(?:\[PATCH[^\]]*\]\s*)?", "", line) for line in lines if line and not re.match(r"(?i)^(?:from|date|author|commit)\b", line)), "")
    return title[:300], when


def time_from_name(name: str, *, year: int | None = None) -> str | None:
    """Read a full date and time from a file name, such as `apply-2026-11-03T0854Z.txt`. A bare date is not enough."""
    match = re.search(r"(20\d{2})-?(\d{2})-?(\d{2})[T_-](\d{2})[-:_]?(\d{2})(?:[-:_]?(\d{2}))?", name)
    if not match:
        return None
    y, mo, d, h, mi, sec = match.groups()
    return iso(parse_timestamp(f"{y}-{mo}-{d}T{h}:{mi}:{sec or '00'}Z"))


# ------------------------------------------------------------------------------------------------ data samples


def profile_sample(name: str, text: str, delimiter: str) -> dict[str, Any] | None:
    """Describe a delimited data file: its columns, malformed rows and empty values. Row contents are kept only for malformed rows."""
    try:
        rows = [row for row in csv.reader(io.StringIO(text), delimiter=delimiter) if row]
    except csv.Error as exc:
        return {"file": name, "columns": [], "rows": 0, "malformed": [], "empty_share": {}, "error": str(exc)[:120]}
    if not rows or len(rows[0]) < 2:
        return None
    header, body = [c.strip() for c in rows[0]], rows[1:]
    lines = [line for line in text.splitlines() if line.strip()]
    malformed = [{"line": i + 2, "fields": len(row), "text": lines[i + 1][:200] if i + 1 < len(lines) else ""} for i, row in enumerate(body) if len(row) != len(header)]
    good = [row for row in body if len(row) == len(header)]
    empty = {column: round(sum(1 for row in good if not row[i].strip() or row[i].strip().lower() in {"null", "none", "nan", "n/a"}) / len(good), 3) for i, column in enumerate(header)} if good else {}
    return {"file": name, "columns": header, "rows": len(body), "malformed_rows": len(malformed), "malformed": malformed[:3], "empty_share": {k: v for k, v in empty.items() if v}}


# ------------------------------------------------------------------------------------------------ nested telemetry


def _otel_value(value: Any) -> Any:
    if isinstance(value, dict):
        for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if key in value:
                return value[key]
        if "kvlistValue" in value:
            return _otel_attributes(value["kvlistValue"].get("values"))
        if "arrayValue" in value:
            return [_otel_value(v) for v in value["arrayValue"].get("values") or []]
    return value


def _otel_attributes(raw: Any) -> dict[str, Any]:
    return {str(a.get("key")): _otel_value(a.get("value")) for a in raw or [] if isinstance(a, dict)}


def otel_records(data: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Flatten OpenTelemetry log records and failed spans."""
    for group in data.get("resourceLogs") or []:
        service = _otel_attributes((group.get("resource") or {}).get("attributes")).get("service.name", "")
        for scope in group.get("scopeLogs") or group.get("instrumentationLibraryLogs") or []:
            for record in scope.get("logRecords") or []:
                extra = _otel_attributes(record.get("attributes"))
                body = _otel_value(record.get("body"))
                yield {
                    "timestamp": record.get("timeUnixNano") or record.get("observedTimeUnixNano"), "severity": record.get("severityText") or "", "service": service,
                    "message": body if isinstance(body, str) else json.dumps(body, default=str), "stack_trace": extra.pop("exception.stacktrace", None), **extra,
                }
    for group in data.get("resourceSpans") or []:
        service = _otel_attributes((group.get("resource") or {}).get("attributes")).get("service.name", "")
        for scope in group.get("scopeSpans") or []:
            for span in scope.get("spans") or []:
                status = span.get("status") or {}
                failed = str(status.get("code")) in {"2", "STATUS_CODE_ERROR"}
                extra = _otel_attributes(span.get("attributes"))
                yield {
                    "timestamp": span.get("startTimeUnixNano"), "severity": "ERROR" if failed else "INFO", "service": service, "upstream_service": extra.get("peer.service"),
                    "message": f"{span.get('name', 'span')}{' failed: ' + str(status.get('message', '')) if failed else ' completed'}", **extra,
                }


_WRAPPERS = ("_source", "attributes", "log", "error", "service", "kubernetes", "event", "event_data", "labels")


def unwrap(record: dict[str, Any]) -> dict[str, Any]:
    """Lift fields out of the envelopes that log platforms add, such as Elasticsearch `_source` or ECS objects."""
    inner = record.get("_source")
    if isinstance(inner, dict):
        record = {**inner, "timestamp": inner.get("@timestamp") or inner.get("timestamp") or record.get("timestamp")}
    raw = record.get("_raw")
    if isinstance(raw, str) and "message" not in record:
        record = {**record, "message": raw}
    out = dict(record)
    log = record.get("log")
    if isinstance(log, dict):
        out.pop("log")
        out.setdefault("level", log.get("level"))
        if log.get("message"):
            out.setdefault("message", log["message"])
    error = record.get("error")
    if isinstance(error, dict) and error.get("stack_trace"):
        out.setdefault("stack_trace", error["stack_trace"])
    involved = record.get("involvedObject") or record.get("regarding")
    if isinstance(involved, dict):  # A Kubernetes event.
        out["service"] = workload_of(f"{involved.get('kind', '')}/{involved.get('name', '')}".lower())
        out["message"] = f"{record.get('reason', '')} {str(involved.get('kind', '')).lower()}/{involved.get('name', '')}: {record.get('message') or record.get('note') or ''}"
        out["severity"] = record.get("type")
        out["timestamp"] = record.get("lastTimestamp") or record.get("eventTime") or record.get("firstTimestamp")
        out = {k: v for k, v in out.items() if k not in {"metadata", "involvedObject", "regarding", "type"}}
    if "MESSAGE" in record and "__REALTIME_TIMESTAMP" in record:  # systemd journal
        priority = str(record.get("PRIORITY", "6"))
        out = {
            "timestamp": record["__REALTIME_TIMESTAMP"], "message": record["MESSAGE"], "service": _service_name(str(record.get("SYSLOG_IDENTIFIER") or "").removesuffix(".service")),
            "severity": "FATAL" if priority in "012" else "ERROR" if priority == "3" else "WARN" if priority == "4" else "INFO",
        }
    return out


# ------------------------------------------------------------------------------------------------ shapes

TIME_KEYS = (
    "timestamp", "@timestamp", "time", "ts", "when", "datetime", "date", "at", "changed_at", "applied_at", "updated_at", "modified_at", "deployed_at", "occurred_at", "event_time", "eventtime",
    "started_at", "start_time", "created_at", "finished_at", "completed_at", "released_at", "executed_at", "run_at", "last_seen", "deploy_time", "date_time",
)
_CHANGE_ALIASES: dict[str, tuple[str, ...]] = {
    "actor": ("actor", "who", "changed_by", "applied_by", "modified_by", "deployed_by", "updated_by", "user", "author", "principal_email", "operator", "by", "requested_by", "owner"),
    "resource": ("resource", "resource_name", "target", "object", "entity", "component", "service", "application", "app", "system", "ci", "name", "table"),
    "field": ("field", "property", "setting", "parameter", "key", "attribute", "variable", "config_key", "param", "option"),
    "before": ("before", "old", "old_value", "previous", "previous_value", "prior", "from", "was", "original", "value_before"),
    "after": ("after", "new", "new_value", "current", "current_value", "to", "now", "value_after", "value"),
    "summary": ("summary", "description", "details", "change", "title", "notes", "comment", "message"),
}
_VERSION_KEYS = ("version", "new_version", "to_version", "image", "tag", "revision", "build", "release", "image_tag", "chart_version")
_PREVIOUS_KEYS = ("previous_version", "from_version", "old_version", "prior_version", "previous_image", "previous", "rolled_from", "last_version")


def _lower(record: dict[str, Any]) -> dict[str, Any]:
    return {re.sub(r"[\s-]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(k))).lower(): v for k, v in record.items()}


def record_time(record: dict[str, Any], *, year: int | None = None) -> str | None:
    lowered = _lower(record)
    return next((iso(when) for key in TIME_KEYS if (when := parse_timestamp(lowered.get(key), year=year))), None)


def is_deployment(record: dict[str, Any]) -> bool:
    keys = set(_lower(record))
    return bool(keys & set(_VERSION_KEYS)) and bool(keys & set(TIME_KEYS)) and not keys & {"message", "msg", "level", "severity", "fields", "sha", "commit"} and not keys & {"old", "before", "old_value"}


def is_change(record: dict[str, Any]) -> bool:
    keys = set(_lower(record))
    pairs = bool(keys & set(_CHANGE_ALIASES["before"])) and bool(keys & set(_CHANGE_ALIASES["after"]))
    timed = bool(keys & set(TIME_KEYS))
    return (pairs and not keys & {"message", "msg", "level", "severity"}) or (timed and bool(keys & {"change", "action", "method_name", "summary", "description", "sql", "statement", "ddl", "operation"}) and not keys & {"level", "severity", "message", "msg"})


def canonical_change(record: dict[str, Any], *, year: int | None = None) -> dict[str, Any]:
    """Add the standard names for time, actor, resource, setting and values, keeping every original field."""
    lowered, out = _lower(record), dict(record)
    out["timestamp"] = record_time(record, year=year) or out.get("timestamp")
    for name, aliases in _CHANGE_ALIASES.items():
        if out.get(name) in (None, ""):
            value = next((lowered[a] for a in aliases if a in lowered and lowered[a] is not None and not isinstance(lowered[a], (dict, list))), None)
            if value is not None and not (name == "field" and value == out.get("resource")):
                out[name] = value
    if "before" not in out and "after" in out and "field" not in out:
        out.pop("after")
    statement = next((str(lowered[k]) for k in ("sql", "statement", "ddl", "query") if lowered.get(k)), "")
    change = sql_change(statement) if statement else None
    if change:
        out.update({k: v for k, v in change.items() if k != "summary"})
        out["summary"] = f"{lowered.get('id') or lowered.get('name') or ''} {change['summary']}".strip()
        for key in ("before", "after", "field"):
            out.pop(key, None)
    return out


def canonical_deployment(record: dict[str, Any], *, year: int | None = None) -> dict[str, Any]:
    lowered, out = _lower(record), dict(record)
    out["timestamp"] = record_time(record, year=year) or out.get("timestamp")
    out["version"] = next((str(lowered[k]) for k in _VERSION_KEYS if lowered.get(k)), "")
    previous = next((lowered[k] for k in _PREVIOUS_KEYS if lowered.get(k)), None)
    if previous is not None:
        out["previous_version"] = str(previous)
    if not out.get("service"):
        out["service"] = next((str(lowered[k]) for k in ("service", "service_name", "application", "app", "component", "workload", "name", "target") if lowered.get(k)), "")
    if not out.get("actor"):
        out["actor"] = next((str(lowered[k]) for k in _CHANGE_ALIASES["actor"] if lowered.get(k)), "")
    return out


def request_settings(request: Any, earlier: Any) -> list[dict[str, Any]]:
    """List the settings that an API call wrote, with their earlier values where the audit entry holds them."""
    skip = {"name", "kind", "project", "projectid", "etag", "selflink", "updatemask", "fingerprint", "@type", "id", "parent", "region", "zone", "requestid", "instance", "policy", "apiversion"}

    def leaves(node: Any) -> Iterator[tuple[str, Any]]:
        if isinstance(node, dict):
            keys = {str(k).lower(): k for k in node}
            if {"name", "value"} <= set(keys) and not isinstance(node[keys["value"]], (dict, list)):
                yield str(node[keys["name"]]), node[keys["value"]]
                return
            for key, value in node.items():
                if isinstance(value, (dict, list)):
                    yield from leaves(value)
                elif value is not None:
                    yield str(key), value
        elif isinstance(node, list):
            for value in node:
                yield from leaves(value)

    def past(node: Any) -> Iterator[Any]:
        if isinstance(node, dict):
            for key, value in node.items():
                if re.search(r"(?i)prev|old|before|original|prior", str(key)) and isinstance(value, (dict, list)):
                    yield value
                else:
                    yield from past(value)
        elif isinstance(node, list):
            for value in node:
                yield from past(value)

    old = {key: value for part in past(earlier) for key, value in leaves(part)}
    out = []
    for key, value in leaves(request):
        if key.lower() not in skip and str(old.get(key)) != str(value):
            out.append({"field": key, "before": old.get(key), "after": value})
    return out[:12]
