"""Tolerant loader for incident evidence bundles.

Incident evidence arrives in whatever layout the owning team uses. This loader walks a directory read-only,
decides what each file is from its folder, name and content shape, and normalises it into six collections:
logs, metrics, repository, schemas, cloud state and incident history.

Two rules matter more than coverage:

* A file that cannot be parsed becomes a recorded problem. It never stops an investigation.
* Files that look like answer keys (expected results, ground truth) are never read as evidence.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from src.facts.timeutil import iso, parse_timestamp
from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.tools import formats
from src.tools.formats import normalise_level

MAX_FILES = 600
MAX_FILE_BYTES = 12_000_000
MAX_LOG_RECORDS = 200_000

SOURCES = ("logs", "metrics", "repo", "schemas", "cloud", "history")

_DIR_HINTS: dict[str, str] = {
    "logs": "logs", "log": "logs", "logging": "logs", "traces": "logs",
    "metrics": "metrics", "metric": "metrics", "monitoring": "metrics", "timeseries": "metrics",
    "repo": "repo", "repository": "repo", "git": "repo", "commits": "repo", "code": "repo", "source": "repo",
    "src": "repo", "changes": "repo", "diffs": "repo", "pull_requests": "repo", "prs": "repo",
    "schemas": "schemas", "schema": "schemas", "contracts": "schemas", "data_contracts": "schemas",
    "cloud_config": "cloud", "cloud": "cloud", "gcp": "cloud", "iam": "cloud", "audit": "cloud",
    "config": "cloud", "configs": "cloud", "infra": "cloud", "infrastructure": "cloud", "terraform": "cloud",
    "health": "cloud", "deployments": "cloud", "audit_logs": "cloud",
    "incident_history": "history", "history": "history", "past_incidents": "history", "postmortems": "history",
    "runbooks": "history", "kb": "history", "knowledge_base": "history",
}
_NAME_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|[_-])(?:audit|iam|policy|health|quota|deploy|release|config|terraform|network|firewall|maintenance|operations|journal|activity|change)(?!log)"), "cloud"),
    (re.compile(r"(?:^|[_-])(?:commit|git|diff|pull_request|changelog)"), "repo"),
    (re.compile(r"(?:^|[_-])(?:metric|timeseries|slo|monitoring)"), "metrics"),
    (re.compile(r"(?:^|[_-])(?:schema|contract|avro)"), "schemas"),
    (re.compile(r"(?:^|[_-])(?:postmortem|runbook|past_incident|history)"), "history"),
    (re.compile(r"(?:^|[_-])(?:log|logs|trace|stderr|stdout)(?:$|[_-])"), "logs"),
)
_SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "outputs", ".idea", ".vscode"})
_SIGNAL_NAMES = frozenset({"signal.json", "alert.json", "incident.json", "ticket.json", "event.json"})
_ANSWER_KEY_RE = re.compile(r"(?i)(?:^|[_.-])(?:expected|ground[_-]?truth|answer[_-]?key|answers?|solution|rubric|labels?)(?:[_.-]|$)")
_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar", ".parquet", ".pyc", ".exe", ".dll", ".db", ".sqlite", ".ico"}
)

ERROR_LEVELS = frozenset({"ERROR", "FATAL"})
WARN_LEVELS = frozenset({"WARN"})

@dataclass
class EvidenceBundle:
    """Normalised, unmasked view of one incident's evidence. Masking happens in the connector layer."""

    root: Path
    logs: list[dict[str, Any]] = field(default_factory=list)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    commits: list[dict[str, Any]] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    subjects: list[dict[str, Any]] = field(default_factory=list)
    cloud: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    cloud_raw: dict[str, str] = field(default_factory=dict)
    change_files: set[str] = field(default_factory=set)  # Files that list changes, as opposed to describing a workload.
    history: list[dict[str, Any]] = field(default_factory=list)
    samples: list[dict[str, Any]] = field(default_factory=list)
    present: set[str] = field(default_factory=set)
    read_files: dict[str, list[str]] = field(default_factory=dict)
    problems: list[dict[str, str]] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)

    def problems_for(self, source: str) -> list[dict[str, str]]:
        return [p for p in self.problems if p["source"] == source]


class BundleLoader:
    """Loads a directory once and shares the result between connectors."""

    def __init__(self, root: Path, *, strict_layout: bool = False) -> None:
        self.root = Path(root).resolve()
        self.strict_layout = strict_layout
        self._bundle: EvidenceBundle | None = None
        self._year: int | None = None

    def load(self, guard: ReadOnlyGuard) -> EvidenceBundle:
        if self._bundle is None:
            self._bundle = self._read_all(guard)
        return self._bundle

    # ------------------------------------------------------------------ walking

    def _read_all(self, guard: ReadOnlyGuard) -> EvidenceBundle:
        bundle = EvidenceBundle(root=self.root)
        if not self.root.is_dir():
            return bundle
        for source in SOURCES:
            for hint, target in _DIR_HINTS.items():
                if target == source and (self.root / hint).is_dir():
                    bundle.present.add(source)
        self._year = self._reference_year(guard)
        count = 0
        for path in self._walk(self.root):
            rel = path.relative_to(self.root).as_posix()
            if _ANSWER_KEY_RE.search(path.stem) or any(_ANSWER_KEY_RE.search(p) for p in rel.split("/")[:-1]):
                bundle.excluded.append(rel)
                continue
            if "/" not in rel and (path.name.lower() in _SIGNAL_NAMES or path.name.lower().endswith(".signal.json")):
                continue
            source = self._source_from_path(rel)
            if source is None and self.strict_layout:
                continue
            if path.suffix.lower() in _BINARY_SUFFIXES:
                continue
            count += 1
            if count > MAX_FILES:
                bundle.problems.append({"source": source or "logs", "file": rel, "error": f"file limit of {MAX_FILES} reached"})
                break
            self._read_file(path, rel, source, bundle, guard)
        self._finalise(bundle)
        return bundle

    def _reference_year(self, guard: ReadOnlyGuard) -> int:
        """Syslog and similar formats leave out the year. Take it from the dates in the alert and the first files."""
        seen: Counter[str] = Counter()
        for index, path in enumerate(self._walk(self.root)):
            if index >= 25:
                break
            if path.suffix.lower() in _BINARY_SUFFIXES:
                continue
            try:
                if path.stat().st_size <= MAX_FILE_BYTES:
                    seen.update(re.findall(r"\b(20\d{2})-[01]\d-[0-3]\d", guard.safe_read_text(path, self.root)[:20_000]))
            except (OSError, ReadOnlyViolationError):
                continue
        return int(seen.most_common(1)[0][0]) if seen else datetime.now(timezone.utc).year

    def _walk(self, directory: Path) -> Iterable[Path]:
        try:
            children = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for child in children:
            if child.is_dir():
                if child.name not in _SKIP_DIRS and not (self.strict_layout and directory == self.root and child.name.lower() not in _DIR_HINTS):
                    yield from self._walk(child)
            elif child.is_file():
                yield child

    @staticmethod
    def _source_from_path(rel: str) -> str | None:
        parts = [p.lower() for p in rel.split("/")]
        for part in parts[:-1]:
            if part in _DIR_HINTS:
                return _DIR_HINTS[part]
        return None

    def _read_file(self, path: Path, rel: str, source: str | None, bundle: EvidenceBundle, guard: ReadOnlyGuard) -> None:
        def problem(message: str, src: str | None = None) -> None:
            bundle.problems.append({"source": src or source or "logs", "file": rel, "error": message})

        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                problem(f"file larger than {MAX_FILE_BYTES // 1_000_000} MB was not read")
                return
            text = guard.safe_read_text(path, self.root)
        except ReadOnlyViolationError as exc:
            problem(f"blocked by read-only guard: {exc}")
            return
        except OSError as exc:
            problem(f"unreadable: {exc.__class__.__name__}")
            return

        suffix = path.suffix.lower()
        looks_like_git = re.match(r"\s*(?:commit [0-9a-f]{7,40}\b|diff --git )", text) is not None
        inside_repo_files = source == "repo" and not looks_like_git and not self._is_commit_file(path, suffix)
        if inside_repo_files:
            self._add_repo_file(rel, text, bundle)
            return
        if not text.strip():
            problem("file is empty")
            return
        if suffix not in {".json", ".avsc"} and self._read_special_text(rel, suffix, text, source, bundle):
            return

        data: Any = None
        if suffix in {".json", ".avsc"}:
            data, error = _parse_json(text)
            if error:
                problem(error)
                if data is None and source in (None, "logs"):
                    self._add_log_text(text, rel, bundle)
                    return
        elif suffix in {".jsonl", ".ndjson"} or (source in (None, "logs") and _is_json_lines(text)):
            data = _parse_json_lines(text)
        elif suffix in {".yaml", ".yml"}:
            try:
                docs = [d for d in yaml.safe_load_all(text) if d is not None]
                data = docs[0] if len(docs) == 1 else docs
            except yaml.YAMLError as exc:
                problem(f"invalid YAML: {str(exc).splitlines()[0][:120]}")
        elif suffix in {".csv", ".tsv"}:
            data = _parse_csv(text, "\t" if suffix == ".tsv" else ",")
        elif suffix in {".txt", ".out", ".log", ".md", ""}:
            data = formats.parse_table(text) or None

        kind = source or self._source_from_content(path, suffix, data, text)
        if kind == "sample":
            profile = formats.profile_sample(rel, text, "\t" if suffix == ".tsv" else ",")
            if profile:
                bundle.samples.append(profile)
                self._mark(bundle, "schemas", rel)
            return
        if data is None:
            self._take_text(kind, rel, path, text, bundle, problem)
            return
        handler: Callable[[Any, str, EvidenceBundle], None] = {
            "logs": self._take_logs,
            "metrics": self._take_metrics,
            "repo": self._take_repo,
            "schemas": self._take_schemas,
            "cloud": self._take_cloud,
            "history": self._take_history,
        }[kind]
        try:
            handler(data, rel, bundle)
        except (TypeError, ValueError, KeyError, AttributeError) as exc:
            problem(f"unexpected structure: {exc.__class__.__name__}: {str(exc)[:100]}", kind)

    def _read_special_text(self, rel: str, suffix: str, text: str, source: str | None, bundle: EvidenceBundle) -> bool:
        """Read formats that identify themselves, wherever they are filed: Terraform output and structural SQL."""
        named_time = formats.time_from_name(rel, year=self._year)
        if re.search(r"(?m)^\s*# \S+ (?:will be|must be|has been|has changed|was|is tainted)", text) and re.search(r"(?i)terraform|\bPlan: \d+ to add", text):
            self._add_changes(formats.terraform_changes(text, when=named_time or self._first_time(text)), rel, text, bundle)
            return True
        if suffix == ".sql" and source in (None, "history", "cloud", "repo"):
            changes = formats.sql_changes(text, year=self._year, default_time=named_time)
            if changes:
                self._add_changes(changes, rel, text, bundle)
            else:
                self._add_repo_file(rel, text, bundle)
            return True
        return False

    def _first_time(self, text: str) -> str | None:
        for line in text.splitlines()[:5]:
            found = formats.find_timestamp(line, within=200, year=self._year)
            if found:
                return iso(found[0])
        return None

    def _add_changes(self, changes: list[dict[str, Any]], rel: str, text: str, bundle: EvidenceBundle) -> None:
        bundle.cloud.setdefault("audit_events", []).extend(changes)
        bundle.cloud_raw[rel] = text
        if changes:
            bundle.change_files.add(rel)
        self._mark(bundle, "cloud", rel)

    def _take_text(self, kind: str, rel: str, path: Path, text: str, bundle: EvidenceBundle, problem: Callable[..., None]) -> None:
        """Read a file that has no data structure of its own."""
        if kind == "repo":
            commits = _parse_git_text(text)
            for commit in commits:
                if not commit["sha"]:
                    title, when = formats.diff_heading(text, year=self._year)
                    commit["message"] = title or commit["message"]
                    commit["timestamp"] = when or formats.time_from_name(rel, year=self._year)
            bundle.commits.extend(commits)
            self._mark(bundle, "repo", rel)
        elif kind == "cloud":
            self._add_changes(formats.journal_changes(text, year=self._year), rel, text, bundle)
        elif kind == "history":
            bundle.history.append({"incident_id": path.stem, "title": _first_heading(text) or path.stem, "body": text[:6000]})
            self._mark(bundle, "history", rel)
            if "history" not in (self._source_from_path(rel), next((s for p, s in _NAME_HINTS if p.search(path.stem.lower())), None)):
                changes = formats.journal_changes(text, year=self._year)
                if changes:
                    self._add_changes(changes, rel, text, bundle)
        elif kind == "logs":
            self._add_log_text(text, rel, bundle)
        elif kind == "schemas":
            problem("schema file format not recognised", "schemas")

    @staticmethod
    def _is_commit_file(path: Path, suffix: str) -> bool:
        if "files" in {p.lower() for p in path.parts[-6:-1]}:
            return False
        return bool(re.search(r"(?i)commit|git|history|change|diff|pull|pr[_-]?\d|merge", path.stem)) or suffix in {".patch", ".diff"}

    @staticmethod
    def _source_from_content(path: Path, suffix: str, data: Any, text: str) -> str:
        if suffix in {".patch", ".diff"} or re.match(r"(?:commit [0-9a-f]{7,40}\b|diff --git )", text):
            return "repo"
        if data is None and re.search(r"(?m)^--- \S+.*\n\+\+\+ \S+", text) and suffix in {".txt", ".md", ""}:
            return "repo"
        sample = data[0] if isinstance(data, list) and data else data
        rows = data if isinstance(data, list) and data and all(isinstance(d, dict) for d in data[:50]) else None
        if isinstance(sample, dict):
            keys = {str(k).lower() for k in sample}
            if {"resourcelogs", "resourcespans"} & keys or ("hits" in keys and "took" in keys) or {"_source", "involvedobject"} & keys or {"last_seen", "reason", "message"} <= keys:
                return "logs"
            items = sample.get("items")
            if isinstance(items, list) and items and isinstance(items[0], dict) and "involvedObject" in items[0]:
                return "logs"
            if "resourcemetrics" in keys:
                return "metrics"
            if {"table_name", "column_name"} <= keys:
                return "schemas"
            if {"series", "timeseries", "points", "datapoints"} & keys or ("metric" in keys and {"values", "value"} & keys):
                return "metrics"
            if "commits" in keys or ({"sha", "commit", "hash"} & keys and {"message", "diff", "patch", "subject"} & keys):
                return "repo"
            if "subjects" in keys or ("fields" in keys and ({"subject", "name", "table"} & keys)) or ("versions" in keys and "subject" in keys):
                return "schemas"
            if _status_page(sample):
                return "cloud"
            if "incidents" in keys or ({"root_cause", "resolution", "validated_fix"} & keys and "message" not in keys):
                return "history"
            if {"iam_bindings", "bindings", "audit_events", "service_health", "config_diffs", "resources", "quotas"} & keys:
                return "cloud"
            if {"message", "msg", "textpayload", "jsonpayload", "protopayload", "log"} & keys:
                return "logs"
            if {"metric", "metric_name"} & keys and {"value", "baseline"} & keys:
                return "metrics"
            if formats.is_deployment(sample) or formats.is_change(sample):
                return "cloud"
            if rows and _is_numeric_series(rows):
                return "metrics"
            if any(isinstance(v, list) and v and isinstance(v[0], dict) and (formats.is_change(v[0]) or formats.is_deployment(v[0])) for v in sample.values()):
                return "cloud"
        for pattern, source in _NAME_HINTS:
            if pattern.search(path.stem.lower()) and not (suffix in {".csv", ".tsv"} and source not in {"logs", "metrics"}):
                return source
        if suffix in {".md", ".rst"}:
            return "history"
        if suffix in {".tf", ".tfvars", ".ini", ".toml", ".conf", ".properties", ".env"} or isinstance(data, dict):
            return "cloud"
        if suffix in {".csv", ".tsv"}:
            return "sample"
        return "logs"

    @staticmethod
    def _mark(bundle: EvidenceBundle, source: str, rel: str) -> None:
        bundle.present.add(source)
        bundle.read_files.setdefault(source, []).append(rel)

    # ------------------------------------------------------------------ handlers

    def _add_repo_file(self, rel: str, text: str, bundle: EvidenceBundle) -> None:
        name = re.sub(r"^(?:.*?/)?(?:repo|repository|git|code|source|src|changes)/(?:files/)?", "", rel, count=1)
        bundle.files[name or rel] = text
        self._mark(bundle, "repo", rel)

    def _add_logs(self, records: list[dict[str, Any]], rel: str, bundle: EvidenceBundle) -> None:
        room = MAX_LOG_RECORDS - len(bundle.logs)
        if len(records) > room:
            bundle.problems.append({"source": "logs", "file": rel, "error": f"only the first {room} records were read"})
        file_name = rel.rsplit("/", 1)[-1]
        for index, record in enumerate(records[:room], start=1):
            record["log_file"] = file_name
            record.setdefault("line", index)
            bundle.logs.append(record)
        self._mark(bundle, "logs", rel)

    def _add_log_text(self, text: str, rel: str, bundle: EvidenceBundle) -> None:
        records = [_normalise_log(r["fields"], self._year) if "fields" in r else r for r in formats.parse_log_text(text, year=self._year)]
        # A file without a single log level is prose. Its dated sentences may record changes.
        prose = not re.search(r"\b(?:TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|CRIT(?:ICAL)?|FATAL|LOG)\b|level=", text)
        for record in records:
            if record["level"] in {"INFO", "DEBUG"}:
                change = formats.change_from_line(record["message"], record.get("timestamp"), journal=prose, actor=str(record.get("origin") or ""))
                if change:
                    record["cloud_change"] = {**change, "resource": change.get("resource") or record.get("service") or ""}
        self._add_logs(records, rel, bundle)

    def _take_logs(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        records = data
        if isinstance(data, dict):
            if {"resourceLogs", "resourceSpans"} & set(data):
                records = list(formats.otel_records(data))
            elif isinstance(data.get("hits"), dict):
                records = data["hits"].get("hits") or []
            else:
                records = next((data[k] for k in ("entries", "logs", "records", "events", "hits", "items", "results", "data") if isinstance(data.get(k), list)), [data])
        normalised: list[dict[str, Any]] = []
        for raw in records:
            if isinstance(raw, dict):
                if raw.get("unparsed"):
                    normalised.append(raw)
                    continue
                audit = _audit_from_proto(raw)
                if audit:
                    bundle.cloud.setdefault("audit_events", []).append(audit)
                    self._mark(bundle, "cloud", rel)
                record = _normalise_log(raw, self._year)
                if not audit and record["level"] in {"INFO", "DEBUG"}:
                    change = formats.change_from_line(record["message"], record.get("timestamp"), journal=False)
                    if change:
                        record["cloud_change"] = {**change, "resource": change.get("resource") or record.get("service") or ""}
                normalised.append(record)
            elif isinstance(raw, str) and raw.strip():
                normalised.extend(_normalise_log(r["fields"], self._year) if "fields" in r else r for r in formats.parse_log_text(raw, year=self._year))
        self._add_logs(normalised, rel, bundle)

    def _take_metrics(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        series = _normalise_metrics(data, _name_from_file(rel))
        if not series and data:
            bundle.problems.append({"source": "metrics", "file": rel, "error": "no metric series recognised"})
        bundle.metrics.extend(series)
        self._mark(bundle, "metrics", rel)

    def _take_repo(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        records = data
        if isinstance(data, dict):
            records = next((data[k] for k in ("commits", "changes", "pull_requests", "items", "values") if isinstance(data.get(k), list)), [data])
        for raw in records if isinstance(records, list) else []:
            if isinstance(raw, dict):
                commit = _normalise_commit(raw)
                if commit:
                    bundle.commits.append(commit)
        self._mark(bundle, "repo", rel)

    def _take_schemas(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        records = data
        if isinstance(data, dict):
            records = next((data[k] for k in ("subjects", "schemas", "tables", "contracts") if isinstance(data.get(k), list)), [data])
        records = _tables_from_columns(records, rel) or records
        for raw in records if isinstance(records, list) else []:
            if isinstance(raw, dict):
                bundle.subjects.append(_normalise_subject(raw, rel))
        self._mark(bundle, "schemas", rel)

    def _take_cloud(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        bundle.cloud_raw[rel] = json.dumps(data, indent=2, default=str)
        self._mark(bundle, "cloud", rel)
        def total() -> int:
            return sum(len(bundle.cloud.get(k, [])) for k in ("audit_events", "config_diffs", "deployments", "feature_flags"))

        before = total()
        for raw in data if isinstance(data, list) else [data]:
            if isinstance(raw, dict):
                self._take_cloud_object(raw, rel, bundle)
        if total() > before:
            bundle.change_files.add(rel)

    def _take_cloud_object(self, raw: dict[str, Any], rel: str, bundle: EvidenceBundle) -> None:
        audit = _audit_from_proto(raw)
        if audit:
            bundle.cloud.setdefault("audit_events", []).append(audit)
            return
        health = _status_page(raw)
        if health:
            bundle.cloud.setdefault("service_health", []).extend(health)
            return
        if formats.is_deployment(raw):
            bundle.cloud.setdefault("deployments", []).append(formats.canonical_deployment(raw, year=self._year))
            return
        matched = False
        for key, value in raw.items():
            target = _CLOUD_KEYS.get(re.sub(r"[^a-z]", "", str(key).lower()))
            if target and isinstance(value, dict):
                value = [{"name": k, **v} if isinstance(v, dict) else {"name": k, "status": v} for k, v in value.items()]
            if target and isinstance(value, list):
                matched = True
                for item in value:
                    if isinstance(item, dict):
                        nested = _audit_from_proto(item)
                        bundle.cloud.setdefault("audit_events" if nested else target, []).append(nested or self._standard(target, item))
            elif not target and isinstance(value, list) and value and all(isinstance(i, dict) for i in value):
                if any(formats.is_deployment(i) for i in value):
                    matched = True
                    bundle.cloud.setdefault("deployments", []).extend(formats.canonical_deployment(i, year=self._year) for i in value)
                elif any(formats.is_change(i) for i in value):
                    matched = True
                    bundle.cloud.setdefault("config_diffs", []).extend(formats.canonical_change(i, year=self._year) for i in value)
            elif not target and isinstance(value, dict) and ({"bindings"} & {str(k) for k in value}):
                matched = True
                bundle.cloud.setdefault("iam_bindings", []).extend(b for b in value["bindings"] if isinstance(b, dict))
        if not matched and formats.is_change(raw):
            change = formats.canonical_change(raw, year=self._year)
            action = change.get("before") is None and any(k in change for k in ("action", "method_name", "event", "operation"))
            bundle.cloud.setdefault("audit_events" if action else "config_diffs", []).append(change)

    def _standard(self, target: str, item: dict[str, Any]) -> dict[str, Any]:
        if target == "deployments":
            return formats.canonical_deployment(item, year=self._year)
        if target in {"config_diffs", "audit_events"}:
            return formats.canonical_change(item, year=self._year)
        return dict(item)

    def _take_history(self, data: Any, rel: str, bundle: EvidenceBundle) -> None:
        records = data
        if isinstance(data, dict):
            records = next((data[k] for k in ("incidents", "postmortems", "runbooks", "records") if isinstance(data.get(k), list)), [data])
        bundle.history.extend(r for r in records if isinstance(r, dict))
        self._mark(bundle, "history", rel)

    @staticmethod
    def _finalise(bundle: EvidenceBundle) -> None:
        bundle.subjects = _merge_subjects(bundle.subjects)
        for record in bundle.logs:
            if record.get("cloud_change"):
                bundle.cloud.setdefault("audit_events", []).append(record["cloud_change"])


_CLOUD_KEYS: dict[str, str] = {
    "iambindings": "iam_bindings", "bindings": "iam_bindings", "iampolicy": "iam_bindings",
    "auditevents": "audit_events", "auditlogs": "audit_events", "audit": "audit_events", "activity": "audit_events",
    "adminactivity": "audit_events", "events": "audit_events",
    "resources": "resources", "assets": "resources", "services": "resources",
    "servicehealth": "service_health", "health": "service_health", "servicestatus": "service_health", "statuspage": "service_health",
    "configdiffs": "config_diffs", "configchanges": "config_diffs", "drift": "config_diffs", "changes": "config_diffs", "diffs": "config_diffs",
    "deployments": "deployments", "releases": "deployments", "rollouts": "deployments", "revisions": "deployments",
    "quotas": "quotas", "quota": "quotas", "limits": "quotas",
    "featureflags": "feature_flags", "flags": "feature_flags",
    "dependencies": "dependencies", "dependencygraph": "dependencies", "edges": "dependencies",
    "certificates": "certificates", "certs": "certificates",
}


def _status_page(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Read provider status pages: Google Cloud `incidents.json` and the Statuspage format that many vendors use."""
    entries = raw.get("incidents") if isinstance(raw.get("incidents"), list) else [raw]
    out = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("root_cause") or not ("status_impact" in entry or ("impact" in entry and "status" in entry)):
            continue
        names = [str(c.get("title") or c.get("name")) for c in entry.get("affected_products") or entry.get("components") or [] if isinstance(c, dict)]
        for name in names or [str(entry.get("service_name") or entry.get("name") or "provider service")]:
            out.append(
                {
                    "service": name, "status": str(entry.get("status_impact") or f"{entry.get('impact')} incident"), "description": str(entry.get("external_desc") or entry.get("name") or ""),
                    "started_at": entry.get("begin") or entry.get("started_at") or entry.get("created_at"), "ended_at": entry.get("end") or entry.get("resolved_at"),
                }
            )
    return out


def _is_json_lines(text: str) -> bool:
    opening = [line for line in text[:5000].splitlines() if line.strip()][:3]
    return bool(opening) and all(line.lstrip().startswith("{") for line in opening) and _structured_line(opening[0])


def _structured_line(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except json.JSONDecodeError:
        return False


def _name_from_file(rel: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.]+", "_", rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]) or "metric"


def _is_numeric_series(rows: list[dict[str, Any]]) -> bool:
    """A table with a time column in which every other column is a number or repeats a few labels."""
    columns = {str(k).lower(): k for k in rows[0]}
    time_col = next((columns[c] for c in formats.TIME_KEYS if c in columns), None)
    if time_col is None or parse_timestamp(rows[0].get(time_col)) is None:
        return False
    numeric = 0
    for original in columns.values():
        if original == time_col:
            continue
        values = [row.get(original) for row in rows[:50]]
        if all(_to_float(v) is not None for v in values if v not in (None, "")):
            numeric += 1
        elif len({str(v) for v in values}) > max(3, len(values) // 3):
            return False
    return numeric > 0


def _tables_from_columns(records: Any, rel: str) -> list[dict[str, Any]]:
    """Group a column listing, such as INFORMATION_SCHEMA.COLUMNS, into one schema per table."""
    if not isinstance(records, list) or not records or not isinstance(records[0], dict) or not {"table_name", "column_name"} <= {str(k).lower() for k in records[0]}:
        return []
    tables: dict[str, dict[str, Any]] = {}
    for raw in records:
        row = {str(k).lower(): v for k, v in raw.items()}
        table = tables.setdefault(str(row.get("table_name")), {"subject": str(row.get("table_name")), "fields": []})
        table["fields"].append({"name": row.get("column_name"), "type": row.get("data_type") or row.get("type"), **({"nullable": str(row["is_nullable"]).upper() == "YES"} if row.get("is_nullable") else {})})
    return list(tables.values())


# ---------------------------------------------------------------------- parsing helpers


def _parse_json(text: str) -> tuple[Any, str | None]:
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        records = [r for r in _parse_json_lines(text) if not r.get("unparsed")]
        if len(records) > 1 or (records and "\n" not in text.strip()):
            return records, None
        return None, f"invalid JSON at line {exc.lineno}: {exc.msg}"


def _parse_json_lines(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            record = None
        if isinstance(record, dict):
            out.append({**record, "line": number} if "line" not in record else record)
        else:
            parsed = formats.parse_log_text(stripped)
            out.extend({**(_normalise_log(p["fields"]) if "fields" in p else p), "line": number, "unparsed": True} for p in parsed)
    return out


def _parse_csv(text: str, delimiter: str) -> list[dict[str, Any]]:
    return [dict(row) for row in csv.DictReader(io.StringIO(text), delimiter=delimiter)]


def _first_heading(text: str) -> str | None:
    match = re.search(r"^#+\s*(.+)$", text, re.MULTILINE)
    return match.group(1).strip()[:160] if match else None


def _pick(record: dict[str, Any], *names: str) -> Any:
    lowered = {str(k).lower().replace("-", "_"): v for k, v in record.items()}
    for name in names:
        value = lowered.get(name)
        if value not in (None, "", [], {}):
            return value
    return None


def _normalise_log(raw: dict[str, Any], year: int | None = None) -> dict[str, Any]:
    raw = formats.unwrap(raw)
    if {"last_seen", "reason", "message"} <= set(raw):  # A row of `kubectl get events`.
        raw = {**raw, "timestamp": raw["last_seen"], "severity": raw.get("type"), "service": formats.workload_of(str(raw.get("object") or "")), "message": f"{raw['reason']} {raw.get('object', '')}: {raw['message']}"}
    payload = raw.get("jsonPayload") if isinstance(raw.get("jsonPayload"), dict) else {}
    proto = raw.get("protoPayload") if isinstance(raw.get("protoPayload"), dict) else {}
    labels: dict[str, Any] = {}
    if isinstance(raw.get("resource"), dict):
        labels = raw["resource"].get("labels") or {}
    merged = {**payload, **{k: v for k, v in raw.items() if k not in {"jsonPayload", "protoPayload", "resource"}}}

    message = _pick(merged, "message", "msg", "textpayload", "text", "body", "event", "log", "error_message", "detail", "description")
    if isinstance(message, (dict, list)):
        message = json.dumps(message, default=str)
    error = merged.get("error") or merged.get("exception") or merged.get("exc_info")
    stack = _pick(merged, "stack_trace", "stacktrace", "stack", "traceback", "exc_text")
    if isinstance(error, dict):
        stack = stack or error.get("stack")
        error = " ".join(str(error[k]) for k in ("type", "code", "message") if error.get(k))
    if error and not isinstance(error, bool) and str(error) not in str(message or ""):
        message = f"{message}: {error}" if message else str(error)
    if not message and proto:
        status = proto.get("status") or {}
        message = f"{proto.get('methodName', 'API call')} {status.get('message', '')}".strip()
    if not message:
        message = json.dumps({k: v for k, v in merged.items() if k not in {"timestamp", "line"}}, default=str)[:800]

    service = _pick(merged, "service", "service_name", "app", "application", "component", "job", "job_name", "dag_id", "container", "logger", "source") or _pick(
        labels, "service_name", "job_name", "function_name", "container_name", "configuration_name", "dag_id", "workflow_name", "cluster_name"
    )
    if isinstance(service, dict):
        service = service.get("name") or service.get("id")
    raw_ts = _pick(merged, "timestamp", "@timestamp", "time", "ts", "datetime", "asctime", "eventtime", "timeunixnano", "receivetimestamp", "date", "when", "t")
    level = _pick(merged, "level", "severity", "lvl", "log_level", "levelname", "loglevel")
    known = {
        "timestamp", "@timestamp", "time", "ts", "datetime", "asctime", "receivetimestamp", "level", "severity", "lvl", "log_level",
        "levelname", "loglevel", "service", "service_name", "message", "msg", "textpayload", "line", "stack_trace", "stacktrace",
        "stack", "traceback", "log_file", "insertid", "logname",
    }
    out: dict[str, Any] = {
        "timestamp": iso(parse_timestamp(raw_ts, year=year)) or (str(raw_ts) if raw_ts else None),
        "level": normalise_level(level, str(message)),
        "service": str(service or ""),
        "message": str(message),
    }
    upstream = _pick(merged, "upstream_service", "upstream", "dependency", "target_service", "peer_service", "remote_service", "called_service")
    if upstream and isinstance(upstream, str):
        out["upstream_service"] = upstream
    if stack:
        out["stack"] = (stack if isinstance(stack, str) else json.dumps(stack, default=str))[:3000]
    if raw.get("line"):
        out["line"] = raw["line"]
    for key, value in merged.items():
        if str(key).lower() not in known and key not in out and key not in {"error", "exception"}:
            out[key] = value
    return out


def _audit_from_proto(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Convert a Cloud Audit Log envelope into the flat audit-event form."""
    proto = raw.get("protoPayload")
    if not isinstance(proto, dict) or not proto.get("methodName"):
        return None
    method = str(proto["methodName"])
    if (proto.get("status") or {}).get("code"):
        return None  # A denied call is a symptom, not a change.
    if re.search(r"(?i)\b(?:get|list|query|read|search|describe)\w*$", method.rsplit(".", 1)[-1]):
        return None
    deltas = []
    for holder in (proto.get("serviceData"), proto.get("metadata")):
        policy = (holder or {}).get("policyDelta") if isinstance(holder, dict) else None
        if isinstance(policy, dict):
            deltas.extend(d for d in policy.get("bindingDeltas") or [] if isinstance(d, dict))
    event: dict[str, Any] = {
        "timestamp": raw.get("timestamp") or raw.get("receiveTimestamp"),
        "method_name": method,
        "resource": proto.get("resourceName") or "",
        "actor": (proto.get("authenticationInfo") or {}).get("principalEmail", ""),
        "service": proto.get("serviceName", ""),
    }
    removed = [d for d in deltas if str(d.get("action", "")).upper() == "REMOVE"]
    added = [d for d in deltas if str(d.get("action", "")).upper() == "ADD"]
    if removed:
        event["removed_role"] = removed[0].get("role")
        event["affected_principal"] = str(removed[0].get("member", "")).split(":", 1)[-1]
    if added:
        event["added_role"] = added[0].get("role")
        event.setdefault("affected_principal", str(added[0].get("member", "")).split(":", 1)[-1])
    request = proto.get("request")
    if isinstance(request, dict):
        event["request"] = request
        settings = formats.request_settings(request.get("body") or request, [proto.get("metadata"), proto.get("serviceData"), proto.get("response"), request])
        if settings:
            event["settings"] = settings
    event["summary"] = " ".join(
        str(p) for p in (
            method.rsplit(".", 1)[-1],
            f"removed {event['removed_role']}" if removed else "",
            f"added {event['added_role']}" if added else "",
            f"for {event['affected_principal']}" if event.get("affected_principal") else "",
            f"on {event['resource']}" if event["resource"] else "",
        ) if p
    )
    return event


def _to_float(value: Any) -> float | None:
    if isinstance(value, dict):
        value = next((value[k] for k in ("doubleValue", "int64Value", "value") if k in value), None)
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(str(value).replace(",", "").rstrip("%")) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def _normalise_points(raw_points: Any) -> list[dict[str, Any]]:
    points: list[tuple[Any, dict[str, Any]]] = []
    for raw in raw_points if isinstance(raw_points, list) else []:
        stamp: Any = None
        value: Any = None
        if isinstance(raw, dict):
            interval = raw.get("interval") or {}
            stamp = _pick(raw, "timestamp", "time", "ts", "t", "x") or interval.get("endTime") or interval.get("startTime")
            value = raw.get("value", raw.get("v", raw.get("y")))
        elif isinstance(raw, (list, tuple)) and len(raw) >= 2:
            stamp, value = raw[0], raw[1]
        number = _to_float(value)
        if number is None:
            continue
        when = parse_timestamp(stamp)
        points.append((when, {"timestamp": iso(when) or (str(stamp) if stamp else None), "value": number}))
    if points and all(p[0] for p in points):
        points.sort(key=lambda p: p[0])
    return [p[1] for p in points]


def _normalise_metrics(data: Any, default_name: str = "unnamed_metric") -> list[dict[str, Any]]:
    if isinstance(data, dict):
        if isinstance(data.get("resourceMetrics"), list):
            return _otel_metrics(data["resourceMetrics"])
        if isinstance(data.get("data"), dict) and isinstance(data["data"].get("result"), list):
            return [s for r in data["data"]["result"] for s in _normalise_metrics([r], default_name)]
        for key in ("series", "timeSeries", "time_series", "metrics", "results"):
            if isinstance(data.get(key), list):
                return _normalise_metrics(data[key], default_name)
            if isinstance(data.get(key), dict):
                return _normalise_metrics([{"metric_name": k, **(v if isinstance(v, dict) else {"points": v})} for k, v in data[key].items()], default_name)
        data = [data]
    if not isinstance(data, list):
        return []
    rows = [d for d in data if isinstance(d, dict)]
    if rows and not any(k in rows[0] for k in ("points", "values", "datapoints", "series", "data")):
        flat = _metrics_from_rows(rows, default_name)
        if flat:
            return flat
    out: list[dict[str, Any]] = []
    for raw in rows:
        metric = raw.get("metric")
        labels = dict(metric.get("labels") or metric) if isinstance(metric, dict) else {}
        resource = (raw.get("resource") or {}).get("labels", {}) if isinstance(raw.get("resource"), dict) else {}
        name = _pick(raw, "metric_name", "name", "display_name") or (metric if isinstance(metric, str) else None) or labels.get("__name__") or (metric or {}).get("type") or default_name
        service = _pick(raw, "service", "service_name", "job", "component") or _pick({**resource, **labels}, "service", "service_name", "job_name", "job", "app", "container_name") or ""
        out.append(
            {
                "metric_name": str(name),
                "service": str(service),
                "unit": str(raw.get("unit") or ""),
                "baseline": _to_float(raw.get("baseline")),
                "threshold": _to_float(_pick(raw, "threshold", "alert_threshold", "slo", "limit")),
                "direction": str(_pick(raw, "direction", "comparison", "bad_when") or ""),
                "points": _normalise_points(_pick(raw, "points", "values", "datapoints", "data") or []),
                "notes": str(raw.get("notes") or raw.get("description") or ""),
                "value": _to_float(_pick(raw, "value", "current", "current_value", "latest")),
            }
        )
    return out


def _otel_metrics(groups: list[Any]) -> list[dict[str, Any]]:
    out = []
    for group in groups:
        service = next((a.get("value", {}).get("stringValue", "") for a in (group.get("resource") or {}).get("attributes") or [] if a.get("key") == "service.name"), "")
        for scope in group.get("scopeMetrics") or []:
            for metric in scope.get("metrics") or []:
                points = [p for kind in ("gauge", "sum") for p in (metric.get(kind) or {}).get("dataPoints") or []]
                out.append({"metric_name": metric.get("name"), "service": service, "unit": metric.get("unit", ""), "points": [[p.get("timeUnixNano"), p.get("asDouble", p.get("asInt"))] for p in points]})
    return _normalise_metrics(out)


def _metrics_from_rows(rows: list[dict[str, Any]], default_name: str = "value") -> list[dict[str, Any]]:
    """Read metric tables, either long (timestamp, metric, value) or wide (timestamp, col_a, col_b)."""
    columns = {str(k).lower(): k for k in rows[0]}
    time_col = next((columns[c] for c in formats.TIME_KEYS if c in columns), None)
    if time_col is None:
        return []
    metric_col = next((columns[c] for c in ("metric", "metric_name", "name") if c in columns), None)
    value_col = columns.get("value")
    service_col = next((columns[c] for c in ("service", "service_name", "job", "component", "app") if c in columns), None)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    meta: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        service = str(row.get(service_col) or "") if service_col else ""
        if metric_col and value_col:
            key = (str(row.get(metric_col)), service)
            grouped.setdefault(key, []).append({"timestamp": row.get(time_col), "value": row.get(value_col)})
            meta.setdefault(key, {"threshold": _to_float(row.get(columns.get("threshold", ""))), "baseline": _to_float(row.get(columns.get("baseline", "")))})
        else:
            for name, original in columns.items():
                if original not in {time_col, service_col} and _to_float(row.get(original)) is not None:
                    name = default_name if name == "value" else name
                    grouped.setdefault((name, service), []).append({"timestamp": row.get(time_col), "value": row.get(original)})
    return [
        {
            "metric_name": name, "service": service, "unit": "", "direction": "", "notes": "", "value": None,
            "baseline": meta.get((name, service), {}).get("baseline"), "threshold": meta.get((name, service), {}).get("threshold"),
            "points": _normalise_points(points),
        }
        for (name, service), points in grouped.items()
    ]


def _normalise_commit(raw: dict[str, Any]) -> dict[str, Any] | None:
    nested = raw.get("commit") if isinstance(raw.get("commit"), dict) else {}
    author = _pick(raw, "author", "author_name", "committer", "user") or nested.get("author") or ""
    stamp = _pick(raw, "timestamp", "date", "authored_date", "committed_date", "committed_at", "merged_at", "created_at", "time")
    if isinstance(author, dict):
        stamp = stamp or author.get("date")
        author = author.get("name") or author.get("login") or author.get("username") or ""
    message = _pick(raw, "message", "title", "subject", "summary", "description") or nested.get("message") or ""
    files: list[str] = []
    patches: list[str] = []
    for item in _pick(raw, "files_changed", "files", "changed_files", "paths", "diffs") or []:
        if isinstance(item, dict):
            files.append(str(item.get("filename") or item.get("new_path") or item.get("path") or item.get("file") or ""))
            if item.get("patch") or item.get("diff"):
                patches.append(f"--- a/{files[-1]}\n+++ b/{files[-1]}\n{item.get('patch') or item.get('diff')}")
        else:
            files.append(str(item))
    diff = _pick(raw, "diff", "patch", "changes") or "\n".join(patches)
    if isinstance(diff, (list, dict)):
        diff = "\n".join(str(d) for d in diff) if isinstance(diff, list) else json.dumps(diff, indent=2, default=str)
    if not files and diff:
        files = sorted(set(re.findall(r"^\+\+\+ b/(\S+)", str(diff), re.MULTILINE)))
    sha = _pick(raw, "sha", "hash", "id", "revision", "commit_id") or (raw.get("commit") if isinstance(raw.get("commit"), str) else "") or ""
    if not (sha or message or diff):
        return None
    out = {
        "sha": str(sha), "timestamp": iso(parse_timestamp(stamp)) or (str(stamp) if stamp else None), "author": str(author),
        "message": str(message), "files_changed": [f for f in files if f], "diff": str(diff or ""),
    }
    for key in ("service", "repo", "repository", "component", "deployed_at", "pr", "branch"):
        if isinstance(raw.get(key), (str, int)):
            out[key] = str(raw[key])
    return out


def _parse_git_text(text: str) -> list[dict[str, Any]]:
    """Parse `git log -p` output or a bare diff."""
    blocks = re.split(r"(?m)^(?=commit [0-9a-f]{7,40}\b)", text)
    commits: list[dict[str, Any]] = []
    for block in blocks:
        header = re.match(r"commit ([0-9a-f]{7,40})", block)
        if not header:
            continue
        author = re.search(r"(?m)^Author:\s*([^<\n]+)", block)
        date = re.search(r"(?m)^(?:Author|Commit)?Date:\s*(.+)$", block)
        diff_at = block.find("diff --git")
        if diff_at < 0:
            diff_at = block.find("\n--- a/")
        head = block[: diff_at if diff_at >= 0 else len(block)]
        message = " ".join(line.strip() for line in head.splitlines() if line.startswith("    ") and line.strip())
        diff = block[diff_at:].strip() if diff_at >= 0 else ""
        commits.append(
            {
                "sha": header.group(1), "timestamp": iso(parse_timestamp(date.group(1))) if date else None,
                "author": author.group(1).strip() if author else "", "message": message,
                "files_changed": sorted(set(re.findall(r"(?m)^\+\+\+ b/(\S+)", diff))), "diff": diff,
            }
        )
    if not commits and re.search(r"(?m)^(?:diff --git|--- a/|@@ )", text):
        commits.append(
            {
                "sha": "", "timestamp": None, "author": "", "message": "Unattributed diff",
                "files_changed": sorted(set(re.findall(r"(?m)^\+\+\+ b/(\S+)", text))), "diff": text,
            }
        )
    return commits


def _normalise_fields(raw: Any) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Return {field: type} and per-field attributes (mode, default)."""
    if isinstance(raw, str):
        parsed, _ = _parse_json(raw)
        raw = parsed if parsed is not None else {}
    if isinstance(raw, dict) and "fields" in raw and isinstance(raw["fields"], (list, dict)):
        raw = raw["fields"]
    types: dict[str, Any] = {}
    attrs: dict[str, dict[str, Any]] = {}
    if isinstance(raw, dict):
        for name, spec in raw.items():
            if isinstance(spec, dict):
                types[str(name)] = spec.get("type", "unknown")
                attrs[str(name)] = {k: v for k, v in spec.items() if k != "type"}
            else:
                types[str(name)] = spec
    elif isinstance(raw, list):
        for spec in raw:
            if not isinstance(spec, dict) or not (spec.get("name") or spec.get("field") or spec.get("column")):
                continue
            name = str(spec.get("name") or spec.get("field") or spec.get("column"))
            kind = spec.get("type") or spec.get("data_type") or "unknown"
            if isinstance(kind, dict) and isinstance(kind.get("fields"), list):
                nested, nested_attrs = _normalise_fields(kind["fields"])
                types.update({f"{name}.{k}": v for k, v in nested.items()})
                attrs.update({f"{name}.{k}": v for k, v in nested_attrs.items()})
                kind = "record"
            elif isinstance(kind, list):
                kind = "|".join(sorted(str(k) for k in kind))
            types[name] = kind
            attrs[name] = {k: v for k, v in spec.items() if k not in {"name", "field", "column", "type", "data_type", "fields", "doc", "description"}}
            if isinstance(spec.get("fields"), list):
                nested, nested_attrs = _normalise_fields(spec["fields"])
                types.update({f"{name}.{k}": v for k, v in nested.items()})
                attrs.update({f"{name}.{k}": v for k, v in nested_attrs.items()})
    return types, attrs


def _normalise_subject(raw: dict[str, Any], rel: str) -> dict[str, Any]:
    name = str(_pick(raw, "subject", "table", "topic", "name", "dataset", "contract") or rel.rsplit("/", 1)[-1].rsplit(".", 1)[0])
    versions_raw = raw.get("versions") or raw.get("history")
    if not isinstance(versions_raw, list):
        versions_raw = [raw]
    versions = []
    for index, version in enumerate(v for v in versions_raw if isinstance(v, dict)):
        types, attrs = _normalise_fields(version.get("fields") or version.get("schema") or version.get("columns") or {})
        stamp = _pick(version, "updated_at", "created_at", "registered_at", "timestamp", "date", "effective_at")
        versions.append(
            {
                "version": version.get("version", index + 1),
                "updated_at": iso(parse_timestamp(stamp)) or (str(stamp) if stamp else None),
                "fields": types, "attributes": attrs,
                **({"changed_by": str(version["changed_by"])} if version.get("changed_by") else {}),
            }
        )
    return {
        "subject": name,
        "compatibility_mode": str(_pick(raw, "compatibility_mode", "compatibility", "compatibilitylevel") or "UNKNOWN"),
        "owner": str(raw.get("owner") or raw.get("producer") or "unknown"),
        "consumers": [str(c) for c in raw.get("consumers") or raw.get("downstream") or []],
        "versions": versions,
    }


def _merge_subjects(subjects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Combine one-version-per-file schemas that describe the same subject."""
    merged: dict[str, dict[str, Any]] = {}
    for subject in subjects:
        key = re.sub(r"(?i)[._-]?v(?:ersion)?[._-]?\d+$", "", subject["subject"])
        key = key if any(re.sub(r"(?i)[._-]?v(?:ersion)?[._-]?\d+$", "", s["subject"]) == key and s is not subject and len(s["versions"]) == 1 for s in subjects) and len(subject["versions"]) == 1 else subject["subject"]
        if key in merged:
            merged[key]["versions"].extend(subject["versions"])
            merged[key]["consumers"] = sorted(set(merged[key]["consumers"]) | set(subject["consumers"]))
        else:
            merged[key] = {**subject, "subject": key}

    def order(version: dict[str, Any]) -> tuple[int, float, str]:
        when = parse_timestamp(version.get("updated_at"))
        number = re.sub(r"[^\d.]", "", str(version.get("version", "")))
        return (0, float(number) if re.fullmatch(r"\d+(?:\.\d+)?", number) else 0.0, "") if number else (1, when.timestamp() if when else 0.0, "")

    for subject in merged.values():
        subject["versions"].sort(key=order)
    return list(merged.values())
