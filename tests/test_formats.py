"""Readers for exported text formats, and the loader that chooses between them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.facts.effects import audit_effects, classify_new_value, classify_setting
from src.facts.text import mentions, product_versions, resource_name
from src.facts.timeutil import find_timestamp, iso, parse_timestamp
from src.security.read_only_guard import ReadOnlyGuard
from src.tools import formats
from src.tools.bundle import BundleLoader, EvidenceBundle
from src.tools.metrics_tool import analyse_series


def load(tmp_path: Path, files: dict[str, str]) -> EvidenceBundle:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return BundleLoader(tmp_path).load(ReadOnlyGuard())


@pytest.mark.parametrize(
    "text",
    [
        "2026-11-03T09:01:07Z", "2026-11-03 09:01:07,000", "2026-11-03, 09:01:07 UTC", "2026/11/03 09:01:07", "03/Nov/2026:09:01:07 +0000", "03-Nov-2026 09:01:07.000",
        "Tue Nov  3 09:01:07 2026", "Tue, 3 Nov 2026 09:01:07 +0000", "20261103T090107Z", "2026-11-03 14:31:07 IST", "2026-11-03 14:31:07 +0530", 1793696467, "1793696467000",
        "1793696467000000000", "Nov  3 09:01:07", "E1103 09:01:07.000000",
    ],
)
def test_one_moment_in_many_formats(text: object) -> None:
    assert iso(parse_timestamp(text, year=2026)) == "2026-11-03T09:01:07Z"


def test_a_time_without_a_year_is_not_guessed() -> None:
    assert parse_timestamp("Nov  3 09:01:07") is None
    assert find_timestamp("took 1793696460 bytes") is None


@pytest.mark.parametrize(
    ("line", "level", "service", "part"),
    [
        ("Nov  3 09:01:07 web-1 rate-api[812]: ERROR could not load tariff", "ERROR", "rate-api", "could not load tariff"),
        ("Nov  3 09:01:07 web-1 kernel: Out of memory: Killed process 812 (java)", "ERROR", "", "Killed process 812 (java)"),
        ('10.1.2.3 - - [03/Nov/2026:09:01:07 +0000] "GET /rates HTTP/1.1" 503 12', "ERROR", "", "HTTP 503 for GET /rates"),
        ('10.1.2.3 - - [03/Nov/2026:09:01:07 +0000] "GET /rates HTTP/1.1" 200 12', "INFO", "", "HTTP 200"),
        ("2026/11/03 09:01:15 [error] 31#31: *8812 upstream prematurely closed connection", "ERROR", "", "upstream prematurely closed"),
        ("2026-11-03 09:00:00,120 - billing-sync - ERROR - could not load", "ERROR", "billing-sync", "could not load"),
        ("2026-11-03 09:00:31.002 UTC [522] writer@shipping ERROR:  canceling statement due to lock timeout", "ERROR", "", "canceling statement"),
        ("03-Nov-2026 09:01:07.112 SEVERE [http-nio-8080-exec-4] com.lane.Quote.doPost threw", "ERROR", "", "com.lane.Quote"),
        ("2026-11-03T09:00:33Z tracking-sync getaddrinfo ENOTFOUND sftp.partner.internal", "ERROR", "", "ENOTFOUND"),
        ("2026-11-03T09:00:33Z label-api Memory limit of 256 MiB exceeded with 271 MiB used", "ERROR", "", "256 MiB"),
        ("2026-11-03T09:00:33Z orders-api: finished with 0 errors", "INFO", "orders-api", "0 errors"),
    ],
)
def test_log_lines(line: str, level: str, service: str, part: str) -> None:
    (record,) = formats.parse_log_text(line, year=2026)
    assert (record["level"], record["service"]) == (level, service)
    assert part in record["message"]
    assert record["timestamp"].startswith("2026-11-03T09:0")


def test_a_stack_trace_stays_with_its_error() -> None:
    records = formats.parse_log_text(
        "2026-11-03 09:00:41 ERROR etl-run: Task failed\nTraceback (most recent call last):\n  File \"/x.py\", line 3, in run\n    go()\nValueError: bad date\n2026-11-03 09:00:42 INFO etl-run: retrying"
    )
    assert len(records) == 2
    assert "ValueError: bad date" in records[0]["message"] and 'File "/x.py"' not in records[0]["message"]
    assert 'File "/x.py"' in records[0]["stack"]


@pytest.mark.parametrize(
    ("line", "journal", "expected"),
    [
        ("changed max_connections from 400 to 50", False, {"field": "max_connections", "before": "400", "after": "50"}),
        ("pool_size on orders-api: 20 -> 5 by arun", True, {"field": "pool_size", "before": "20", "after": "5", "resource": "orders-api"}),
        ("statement: ALTER TABLE a.b ADD COLUMN x int;", False, {"method_name": "ALTER TABLE", "resource": "a.b"}),
        ("security-team  rotated the password for secret relay-credentials", True, {"actor": "security-team", "resource": "relay-credentials"}),
        ("security-team  rotated the password for secret relay-credentials", False, None),
        ("Task state from queued to running", False, None),
        ("task_state: queued -> running", False, None),
        ("updated 30 rows in orders", True, None),
        ("please do not alter table orders today", True, None),
        ("we think someone will change the pool", True, None),
    ],
)
def test_changes_written_as_text(line: str, journal: bool, expected: dict | None) -> None:
    change = formats.change_from_line(line, "2026-11-03T09:00:00Z", journal=journal)
    if expected is None:
        assert change is None
    else:
        assert change is not None and {k: change.get(k) for k in expected} == expected


def test_terraform_output_says_whether_it_was_applied() -> None:
    plan = '# google_sql.db will be updated in-place\n  ~ resource "google_sql" "db" {\n      name = "orders-db"\n    ~ tier = "db-n1" -> "db-f1"\n  }\nPlan: 0 to add, 1 to change, 0 to destroy.\n'
    (planned,) = formats.terraform_changes(plan)
    (applied,) = formats.terraform_changes(plan + "Apply complete!")
    assert planned["settings"] == [{"field": "tier", "before": "db-n1", "after": "db-f1"}]
    assert "orders-db" in planned["resource"]
    assert "planned" in planned["summary"] and "planned" not in applied["summary"]


def test_tables_and_pod_names() -> None:
    rows = formats.parse_table("NAME              READY   STATUS\nrates-7c9d8f-x2x4b   0/1     CrashLoopBackOff\n")
    assert rows == [{"name": "rates-7c9d8f-x2x4b", "ready": "0/1", "status": "CrashLoopBackOff"}]
    assert formats.parse_table("| a | b |\n|---|---|\n| 1 | 2 |") == [{"a": "1", "b": "2"}]
    assert formats.parse_table("just two\nlines of text") == []
    assert formats.workload_of("pod/rates-7c9d8f-x2x4b") == "rates"
    assert formats.workload_of("deployment/api-gateway") == "api-gateway"


def test_audit_entry_settings_with_and_without_history() -> None:
    known = formats.request_settings({"settings": {"databaseFlags": [{"name": "max_connections", "value": "50"}]}}, {"previousFlags": [{"name": "max_connections", "value": "400"}]})
    assert known == [{"field": "max_connections", "before": "400", "after": "50"}]
    assert classify_setting("max_connections", "400", "50") == "limit_lowered.capacity"
    # Without the earlier value the direction is unknown, and the effect must say so.
    assert classify_new_value("max_connections", "50") == "limit_set.capacity"
    assert audit_effects({"method_name": "x.patch", "settings": [{"field": "max_connections", "before": None, "after": "50"}]})[0].kind == "limit_set.capacity"


def test_names() -> None:
    assert resource_name("projects/p/instances/booking-db") == "booking-db"
    assert resource_name("projects/p/secrets/db-password/versions/3") == "db-password"
    assert resource_name("label-api (google_run.label_api)") == "label-api"
    assert product_versions("TLS 1.1 is not supported, use TLS 1.2 or later") == {"tls 1.1", "tls 1.2"}
    assert mentions("order-api", "orderApi failed") and not mentions("order-api", "reorder-api failed")


def test_a_filling_disk_is_a_breach_however_slow() -> None:
    points = [{"timestamp": f"2026-11-03T0{h}:00:00Z", "value": float(v)} for h, v in enumerate((80, 83, 86, 89, 92, 95, 98))]
    series = {"metric_name": "disk_used_percent", "service": "x", "unit": "", "baseline": None, "threshold": None, "points": points}
    assert analyse_series(series)["sustained_breach"]
    # "unready" must not be read as "ready".
    blip = [{"timestamp": p["timestamp"], "value": v} for p, v in zip(points, (0, 0, 0, 2, 0, 0, 0))]
    result = analyse_series({**series, "metric_name": "unready_replicas", "points": blip})
    assert result["recovered_to_baseline"] and not result["lower_is_worse"]


def test_loader_recognises_exports_by_content(tmp_path: Path) -> None:
    bundle = load(
        tmp_path,
        {
            "app.log": '{"level":"error","msg":"boom failed","service":"a-b","time":"2026-11-03T09:00:01Z"}\n',
            "search.json": json.dumps({"took": 1, "hits": {"hits": [{"_source": {"@timestamp": "2026-11-03T09:00:02Z", "log": {"level": "error"}, "service": {"name": "eta-api"}, "message": "Unhandled error"}}]}}),
            "releases.csv": "service,version,previous_version,deployed_at\nquote,3.4.0,3.3.9,2026-11-03T08:55:00Z\n",
            "history.tsv": "changed_at\tservice\tkey\told_value\tnew_value\n2026-11-03T08:50:00Z\tgeo\tworkers\t4\t64\n",
            "queue_depth.csv": "time,value\n2026-11-03T08:55:00Z,1\n2026-11-03T09:00:00Z,50\n",
            "columns.csv": "table_name,column_name,data_type\norders,id,STRING\norders,total,NUMERIC\n",
            "shipments_20261103.csv": "id,weight,unit\n1,2.5,kg\n2,3,1,kg\n",
            "status.json": json.dumps({"incidents": [{"service_name": "Google Cloud Pub/Sub", "status_impact": "SERVICE_DISRUPTION", "begin": "2026-11-03T08:58:00Z", "end": None, "external_desc": "Errors"}]}),
            "ddl.sql": "-- 2026-11-03 08:20 UTC by admins\nALTER TABLE a.b RENAME COLUMN x TO y;\n",
        },
    )
    assert not bundle.problems
    assert {r["service"] for r in bundle.logs} == {"a-b", "eta-api"}
    assert bundle.cloud["deployments"][0]["version"] == "3.4.0"
    assert (bundle.cloud["config_diffs"][0]["field"], bundle.cloud["config_diffs"][0]["after"]) == ("workers", "64")
    assert [m["metric_name"] for m in bundle.metrics] == ["queue_depth"]
    assert bundle.subjects[0]["subject"] == "orders" and set(bundle.subjects[0]["versions"][0]["fields"]) == {"id", "total"}
    assert bundle.samples[0]["malformed_rows"] == 1
    assert bundle.cloud["service_health"][0]["service"] == "Google Cloud Pub/Sub"
    assert audit_effects(bundle.cloud["audit_events"][0])[0].kind == "field_renamed"


def test_data_rows_never_enter_the_profile_unless_malformed(tmp_path: Path) -> None:
    bundle = load(tmp_path, {"people_1.csv": "name,city,note\nA. Person,Chennai,ok\nB. Person,Mumbai,ok,extra\n"})
    assert "Chennai" not in json.dumps(bundle.samples)
    assert "Mumbai" in json.dumps(bundle.samples)
