"""Incidents whose evidence is in the formats that tools really export, not in this project's own layout.

Written in one sitting after the first held-out run, without looking at how the loader treats these formats, and run
once before any fix. The first score is in docs/EVALUATION.md. After that run the set became a development set.
"""

from __future__ import annotations

from src.evaluation.builder import API, AUTH, CODE, DATA, GCP, INFRA, PIPE, SCHEMA, SQL, TLS, Case, at, signal


def _csv(header: str, rows: list[tuple]) -> str:
    return "\n".join([header, *[",".join(str(c) for c in row) for row in rows]]) + "\n"


FORMAT_CASES: tuple[Case, ...] = (
    Case(
        "fmt01_git_log_text", CODE,
        signal("customs-parser", "customs-parser job failing", "Batch job exits with an error"),
        {
            "customs-parser.log": "\n".join([
                "2026-11-03 08:20:11,204 INFO [customs-parser] parsed 1822 declarations",
                "2026-11-03 09:01:44,019 ERROR [customs-parser] Traceback (most recent call last):",
                '  File "/app/parser/dates.py", line 31, in parse_eta',
                "    return datetime.strptime(raw, FORMAT)",
                "ValueError: time data '03/11/2026 09:00' does not match format '%Y-%m-%d %H:%M'",
                "2026-11-03 09:06:44,302 ERROR [customs-parser] ValueError: time data '03/11/2026 09:05' does not match format '%Y-%m-%d %H:%M'",
            ]),
            "git-log.txt": "\n".join([
                "commit 91ac77e2b0c4d15f8a6a4d9a3e0f7b6c5d4e3f21", "Author: R. Iyer <r.iyer@lane.example>", "Date:   Tue Nov 3 08:52:10 2026 +0000", "", "    Normalise ETA format", "",
                "diff --git a/parser/dates.py b/parser/dates.py", "index 3f2a1..9bc4d 100644", "--- a/parser/dates.py", "+++ b/parser/dates.py", "@@ -8,1 +8,1 @@",
                '-FORMAT = "%d/%m/%Y %H:%M"', '+FORMAT = "%Y-%m-%d %H:%M"', "",
                "commit 5d0f3a1122334455667788990011223344556677", "Author: S. Rao <s.rao@lane.example>", "Date:   Mon Nov 2 11:15:00 2026 +0000", "", "    Fix typo in README", "",
                "diff --git a/README.md b/README.md", "--- a/README.md", "+++ b/README.md", "@@ -1 +1 @@", "-Custms parser", "+Customs parser",
            ]),
            "metrics.csv": _csv("timestamp,metric,service,value", [(at(m), "failed_batches", "customs-parser", 0 if m < 0 else 6) for m in range(-60, 35, 5)]),
        },
        domains=(CODE, DATA, INFRA), terms=(("91ac77e",),), decoys=("5d0f3a1",),
    ),
    Case(
        "fmt02_kubernetes_text", INFRA,
        signal("parcel-gateway", "parcel-gateway pods restarting", "KubePodCrashLooping"),
        {
            "kubectl-get-events.txt": "\n".join([
                "LAST SEEN              TYPE      REASON      OBJECT                               MESSAGE",
                "2026-11-03T09:01:02Z   Warning   Unhealthy   pod/parcel-gateway-7c9d-x2x          Liveness probe failed: HTTP probe failed with statuscode: 404",
                "2026-11-03T09:01:32Z   Normal    Killing     pod/parcel-gateway-7c9d-x2x          Container parcel-gateway failed liveness probe, will be restarted",
                "2026-11-03T09:04:10Z   Warning   BackOff     pod/parcel-gateway-7c9d-x2x          Back-off restarting failed container parcel-gateway",
            ]),
            "change.diff": "\n".join([
                "# 2026-11-03T08:55:00Z helm upgrade parcel-gateway (revision 42) by platform-ci", "--- a/charts/parcel-gateway/values.yaml", "+++ b/charts/parcel-gateway/values.yaml", "@@ -20,3 +20,3 @@",
                " livenessProbe:", "   httpGet:", "-    path: /healthz", "+    path: /health/live",
            ]),
            "restarts.csv": _csv("time,container_restarts", [(at(m), 0 if m < 0 else 1 + m // 5) for m in range(-60, 35, 5)]),
        },
        domains=(INFRA, CODE, GCP), terms=(("/health/live", "liveness"),),
    ),
    Case(
        "fmt03_airflow_log_and_sql", SQL,
        signal("fct_shipments_daily", "Airflow task failed: build_fct_shipments", "dag analytics_daily task build_fct_shipments failed", dag="analytics_daily"),
        {
            "dag_id=analytics_daily/task_id=build_fct_shipments/attempt=1.log": "\n".join([
                "[2026-11-03, 08:59:58 UTC] {taskinstance.py:1345} INFO - Executing <Task(BigQueryInsertJobOperator): build_fct_shipments>",
                "[2026-11-03, 09:00:41 UTC] {taskinstance.py:1851} ERROR - Task failed with exception",
                "google.api_core.exceptions.BadRequest: 400 Unrecognized name: customer_ref at [14:9]",
                "[2026-11-03, 09:00:42 UTC] {taskinstance.py:1401} INFO - Marking task as UP_FOR_RETRY",
            ]),
            "models/fct_shipments.sql": "SELECT s.shipment_id,\n       s.customer_ref,\n       s.booked_at\nFROM staging.shipments s\n",
            "information_schema_columns_before.csv": _csv("table_name,column_name,data_type", [("staging.shipments", "shipment_id", "STRING"), ("staging.shipments", "customer_ref", "STRING"), ("staging.shipments", "booked_at", "TIMESTAMP")]),
            "ddl_history.sql": "-- 2026-11-03T08:31:00Z run by crm-migration\nALTER TABLE staging.shipments RENAME COLUMN customer_ref TO account_ref;\n",
        },
        domains=(SCHEMA, SQL), terms=(("customer_ref",),),
    ),
    Case(
        "fmt04_cloud_logging_export", GCP,
        {"incident": {
            "incident_id": "0.nq2w8x", "policy_name": "Cloud SQL connection errors", "resource_name": "booking-api", "summary": "Error rate above 5 percent for booking-api", "started_at": at(2),
            "severity": "critical", "resource": {"labels": {"env": "production", "service_name": "booking-api"}},
        }},
        {
            "downloaded-logs-20261103.json": [
                {"insertId": "a1", "timestamp": at(1), "severity": "ERROR", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "booking-api"}}, "textPayload": "FATAL: remaining connection slots are reserved for non-replication superuser connections"},
                {"insertId": "a2", "timestamp": at(3), "severity": "ERROR", "resource": {"type": "cloud_run_revision", "labels": {"service_name": "booking-api"}}, "jsonPayload": {"message": "could not acquire connection: FATAL: remaining connection slots are reserved for non-replication superuser connections"}},
                {"insertId": "z9", "timestamp": at(-7), "severity": "NOTICE", "logName": "projects/lane-prod/logs/cloudaudit.googleapis.com%2Factivity", "resource": {"type": "cloudsql_database", "labels": {"database_id": "lane-prod:booking-db"}},
                 "protoPayload": {"methodName": "cloudsql.instances.patch", "resourceName": "projects/lane-prod/instances/booking-db", "authenticationInfo": {"principalEmail": "terraform@lane-prod.iam.gserviceaccount.com"},
                                  "request": {"body": {"settings": {"databaseFlags": [{"name": "max_connections", "value": "50"}]}}}, "metadata": {"previousDatabaseFlags": [{"name": "max_connections", "value": "400"}]}}},
            ],
        },
        domains=(GCP, INFRA, AUTH, API), terms=(("max_connections", "booking-db"),),
    ),
    Case(
        "fmt05_terraform_plan_and_nginx", INFRA,
        signal("label-api", "label-api returning 502", "Gateway errors on label-api"),
        {
            "nginx/error.log": "\n".join([
                "2026/11/03 09:01:15 [error] 31#31: *8812 upstream prematurely closed connection while reading response header from upstream, client: 10.1.2.3, server: label-api, request: \"POST /labels HTTP/1.1\"",
                "2026/11/03 09:02:40 [error] 31#31: *8840 upstream prematurely closed connection while reading response header from upstream, client: 10.1.2.9, server: label-api, request: \"POST /labels HTTP/1.1\"",
            ]),
            "app/stderr.log": "2026-11-03T09:01:15Z label-api Memory limit of 256 MiB exceeded with 271 MiB used. Consider increasing the memory limit\n2026-11-03T09:02:40Z label-api Memory limit of 256 MiB exceeded with 268 MiB used. Consider increasing the memory limit\n",
            "terraform-apply-2026-11-03T0854Z.txt": "\n".join([
                "Terraform will perform the following actions:", "", "  # google_cloud_run_v2_service.label_api will be updated in-place", '  ~ resource "google_cloud_run_v2_service" "label_api" {',
                '        name = "label-api"', "      ~ template {", "          ~ containers {", "              ~ resources {", "                  ~ limits = {", '                      ~ "memory" = "1Gi" -> "256Mi"',
                "                    }", "                }", "            }", "        }", "    }", "", "Plan: 0 to add, 1 to change, 0 to destroy.", "Apply complete! Resources: 0 added, 1 changed, 0 destroyed.",
            ]),
        },
        domains=(INFRA, GCP), terms=(("memory",), ("256mi",)),
    ),
    Case(
        "fmt06_chat_only", INFRA,
        signal("route-optimizer", "Route optimizer output looks wrong", "Planners report odd routes", severity="P3"),
        {
            "slack-export.txt": "[09:12] priya: routes for hub 14 look strange today\n[09:14] arun: probably the network again?\n[09:15] priya: or the new laptops, who knows\n[09:20] arun: it is definitely the database, trust me\n",
            "ticket-4471.md": "# Routes look odd\n\nSeveral planners say the suggested routes are longer than usual. No error is shown.\n",
        },
        expect="uncertain",
    ),
    Case(
        "fmt07_partner_file_changed", DATA,
        signal("partner-manifest-import", "Import failed for partner manifest", "File rejected"),
        {
            "import.log": "2026-11-03T08:01:00Z INFO partner-manifest-import read 2210 rows from manifest_20261102.csv\n2026-11-03T09:01:00Z ERROR partner-manifest-import pandas.errors.ParserError: Error tokenizing data. C error: Expected 5 fields in line 3, saw 6 (file manifest_20261103.csv)\n",
            "manifest_20261102.csv": _csv("awb,origin,destination,weight_kg,service", [("771001", "MAA", "BOM", "1.2", "EXP"), ("771002", "DEL", "BOM", "0.8", "STD")]),
            "manifest_20261103.csv": "awb,origin,destination,weight_kg,service\n771101,MAA,BOM,1.2,EXP\n771102,DEL,BOM,0,8,STD\n771103,BLR,HYD,2,1,EXP\n",
            "email.txt": "From: partner operations\nDate: Tue, 3 Nov 2026 07:40:00 +0000\nSubject: Locale of our export server\n\nOur export server was reinstalled last night with a new locale. Please tell us if anything looks different.\n",
        },
        domains=(DATA, SCHEMA, PIPE), terms=(("expected 5 fields", "manifest_20261103"),),
    ),
    Case(
        "fmt08_release_table", CODE,
        signal("quote-engine", "quote-engine 500 errors", "HTTP 500 rate above 20 percent"),
        {
            "server.log": "\n".join([
                "03-Nov-2026 09:01:07.112 SEVERE [http-nio-8080-exec-4] com.lane.quote.QuoteServlet.doPost Servlet.service() threw exception",
                "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.Long (java.lang.Integer and java.lang.Long are in module java.base)",
                "\tat com.lane.quote.DiscountRule.apply(DiscountRule.java:57)", "\tat com.lane.quote.QuoteServlet.doPost(QuoteServlet.java:41)",
                "03-Nov-2026 09:03:10.007 SEVERE [http-nio-8080-exec-9] com.lane.quote.QuoteServlet.doPost Servlet.service() threw exception",
                "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.Long (java.lang.Integer and java.lang.Long are in module java.base)",
            ]),
            "releases.csv": _csv("service,version,previous_version,deployed_at,deployed_by,notes", [
                ("quote-engine", "3.4.0", "3.3.9", at(-5), "release-bot", "New discount rules"), ("tracking-web", "8.1.2", "8.1.1", at(-200), "release-bot", "Copy changes"),
            ]),
            "http_5xx_ratio.csv": _csv("time,value", [(at(m), 0.002 if m < 0 else 0.27) for m in range(-60, 35, 5)]),
        },
        domains=(CODE,), terms=(("3.4.0",),), decoys=("8.1.2",),
    ),
    Case(
        "fmt09_postgres_lock", SQL,
        signal("shipment-writer", "shipment-writer timeouts", "Writes to shipments are failing"),
        {
            "postgresql.log": "\n".join([
                "2026-11-03 08:58:01.311 UTC [411] migrator@shipping LOG:  statement: ALTER TABLE shipments ADD CONSTRAINT shipments_hub_fk FOREIGN KEY (hub_id) REFERENCES hubs(id);",
                "2026-11-03 09:00:31.002 UTC [522] writer@shipping ERROR:  canceling statement due to lock timeout",
                "2026-11-03 09:00:31.002 UTC [522] writer@shipping STATEMENT:  INSERT INTO shipments (id, hub_id) VALUES ($1, $2)",
                "2026-11-03 09:01:12.440 UTC [530] writer@shipping ERROR:  canceling statement due to lock timeout",
            ]),
            "migrations.json": {"applied": [{"id": "0191_shipments_hub_fk", "started_at": at(-2), "finished_at": None, "status": "running", "sql": "ALTER TABLE shipments ADD CONSTRAINT shipments_hub_fk FOREIGN KEY (hub_id) REFERENCES hubs(id);"}]},
        },
        domains=(SQL, SCHEMA, INFRA, API), terms=(("lock timeout", "shipments_hub_fk", "alter table"),),
    ),
    Case(
        "fmt10_property_change_list", INFRA,
        signal("event-relay", "event-relay cannot publish", "Produce requests rejected"),
        {
            "relay.log": "2026-11-03T09:00:40.120+00:00 | ERROR | event-relay | org.apache.kafka.common.errors.RecordTooLargeException: The request included a message larger than the max message size the server will accept.\n2026-11-03T09:01:40.120+00:00 | ERROR | event-relay | org.apache.kafka.common.errors.RecordTooLargeException: The request included a message larger than the max message size the server will accept.\n",
            "config_changes.yaml": "changes:\n  - when: 2026-11-03T08:49:00Z\n    who: kafka-admins\n    target: topic/parcel-events\n    property: max.message.bytes\n    old: 5242880\n    new: 1048576\n  - when: 2026-10-20T10:00:00Z\n    who: kafka-admins\n    target: topic/driver-shifts\n    property: retention.ms\n    old: 604800000\n    new: 259200000\n",
        },
        domains=(INFRA, API, PIPE), terms=(("max.message.bytes",),), decoys=("driver-shifts",),
    ),
    Case(
        "fmt11_opentelemetry", INFRA,
        signal("fleet-telemetry", "fleet-telemetry export failures", "Exports to the warehouse are failing"),
        {
            "otel-logs.json": {"resourceLogs": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "fleet-telemetry"}}]}, "scopeLogs": [{"logRecords": [
                {"timeUnixNano": "1793696460000000000", "severityText": "ERROR", "body": {"stringValue": "connect ECONNREFUSED warehouse-proxy:6433"}},
                {"timeUnixNano": "1793696520000000000", "severityText": "ERROR", "body": {"stringValue": "connect ECONNREFUSED warehouse-proxy:6433"}},
            ]}]}]},
            "commits.json": [{"id": "e81f0aa", "committed_date": at(-9), "author_name": "Dev", "title": "Point exporter at the pooled port", "diffs": [{"new_path": "deploy/configmap.yaml", "diff": "@@ -4 +4 @@\n-  WAREHOUSE_PORT: \"5432\"\n+  WAREHOUSE_PORT: \"6433\"\n"}]}],
        },
        domains=(INFRA, AUTH, API), terms=(("e81f0aa", "warehouse_port"),),
    ),
    Case(
        "fmt12_prometheus_false_alarm", API,
        {"version": "4", "status": "resolved", "alerts": [{
            "status": "resolved", "fingerprint": "9f1c2b7d", "startsAt": at(0), "endsAt": at(6), "labels": {"alertname": "HighLatency", "service": "hub-lookup", "severity": "warning"},
            "annotations": {"summary": "p99 latency above 800 ms", "description": "Latency was above the limit for 5 minutes"},
        }]},
        {
            "p99_latency_ms.csv": _csv("timestamp,service,value", [(at(m), "hub-lookup", 1100 if 0 <= m < 5 else 240) for m in range(-60, 65, 5)]),
            "hub-lookup.log": f"{at(-10)} INFO hub-lookup served 1200 requests\n{at(10)} INFO hub-lookup served 1190 requests\n{at(30)} INFO hub-lookup served 1240 requests\n",
        },
        expect="false_alarm",
    ),
    Case(
        "fmt13_plain_text_rotation", AUTH,
        {"event": {"event_type": "incident.triggered", "occurred_at": at(3), "data": {"id": "Q1TOKEN", "title": "invoice-mailer cannot send", "urgency": "high", "service": {"summary": "invoice-mailer"}}}},
        {
            "app.log": "time=2026-11-03T09:00:20Z level=error service=invoice-mailer msg=\"535 5.7.8 Username and Password not accepted\"\ntime=2026-11-03T09:02:20Z level=error service=invoice-mailer msg=\"535 5.7.8 Username and Password not accepted\"\n",
            "operations-journal.txt": "2026-11-03 08:50 UTC  security-team  rotated smtp relay password for secret smtp-relay-credentials (version 7), version 6 disabled\n2026-11-02 14:00 UTC  network-team  replaced switch in building 4\n",
            "deploy/invoice-mailer.yaml": "env:\n  - name: SMTP_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: smtp-relay-credentials\n        version: \"6\"\n",
        },
        domains=(AUTH,), terms=(("smtp-relay-credentials", "smtp relay password"),), decoys=("switch",),
    ),
    Case(
        "fmt14_vendor_drops_protocol", API,
        signal("carrier-bridge", "carrier-bridge requests failing", "Every request to the carrier gateway fails"),
        {
            "bridge.log": "2026-11-03T08:30:00Z INFO carrier-bridge 200 OK from gateway.carrier.example\n2026-11-03T09:00:05Z ERROR carrier-bridge HTTP 426 Upgrade Required: TLS 1.1 is no longer supported by gateway.carrier.example, use TLS 1.2 or later\n2026-11-03T09:01:05Z ERROR carrier-bridge HTTP 426 Upgrade Required: TLS 1.1 is no longer supported by gateway.carrier.example, use TLS 1.2 or later\n",
            "carrier-notice.md": "# Notice from the carrier\n\nFrom 3 November 2026 09:00 UTC the gateway accepts TLS 1.2 and later only.\n",
        },
        domains=(API, TLS, INFRA, AUTH), terms=(("tls 1.1",),),
    ),
)
