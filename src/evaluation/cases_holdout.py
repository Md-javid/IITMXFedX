"""Held-out incidents.

Written before the causal engine existed and first scored only after it was complete. The first score is recorded in
docs/EVALUATION.md. Results after any later fix are reported separately and must not be presented as held-out.
"""

from __future__ import annotations

from src.evaluation.builder import (
    API, AUTH, CODE, DATA, GCP, INFRA, PIPE, SCHEMA, SQL, Case, at, commit, log, series, signal,
)

HOLDOUT_CASES: tuple[Case, ...] = (
    Case(
        "hold01_worker_cap", PIPE,
        signal("scan-stream", "Streaming backlog growing", "Watermark is falling behind"),
        {
            "logs/app.jsonl": [log(m, "WARN", "scan-stream", "watermark lag 1900s, backlog 4.1M messages") for m in (3, 8, 20)],
            "repo/commits.json": [commit("31fe0aa", -12, "Cost saving", "scan-stream/pipeline_options.yaml", "@@ -2 +2 @@\n-max_num_workers: 40\n+max_num_workers: 3")],
            "metrics/m.json": {"series": [series("subscription_backlog_messages", "scan-stream", 1200, 4100000, 0, threshold=100000)]},
        },
        domains=(PIPE, INFRA), terms=(("max_num_workers",),),
    ),
    Case(
        "hold02_index_dropped", SQL,
        signal("consignee-lookup", "Lookup queries slow", "Query latency very high"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "consignee-lookup", "query on consignee_accounts timed out after 15s") for m in (1, 2, 3)],
            "repo/commits.json": [commit("77aa012", -20, "Remove unused objects", "consignee-lookup/migrations/0042.sql", "@@ -0,0 +1 @@\n+DROP INDEX idx_consignee_accounts_phone_hash;")],
            "metrics/m.json": {"series": [series("query_latency_ms", "consignee-lookup", 20, 15000, 0, threshold=500)]},
        },
        domains=(API, SQL, CODE, INFRA), terms=(("idx_consignee_accounts_phone_hash", "77aa012"),),
    ),
    Case(
        "hold03_feature_flag", CODE,
        signal("mobile-bff", "Mobile backend errors", "500 responses for shipment view"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "mobile-bff", "TypeError: Cannot read properties of undefined (reading 'legs') at buildTimeline (timeline.js:41)") for m in (1, 2)],
            "cloud_config/flags.json": {"feature_flags": [
                {"name": "multi_leg_timeline", "service": "mobile-bff", "changed_at": at(-3), "before": "off", "after": "on", "changed_by": "product-ops"},
                {"name": "dark_mode", "service": "web-portal", "changed_at": at(-2000), "before": "off", "after": "on", "changed_by": "product-ops"},
            ]},
            "metrics/m.json": {"series": [series("http_500_ratio", "mobile-bff", 0, 0.38, 0, threshold=0.01)]},
        },
        domains=(CODE,), terms=(("multi_leg_timeline",),), decoys=("dark_mode",), tags=("decoy",),
    ),
    Case(
        "hold04_vendor_api_retired", API,
        signal("duty-calculator", "Duty calculator failing", "Partner API errors"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "duty-calculator", "HTTP 410 Gone: endpoint /v1/duties has been retired, use /v2/duties") for m in (0, 1)],
            "repo/commits.json": [], "metrics/m.json": {"series": [series("partner_error_ratio", "duty-calculator", 0, 1, 0, threshold=0.05)]},
            "cloud_config/state.json": {"iam_bindings": [], "audit_events": [], "service_health": [{"service": "Cloud Run", "status": "AVAILABLE"}]},
        },
        domains=(API,), terms=(("/v1/duties", "retired"),),
    ),
    Case(
        "hold05_unexpected_currency", DATA,
        signal("cod-settlement", "COD settlement rejects", "Rows quarantined"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "cod-settlement", "validation failed: unexpected value 'XBT' in currency_code for 1822 rows from partner file cod_20261103.csv") for m in (2, 3)],
            "repo/commits.json": [], "metrics/m.csv": "timestamp,metric,value,threshold\n" + "\n".join(f"{at(m)},quarantined_rows,{0 if m < 0 else 1822},100" for m in range(-60, 31, 10)),
        },
        domains=(DATA,), terms=(("currency_code",),),
    ),
    Case(
        "hold06_subscription_deleted", INFRA,
        signal("exception-notifier", "Notifier not receiving messages", "Subscriber errors"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "exception-notifier", "NOT_FOUND: subscription projects/lane-prod/subscriptions/exceptions-sub does not exist") for m in (1, 2)],
            "cloud_config/audit.json": [{"timestamp": at(-2), "protoPayload": {"methodName": "google.pubsub.v1.Subscriber.DeleteSubscription", "resourceName": "projects/lane-prod/subscriptions/exceptions-sub", "serviceName": "pubsub.googleapis.com", "authenticationInfo": {"principalEmail": "cleanup-bot@lane-prod.iam.gserviceaccount.com"}}}],
            "metrics/m.json": {"series": [series("notifications_sent_success", "exception-notifier", 300, 0, 0, threshold=50)]},
        },
        domains=(INFRA, GCP), terms=(("exceptions-sub",), ("delete",)),
    ),
    Case(
        "hold07_required_field", SCHEMA,
        signal("pickup-events-consumer", "Producer messages rejected", "Schema validation errors"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "pickup-events-consumer", "message rejected: missing required field driver_shift_id") for m in (1, 5)],
            "schemas/pickup.json": {"subjects": [{"subject": "pickup-events", "compatibility_mode": "NONE", "consumers": ["pickup-events-consumer"], "versions": [
                {"version": 1, "updated_at": at(-50000), "fields": [{"name": "pickup_id", "type": "STRING", "mode": "REQUIRED"}, {"name": "driver_shift_id", "type": "STRING", "mode": "NULLABLE"}]},
                {"version": 2, "updated_at": at(-8), "fields": [{"name": "pickup_id", "type": "STRING", "mode": "REQUIRED"}, {"name": "driver_shift_id", "type": "STRING", "mode": "REQUIRED"}]},
            ]}]},
            "metrics/m.json": {"series": [series("rejected_messages", "pickup-events-consumer", 0, 900, 0, threshold=10)]},
        },
        domains=(SCHEMA,), terms=(("driver_shift_id",), ("required",)),
    ),
    Case(
        "hold08_provider_upgrade", PIPE,
        signal("linehaul-dag", "Linehaul DAG broken", "DAG import error"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "linehaul-dag", "Broken DAG: ImportError: cannot import name 'BigQueryExecuteQueryOperator' from 'airflow.providers.google.cloud.operators.bigquery'") for m in (0, 5)],
            "repo/commits.json": [commit("8c0ffee", -18, "Upgrade providers", "composer/requirements.txt", "@@ -1 +1 @@\n-apache-airflow-providers-google==9.0.0\n+apache-airflow-providers-google==11.0.0")],
            "metrics/m.json": {"series": [series("dag_import_errors", "linehaul-dag", 0, 1, 0, threshold=0.5)]},
        },
        domains=(CODE, PIPE), terms=(("apache-airflow-providers-google",), ("11.0.0",)),
    ),
    Case(
        "hold09_partition_filter", SQL,
        signal("network-cost-model", "Cost model query failing", "Query exceeded limits"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "network-cost-model", "Query exceeded limit for bytes billed: 5000000000000. 41203847561200 or higher required.") for m in (1, 2)],
            "repo/commits.json": [
                commit("3a3a3a3", -16, "Full history for cost model", "models/network_cost.sql", "@@ -5,3 +5,2 @@\n FROM curated.linehaul_events\n-WHERE _PARTITIONDATE >= DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY)\n GROUP BY lane"),
                commit("4b4b4b4", -2, "Update web copy", "web-portal/home.html", "@@ -1 +1 @@\n-<h1>Hi</h1>\n+<h1>Hello</h1>"),
            ],
            "metrics/m.json": {"series": [series("query_failures", "network-cost-model", 0, 1, 0, threshold=0.5)]},
        },
        domains=(SQL,), terms=(("3a3a3a3",),), decoys=("4b4b4b4",), tags=("decoy",),
    ),
    Case(
        "hold10_platform_outage_with_decoy", GCP,
        signal("customs-doc-ocr", "OCR backlog", "Pub/Sub publish failing"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "customs-doc-ocr", "google.api_core.exceptions.ServiceUnavailable: 503 pubsub.googleapis.com unavailable") for m in (1, 2, 9)],
            "cloud_config/health.json": {"service_health": [{"service": "Pub/Sub", "region": "us-central1", "status": "OUTAGE", "started_at": at(-1)}]},
            "repo/commits.json": [commit("aa55aa5", -30, "Improve fleet map colours", "fleet-map/theme.css", "@@ -1 +1 @@\n-color: red\n+color: blue")],
            "metrics/m.json": {"series": [series("publish_error_ratio", "customs-doc-ocr", 0, 0.92, 0, threshold=0.05)]},
        },
        domains=(GCP,), terms=(("pub/sub",), ("outage",)), decoys=("aa55aa5", "fleet-map"), tags=("decoy",),
    ),
    Case(
        "hold11_replicas_lowered", INFRA,
        signal("shipment-write-api", "Shipment API saturated", "Requests failing under load"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "shipment-write-api", "worker pool exhausted: 200 requests queued, rejecting") for m in (1, 2, 4)],
            "cloud_config/changes.json": {"config_diffs": [{"timestamp": at(-6), "resource": "hpa/shipment-write-api", "field": "spec.maxReplicas", "old_value": 30, "new_value": 4, "actor": "finops"}]},
            "metrics/m.json": {"series": [series("request_error_ratio", "shipment-write-api", 0.001, 0.33, 0, threshold=0.02)]},
        },
        domains=(INFRA,), terms=(("maxreplicas",), ("4",)),
    ),
    Case(
        "hold12_cache_ttl", API,
        signal("zone-resolver", "Zone resolver throttled", "Maps vendor returning errors"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "zone-resolver", "vendor maps API: 429 rate limit exceeded") for m in (1, 2)],
            "repo/commits.json": [
                commit("5151515", -9, "Fresher zones", "zone-resolver/cache.yaml", "@@ -1 +1 @@\n-cache_ttl_seconds: 86400\n+cache_ttl_seconds: 5"),
                commit("6262626", -3, "Rename test helper", "zone-resolver/tests/test_helper.py", "@@ -1 +1 @@\n-def mk(): ...\n+def make(): ..."),
            ],
            "metrics/m.json": {"series": [series("vendor_429_ratio", "zone-resolver", 0, 0.6, 0, threshold=0.02)]},
        },
        domains=(API,), terms=(("cache_ttl_seconds",),), decoys=("6262626",), tags=("decoy",),
    ),
    Case(
        "hold13_prometheus_text", INFRA,
        {"status": "firing", "alerts": [{"status": "firing", "labels": {"alertname": "PodCrashLooping", "service": "hub-camera-ingest", "severity": "critical"}, "annotations": {"summary": "hub-camera-ingest crash looping", "description": "Pod restarts above 5 in 10m"}, "startsAt": at(3), "fingerprint": "f00d"}]},
        {
            "logs/pod.log": "\n".join([f"{at(-10)} INFO [hub-camera-ingest] - frame batch ok", f"{at(1)} ERROR [hub-camera-ingest] - container killed: memory limit exceeded (exit code 137)"]),
            "repo/change.diff": "diff --git a/k8s/hub-camera-ingest.yaml b/k8s/hub-camera-ingest.yaml\n--- a/k8s/hub-camera-ingest.yaml\n+++ b/k8s/hub-camera-ingest.yaml\n@@ -20 +20 @@\n         limits:\n-          memory: 4Gi\n+          memory: 256Mi\n",
            "metrics/prom.json": {"status": "success", "data": {"resultType": "matrix", "result": [{"metric": {"__name__": "kube_pod_container_status_restarts", "service": "hub-camera-ingest"}, "values": [[1793696400 + 60 * m, "0" if m < 0 else "8"] for m in range(-30, 21, 5)]}]}},
        },
        domains=(INFRA,), terms=(("256mi",),), tags=("format",),
    ),
    Case(
        "hold14_false_alarm_after_deploy", "false_alarm",
        signal("locker-availability", "Brief error blip", "Error ratio crossed threshold during rollout", severity="P3", current_value=0.0, threshold=0.02, duration_seconds=90, error_rate=0.0),
        {
            "logs/app.jsonl": [log(m, "INFO", "locker-availability", "request ok, errors=0") for m in (-10, -1, 6, 12)],
            "repo/commits.json": [commit("d3ad001", -4, "Add locker address field to response", "locker-availability/handler.py", "@@ -9 +9,2 @@\n+    body['address'] = locker.address\n     return body")],
            "metrics/m.json": {"series": [series("error_ratio", "locker-availability", 0.0, 0.05, 0, threshold=0.02, recovers=5)]},
        },
        expect="false_alarm",
    ),
    Case(
        "hold15_contradiction", "uncertain",
        signal("dock-assignment", "Dock assignment error rate 40%", "Alert reports 40% request errors", error_rate=0.4),
        {
            "logs/app.jsonl": [log(m, "INFO", "dock-assignment", "assigned dock, status=200") for m in (-5, 0, 5, 10)],
            "metrics/m.json": {"series": [series("request_error_ratio", "dock-assignment", 0.001, 0.001, None, threshold=0.05)]},
        },
        expect="uncertain",
    ),
    Case(
        "hold16_signing_key_rotated", AUTH,
        signal("label-webhook", "Webhook signature rejected", "Partner rejects signed calls"),
        {
            "logs/app.jsonl": [
                log(1, "ERROR", "label-webhook", "401 Unauthorized: invalid signature", request={"client_secret": "c0rrect-horse-battery", "recipient_name": "Asha Raman", "phone": "+91 98765 43210"}),
                log(2, "ERROR", "label-webhook", "401 Unauthorized: invalid signature"),
            ],
            "cloud_config/audit.json": {"audit_events": [{"timestamp": at(-7), "method_name": "AddSecretVersion", "resource": "secrets/label-webhook-signing-key", "actor": "rotation-job", "summary": "Rotated label-webhook-signing-key to version 6"}]},
            "metrics/m.json": {"series": [series("webhook_reject_ratio", "label-webhook", 0, 1, 0, threshold=0.05)]},
        },
        domains=(AUTH,), terms=(("label-webhook-signing-key",),), secrets=("c0rrect-horse-battery", "98765 43210", "Asha Raman"), tags=("secrets",),
    ),
    Case(
        "hold17_unrelated_iam_decoy", SQL,
        signal("surcharge-model", "Surcharge model failing", "Model error in nightly build"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "surcharge-model", "Division by zero in models/surcharge.sql: weight / declared_value") for m in (1, 2)],
            "cloud_config/audit.json": {"audit_events": [{"timestamp": at(-3), "method_name": "SetIamPolicy", "resource": "projects/hr-prod", "actor": "admin", "affected_principal": "hr-reports@hr-prod.iam.gserviceaccount.com", "removed_role": "roles/storage.objectViewer", "summary": "Removed roles/storage.objectViewer from hr-reports"}]},
            "repo/commits.json": [commit("dada777", -75, "Simplify surcharge maths", "models/surcharge.sql", "@@ -3 +3 @@\n-  SAFE_DIVIDE(weight, declared_value) AS density\n+  weight / declared_value AS density")],
            "metrics/m.json": {"series": [series("model_failures", "surcharge-model", 0, 1, 0, threshold=0.5)]},
        },
        domains=(SQL,), terms=(("dada777",),), decoys=("hr-reports", "roles/storage.objectviewer"), tags=("decoy",),
    ),
    Case(
        "hold18_offset_timezones", INFRA,
        signal("cross-dock-planner", "Planner refusing connections", "Database connections failing"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "cross-dock-planner", "sorry, too many clients already: connection limit reached") for m in (1, 2)],
            "repo/commits.json": [
                {"sha": "1111aaa", "timestamp": "2026-11-03T14:20:00+05:30", "author": "a", "message": "Lower database limit", "files_changed": ["cross-dock-planner/db.tf"], "diff": "-  max_connections = 400\n+  max_connections = 40"},
                {"sha": "2222bbb", "timestamp": "2026-11-03T09:25:00Z", "author": "b", "message": "Raise worker count", "files_changed": ["cross-dock-planner/app.yaml"], "diff": "-  workers: 4\n+  workers: 5"},
            ],
            "metrics/m.json": {"series": [series("connection_errors", "cross-dock-planner", 0, 80, 0, threshold=5)]},
        },
        domains=(INFRA,), terms=(("max_connections",),), decoys=("2222bbb",), tags=("timing", "decoy"),
    ),
    Case(
        "hold19_retention", PIPE,
        signal("weekly-lane-report", "Weekly report failed", "Input partition missing"),
        {
            "logs/app.jsonl": [log(1, "ERROR", "weekly-lane-report", "input partition curated.lane_events$20261028 not found")],
            "repo/commits.json": [commit("9e9e9e9", -2900, "Reduce storage cost", "infra/lane_events_table.tf", "@@ -8 +8 @@\n-  partition_expiration_days = 90\n+  partition_expiration_days = 3")],
            "metrics/m.json": {"series": [series("report_failures", "weekly-lane-report", 0, 1, 0, threshold=0.5)]},
        },
        domains=(PIPE, INFRA, SQL), terms=(("partition_expiration_days",),),
    ),
    Case(
        "hold20_ambiguous_pair", "uncertain",
        signal("sort-optimizer", "Optimizer failing", "Service errors after maintenance window"),
        {
            "logs/app.jsonl": [log(m, "ERROR", "sort-optimizer", "RuntimeError: optimizer step failed") for m in (1, 2)],
            "repo/commits.json": [
                commit("abab001", -10, "Rework optimizer loop", "sort-optimizer/loop.py", "@@ -1 +1 @@\n-def step(x): return x\n+def step(x): return solve(x)"),
                commit("abab002", -9, "Rework optimizer scoring", "sort-optimizer/score.py", "@@ -1 +1 @@\n-def score(x): return 1\n+def score(x): return rank(x)"),
            ],
            "metrics/m.json": {"series": [series("error_ratio", "sort-optimizer", 0, 0.8, 0, threshold=0.05)]},
        },
        expect="uncertain", tags=("ambiguous",),
    ),
)
