# INC-2026-0202: GCP BigQuery Settlement Loader Failing with HTTP 403 PERMISSION_DENIED

**Waiting for a human decision.** Nothing has been changed or executed.

|  |  |
|---|---|
| Service | gcp-settlement-loader (production) |
| Verdict | Incident |
| Severity | P1 |
| Failure class | auth_iam_and_connectivity_failure |
| Confidence | 0.95, high confidence |
| Failure began | 2026-12-16T02:14:12Z (first error in gcp-settlement-loader) |
| Package | PKG-INC-2026-0202-run-d01bebc5, revision 1 |
| Content digest | 7b8817c5453f8a165b8f7386f2c1f575a4aacd8e4a43b0ac25db42dced13b388 |

## Root cause

Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com, at 2026-12-16 02:10 UTC, 4 min before the failure began. The configuration history also records this change. This led to a failure in 'gcp-settlement-loader': permission denied. The error was: "google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData denied on dataset".

Evidence: EV-002, EV-001, EV-003

**Why this confidence:** Best explanation scores 1.00 (timing 1.00, scope 1.00, mechanism 1.00). 4 independent source(s) returned usable data. No other candidate comes close. The change is recorded in more than one system. This is a heuristic score, not a probability.

## Recommendation

Recommended: restore roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com. settlement-etl@fedex-smart-prod.iam.gserviceaccount.com can use the permissions in roles/bigquery.dataEditor on project fedex-smart-prod. No other identity changes, and no restart is needed.

| Impact |  |
|---|---|
| Of the incident | bq_load_task_failure_rate moved from 0 to 1, against a limit of 0.05, and has not recovered. 'gcp-settlement-loader' logged this failure 1 time(s) in the retrieved window. |
| Of the change | settlement-etl@fedex-smart-prod.iam.gserviceaccount.com can use the permissions in roles/bigquery.dataEditor on project fedex-smart-prod. No other identity changes, and no restart is needed. |
| Of doing nothing | Every call that needs the missing permission keeps failing, and 'gcp-settlement-loader' stays down or falls further behind. |

### Options

|  | Option | For | Against | Risk | Time to restore |
|---|---|---|---|---|---|
| A (recommended) | Restore roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com. Grant roles/bigquery.dataEditor to settlement-etl@fedex-smart-prod.iam.gserviceaccount.com on project fedex-smart-prod again, through the infrastructure repository so that the next apply does not remove it. | Takes effect within minutes, without a release; Returns to access that was working | May conflict with the reason for the removal | medium | About 15 minutes after approval |
| B | Grant a narrower custom role. Create a custom role with only the permission named in the error, and grant that. | Smallest possible access | Other permissions from the old role may turn out to be needed; One more role to maintain | medium | Under an hour |
| C | Take no action. Leave the system as it is. | No risk from a change | Every call that needs the missing permission keeps failing, and 'gcp-settlement-loader' stays down or falls further behind. | high | Unknown |

### Proposed steps (not executed)

**1. Restore roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com** (fix, Cloud platform team, about 15 min)

Grant roles/bigquery.dataEditor to settlement-etl@fedex-smart-prod.iam.gserviceaccount.com on project fedex-smart-prod again, through the infrastructure repository so that the next apply does not remove it. Evidence: EV-002, EV-001.

```text
# Proposal for review. Not executed.
# Add to the infrastructure repository. Attach the output of `terraform plan` to the pull request.
resource "google_project_iam_member" "settlement_etl_dataeditor" {
  project = "fedex-smart-prod"
  role    = "roles/bigquery.dataEditor"
  member  = "serviceAccount:settlement-etl@fedex-smart-prod.iam.gserviceaccount.com"
}
```

**2. Reprocess the affected window** (fix, Owner of gcp-settlement-loader, about 60 min)

Once the fix is confirmed, rerun 'gcp-settlement-loader' for data from 2026-12-16T02:14:12Z until the fix took effect. Check first that a rerun replaces rows and does not add duplicates. Evidence: EV-001.

```text
# Proposal for review. Not executed.
# Service: gcp-settlement-loader
# Window:  2026-12-16T02:14:12Z until the fix is confirmed
# Compare source and target row counts for the window before and after.
```

**3. Check access changes against live usage** (prevent, Owner of gcp-settlement-loader, about 240 min)

Before a role is removed, compare it with the last 90 days of use in IAM Recommender, and alert on the first permission error from a production identity. Evidence: EV-002.

```text
# Proposal for review. Not executed.
# Track as separate work after recovery. It is not needed to resolve this incident.
```

### Risk: medium

- It restores access that was removed by iam-cleanup-automation@fedex-smart-prod.iam.gserviceaccount.com, possibly on purpose.
- The binding covers the whole project. Narrow it to one dataset, bucket or topic if that is all 'settlement-etl' uses.
- Watch for: access wider than the failing call needs.
- Downstream dependents 'finance-settlement-dashboard' and 'carrier-payout-export' rely on project fedex-smart-prod and may be serving stale or missing data that also requires validation or backfill (EV-002). (Suggested by the language model)
- Granting project-wide roles/bigquery.dataEditor may violate least-privilege principles and could re-trigger automated IAM pruning if the service account only needs access to the specific dataset (EV-001, EV-002). (Suggested by the language model)

Mitigations:

- Confirm with whoever removed the access whether it was intended.
- Add an expiry condition to the binding if the removal was part of a clean-up.
- Scope the IAM binding to the specific BigQuery dataset fedex-smart-prod:analytics_settlement instead of the entire project to adhere to least privilege (EV-001). (Suggested by the language model)
- Validate data freshness and job completion for downstream consumers finance-settlement-dashboard and carrier-payout-export following the backfill (EV-002). (Suggested by the language model)

- Affected services: gcp-settlement-loader
- Downstream consumers: none named in the evidence
- The change touches fedex-smart-prod. No downstream consumers are named in the evidence. Confirm with the owner.
- When: Now, under incident change control, once approved.

### Validation

**Before the change**

- The role is still missing. Read the current policy and confirm that the binding is absent. Expected: roles/bigquery.dataEditor is not listed for this identity.
  `gcloud projects get-iam-policy fedex-smart-prod --flatten="bindings[].members" --filter="bindings.members:settlement-etl@fedex-smart-prod.iam.gserviceaccount.com" --format="value(bindings.role)"`
- The failure is still active. Read recent errors from gcp-settlement-loader. Expected: The same error still occurs. If it has stopped, do not make the change.
  `gcloud logging read 'severity>=ERROR "gcp-settlement-loader" "Access Denied: Permission bigquery.tables.updateData denied on dataset"' --project=fedex-smart-prod --freshness=30m --limit=20`

**In staging**

- The change resolves the failure in staging. Apply the change in staging and replay an input that failed, first without the change and then with it. Expected: The error appears without the change and is gone with it: "Access Denied: Permission bigquery.tables.updateData denied on dataset".
  `# Staging only. Replay one failing input for gcp-settlement-loader and compare the two runs.`

**After the change**

- bq_load_task_failure_rate is back within its limit. Evaluate the query 30 minutes after the change. Expected: bq_load_task_failure_rate stays at or below 0.05 for 30 minutes. It reached 1 during the incident.
  `max_over_time(bq_load_task_failure_rate{service="gcp-settlement-loader"}[30m]) <= 0.05`
- The error has stopped. Read errors from gcp-settlement-loader for 30 minutes after the change. Expected: No new occurrence of the error, and no new type of error.
  `gcloud logging read 'severity>=ERROR "gcp-settlement-loader" "Access Denied: Permission bigquery.tables.updateData denied on dataset"' --project=fedex-smart-prod --freshness=30m --limit=20`
- Verify downstream consumer error rates and freshness. Check error logs and operational status for downstream services finance-settlement-dashboard and carrier-payout-export. (Suggested by the language model) Expected: No error logs or stale data warnings from downstream consumers following settlement loader recovery.
  `gcloud logging read 'severity>=ERROR ("finance-settlement-dashboard" OR "carrier-payout-export")' --project=fedex-smart-prod --freshness=1h --limit=10`

### Rollback

1. If: bq_load_task_failure_rate is still above 0.05 15 minutes after the change, or it gets worse than the incident's 1. Remove the restored binding through the same repository.

   ```text
   # Proposal for review. Not executed.
   # Revert the pull request that added google_project_iam_member.settlement_etl_dataeditor, and review the plan before it is applied.
   ```

2. If: A new type of error appears in gcp-settlement-loader after the change. Stop the rollout, undo the change as in rollback step 1, and send this package back with what was seen.

   ```text
   gcloud logging read 'severity>=ERROR "gcp-settlement-loader"' --project=fedex-smart-prod --freshness=15m --limit=20
   ```

### Approvals needed

- Security or IAM owner
- Owner of fedex-smart-prod
- Incident commander, who must not be the person who asked for the change

## How the failure unfolded

| # | Role | Component | What happened | Evidence |
|---|---|---|---|---|
| 1 | trigger | fedex-smart-prod | Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | EV-002 |
| 2 | propagation | gcp-settlement-loader | google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData denied on dataset fedex-smart-prod:analytics_settlement for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | EV-001 |
| 3 | symptom | gcp-settlement-loader | bq_load_task_failure_rate moved from 0 to 1 and has not recovered. | EV-003 |

### Timeline (UTC)

| Time | Source | Event | Evidence |
|---|---|---|---|
| 2026-12-16T02:10:04Z | audit:SetIamPolicy | Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | EV-002 |
| 2026-12-16T02:10:04Z | config:configuration | Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | EV-002 |
| 2026-12-16T02:14:12Z | logs:gcp-settlement-loader | google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData denied on dataset fedex-smart-prod:analytics_settlement for sett | EV-001 |
| 2026-12-16T02:15:00Z | metrics:gcp-settlement-loader | bq_load_task_failure_rate moved from 0 to 1 (threshold 0.05) and has not recovered. | EV-003 |
| 2026-12-16T02:16:30Z | logs:gcp-settlement-loader | Retry 3/3 failed with HTTP 403 PERMISSION_DENIED. Settlement SLA window at risk. | EV-001 |

## Other explanations considered

| Explanation | Result | Reason | Evidence |
|---|---|---|---|
| A pipeline orchestration, dependency, or execution-runtime error caused 'gcp-settlement-loader' to fail. | inconclusive | No retrieved change or error supports this explanation. | EV-001 |
| The alert on 'gcp-settlement-loader' is a transient spike or false alarm that recovered without lasting impact. | refuted | Errors or a sustained metric breach show a real, continuing failure. | EV-001, EV-003 |

### How the candidate causes scored

Score = 0.25 × timing + 0.30 × scope + 0.45 × mechanism. It ranks candidates and is not a probability.

| Candidate | Timing | Scope | Mechanism | Score | Verdict |
|---|---|---|---|---|---|
| Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | 1.00 | 1.00 | 1.00 | 1.00 | leading |
| Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | 1.00 | 1.00 | 1.00 | 1.00 | same cause |

## Language model review

gemini-3.5-flash-lite: agrees with the evidence-based class. Its statement was accepted.

> Automated IAM pruning at 2026-12-16T02:10:04Z removed the roles/bigquery.dataEditor role from settlement-etl@fedex-smart-prod.iam.gserviceaccount.com, resulting in HTTP 403 PERMISSION_DENIED errors when BigQuery load tasks executed at 02:14:12Z.


## Evidence

17 of 17 citations point to retrieved evidence. 4 of 4 quotations were found word for word in the evidence they cite.

| Claim | Quotation | Evidence | Found |
|---|---|---|---|
| Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | “roles/bigquery.dataEditor” | EV-002 | yes |
| Access change on fedex-smart-prod removed roles/bigquery.dataEditor for settlement-etl@fedex-smart-prod.iam.gserviceaccount.com | “roles/bigquery.dataEditor” | EV-002 | yes |
| 'gcp-settlement-loader' was failing | “google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData denied on dataset fedex-smart-prod:analytics_settlement for sett” | EV-001 | yes |
| bq_load_task_failure_rate left its normal range | “bq_load_task_failure_rate” | EV-003 | yes |

| Id | Source | Type | SHA-256 | Masked | Summary |
|---|---|---|---|---|---|
| EV-001 | cloud_logging_sandbox | service_logs | f3932eb01e66 | 0 | Retrieved 2 of 2 log entries (2 ERROR/FATAL, 0 WARN) from gcp_etl.jsonl. |
| EV-002 | gcp_cloud_asset_and_iam_sandbox | cloud_config_and_iam_state | f1e2a466aafe | 0 | Inspected 1 cloud config file(s): 1 IAM binding(s), 1 audit event(s), 1 config diff(s), 1 service health record(s). |
| EV-003 | cloud_monitoring_sandbox | metric_timeseries | 9da2a0c9b038 | 0 | Analyzed 1 metric series (1 sustained breach, 0 recovered/transient). |
| EV-004 | git_repository_sandbox | git_commit_history | d2afdb591a64 | 0 | Repository queried: 0 recent commits found in window. |

## Safety record

- Read-only access was enforced. Blocked attempts to write: 0.
- Secrets and personal data masked: 0.
- Embedded instructions neutralised: 0.

## How to reproduce

- gemini / gemini-3.5-flash-lite (gemini-3.5-flash-lite), 7 calls, 19563 input and 6641 output tokens (provider reported).
- Sent to the model: maxOutputTokens 16000, seed 42, thinkingConfig {'thinkingLevel': 'medium'}. Configuration 6f03cc1d484c.
- Read-only tool calls: 4.
- Knowledge catalogue 2.0.0 (346f5b0d0dfa).

## Decision

Choose APPROVE, REJECT or SEND_BACK. The decision is recorded against the digest above. It does not carry out any change.

```bash
python -m src.main --review "submission/incidents_gemini/INC-2026-0202_run-d01bebc5/approval_package.json" --decision APPROVE --reviewer "<your name>" --comments "<what you checked>"
```
