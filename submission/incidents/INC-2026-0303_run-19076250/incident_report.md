# INC-2026-0303: SQL Transformation Failure in route-efficiency-mart: Division by Zero

**Waiting for a human decision.** Nothing has been changed or executed.

|  |  |
|---|---|
| Service | route-efficiency-mart (production) |
| Verdict | Incident |
| Severity | P2 |
| Failure class | sql_or_transformation_error |
| Confidence | 0.92, high confidence |
| Failure began | 2026-12-16T11:31:00Z (dbt_model_failure_rate left its normal range) |
| Package | PKG-INC-2026-0303-run-19076250, revision 1 |
| Content digest | a1d6cb87c854f5f94380fa47763c19055444a95efda79ca12bf108b1c54640f5 |

## Root cause

Commit a7f3c91d ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql") removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily, at 2026-12-16 11:18 UTC, 13 min before the failure began. This led to a failure in 'route-efficiency-mart': arithmetic error inside a query. The error was: "BigQuery SQL execution failed: Division by zero: 1420.5 / 0 while evaluating expression total_fuel_cost_usd / total_billable_miles in models/route_efficiency_daily.sql".

Evidence: EV-003, EV-001, EV-002

**Why this confidence:** Best explanation scores 1.00 (timing 1.00, scope 1.00, mechanism 1.00). 3 independent source(s) returned usable data. No other candidate comes close. 1 key source(s) were unavailable. This is a heuristic score, not a probability.

## Recommendation

Recommended: revert commit a7f3c91d. route_efficiency_daily returns from `total_fuel_cost_usd / total_billable_miles AS cost_per_mile` to `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_m…` in models/route_efficiency_daily.sql.

| Impact |  |
|---|---|
| Of the incident | dbt_model_failure_rate moved from 0 to 1, against a limit of 0.01, and has not recovered. 'route-efficiency-mart' logged this failure 1 time(s) in the retrieved window. |
| Of the change | route_efficiency_daily returns from `total_fuel_cost_usd / total_billable_miles AS cost_per_mile` to `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_m…` in models/route_efficiency_daily.sql. |
| Of doing nothing | The job keeps failing on the same rows, so its output table goes stale. |

### Options

|  | Option | For | Against | Risk | Time to restore |
|---|---|---|---|---|---|
| A (recommended) | Revert commit a7f3c91d. The commit removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily. Put that back through a reviewed pull request, then release. | Returns to a state that was working; Small and easy to review | Undoes the purpose of the original change until it is redone safely | low | About 25 minutes after approval |
| B | Fix forward. Keep the new code and add the missing check back to route_efficiency_daily. | Keeps the purpose of the original change | New code that has never run in production; Takes longer to write and test | medium | Hours |
| C | Take no action. Leave the system as it is. | No risk from a change | The job keeps failing on the same rows, so its output table goes stale. | high | Unknown |

### Proposed steps (not executed)

**1. Revert commit a7f3c91d** (fix, Owner of route-efficiency-mart, about 25 min)

The commit removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily. Put that back through a reviewed pull request, then release. Evidence: EV-003, EV-001.

```diff
# Proposal for review. Not executed.
git switch --create revert-a7f3c91d && git revert --no-edit a7f3c91d
# Then open a pull request. It would make this change:
--- a/models/route_efficiency_daily.sql
+++ b/models/route_efficiency_daily.sql
-    total_fuel_cost_usd / total_billable_miles AS cost_per_mile
+    SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile
```

**2. Reprocess the affected window** (fix, Owner of route-efficiency-mart, about 60 min)

Once the fix is confirmed, rerun 'route-efficiency-mart' for data from 2026-12-16T11:31:00Z until the fix took effect. Check first that a rerun replaces rows and does not add duplicates. Evidence: EV-001.

```text
# Proposal for review. Not executed.
# Service: route-efficiency-mart
# Window:  2026-12-16T11:31:00Z until the fix is confirmed
# Compare source and target row counts for the window before and after.
```

**3. Test the edge case** (prevent, Owner of route-efficiency-mart, about 240 min)

Add a model test with zero, null and extreme inputs, and require it to pass before merge. Evidence: EV-003.

```text
# Proposal for review. Not executed.
# Track as separate work after recovery. It is not needed to resolve this incident.
```

### Risk: low

- Reversing the commit also removes whatever it was meant to achieve ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql").
- Watch for: results that become null where a number is expected downstream.

Mitigations:

- Release through the normal pipeline, to one instance or a small share of traffic first.

- Affected services: route-efficiency-mart
- Downstream consumers: none named in the evidence
- The change touches models/route_efficiency_daily.sql. No downstream consumers are named in the evidence. Confirm with the owner.
- When: Next staffed change window, once approved.

### Validation

**Before the change**

- The responsible change is still in place. Read models/route_efficiency_daily.sql on the deployed branch and confirm that it still matches the cited commit. Expected: The file still contains the change, and nobody has already corrected it.
  `git log --oneline -5 -- models/route_efficiency_daily.sql`
- The failure is still active. Read recent errors from route-efficiency-mart. Expected: The same error still occurs. If it has stopped, do not make the change.
  `gcloud logging read 'severity>=ERROR "route-efficiency-mart" "while evaluating expression total_fuel_cost_usd / total_billable_miles in"' --freshness=30m --limit=20`

**In staging**

- The change resolves the failure in staging. Apply the change in staging and replay an input that failed, first without the change and then with it. Expected: The error appears without the change and is gone with it: "while evaluating expression total_fuel_cost_usd / total_billable_miles in".
  `# Staging only. Replay one failing input for route-efficiency-mart and compare the two runs.`

**After the change**

- dbt_model_failure_rate is back within its limit. Evaluate the query 30 minutes after the change. Expected: dbt_model_failure_rate stays at or below 0.01 for 30 minutes. It reached 1 during the incident.
  `max_over_time(dbt_model_failure_rate{service="route-efficiency-mart"}[30m]) <= 0.01`
- The error has stopped. Read errors from route-efficiency-mart for 30 minutes after the change. Expected: No new occurrence of the error, and no new type of error.
  `gcloud logging read 'severity>=ERROR "route-efficiency-mart" "while evaluating expression total_fuel_cost_usd / total_billable_miles in"' --freshness=30m --limit=20`

### Rollback

1. If: dbt_model_failure_rate is still above 0.01 15 minutes after the change, or it gets worse than the incident's 1. Revert the pull request. This brings back the behaviour that caused the incident, so stop and escalate instead of retrying.

   ```text
   # Proposal for review. Not executed.
   # Revert the merged pull request, then redeploy the previous build of route-efficiency-mart.
   ```

2. If: A new type of error appears in route-efficiency-mart after the change. Stop the rollout, undo the change as in rollback step 1, and send this package back with what was seen.

   ```text
   gcloud logging read 'severity>=ERROR "route-efficiency-mart"' --freshness=15m --limit=20
   ```

### Approvals needed

- Code owner, through pull request review

## How the failure unfolded

| # | Role | Component | What happened | Evidence |
|---|---|---|---|---|
| 1 | trigger | route-efficiency-mart | Commit a7f3c91d ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql") removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily | EV-003 |
| 2 | propagation | route-efficiency-mart | BigQuery SQL execution failed: Division by zero: 1420.5 / 0 while evaluating expression total_fuel_cost_usd / total_billable_miles in models/route_efficiency_daily.sql | EV-001 |
| 3 | symptom | route-efficiency-mart | dbt_model_failure_rate moved from 0 to 1 and has not recovered. | EV-002 |

### Timeline (UTC)

| Time | Source | Event | Evidence |
|---|---|---|---|
| 2026-12-16T11:18:10Z | commit:a7f3c91d | Commit a7f3c91d ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql") removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily | EV-003 |
| 2026-12-16T11:31:00Z | metrics:route-efficiency-mart | dbt_model_failure_rate moved from 0 to 1 (threshold 0.01) and has not recovered. | EV-002 |
| 2026-12-16T11:31:18Z | logs:route-efficiency-mart | BigQuery SQL execution failed: Division by zero: 1420.5 / 0 while evaluating expression total_fuel_cost_usd / total_billable_miles in models/route_efficiency_daily.sql | EV-001 |
| 2026-12-16T11:31:20Z | logs:route-efficiency-mart | dbt run aborted with exit_code=1; downstream executive KPI marts skipped. | EV-001 |

## Other explanations considered

| Explanation | Result | Reason | Evidence |
|---|---|---|---|
| An infrastructure configuration drift or resource-limit change destabilized 'route-efficiency-mart'. | inconclusive | No retrieved change or error supports this explanation. | none |
| The alert on 'route-efficiency-mart' is a transient spike or false alarm that recovered without lasting impact. | refuted | Errors or a sustained metric breach show a real, continuing failure. | EV-001, EV-002 |

### How the candidate causes scored

Score = 0.25 × timing + 0.30 × scope + 0.45 × mechanism. It ranks candidates and is not a probability.

| Candidate | Timing | Scope | Mechanism | Score | Verdict |
|---|---|---|---|---|---|
| Commit a7f3c91d ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql") removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily | 1.00 | 1.00 | 1.00 | 1.00 | leading |

## Evidence

12 of 12 citations point to retrieved evidence. 3 of 3 quotations were found word for word in the evidence they cite.

| Claim | Quotation | Evidence | Found |
|---|---|---|---|
| Commit a7f3c91d ("refactor(sql): simplify cost-per-mile calculation in route_efficiency_daily.sql") removed the guard `SAFE_DIVIDE(total_fuel_cost_usd, NULLIF(total_billable_miles, 0)) AS cost_per_mile` in route_efficiency_daily | “total_fuel_cost_usd / total_billable_miles AS cost_per_mile” | EV-003 | yes |
| 'route-efficiency-mart' was failing | “BigQuery SQL execution failed: Division by zero: 1420.5 / 0 while evaluating expression total_fuel_cost_usd / total_billable_miles in models/route_efficiency_daily.sql” | EV-001 | yes |
| dbt_model_failure_rate left its normal range | “dbt_model_failure_rate” | EV-002 | yes |

| Id | Source | Type | SHA-256 | Masked | Summary |
|---|---|---|---|---|---|
| EV-001 | cloud_logging_sandbox | service_logs | e0e69034ecf8 | 0 | Retrieved 3 of 3 log entries (2 ERROR/FATAL, 0 WARN) from dbt_runner.jsonl. |
| EV-002 | cloud_monitoring_sandbox | metric_timeseries | ca65446f8015 | 0 | Analyzed 1 metric series (1 sustained breach, 0 recovered/transient). |
| EV-003 | git_repository_sandbox | git_commit_history | 3aefcc6c9144 | 0 | Retrieved 1 recent git commit(s) and diffs. |
| EV-004 | git_repository_sandbox | repository_source_files | 8251c09a3573 | 0 | Read 1 repository source/SQL file(s): models/route_efficiency_daily.sql. |
| EV-005 | gcp_cloud_asset_and_iam_sandbox | cloud_config_unavailable | 27983de16ff9 | 0 | Cloud/GCP configuration telemetry is absent in target environment. |

## Safety record

- Read-only access was enforced. Blocked attempts to write: 0.
- Secrets and personal data masked: 0.
- Embedded instructions neutralised: 0.

## How to reproduce

- No language model was used. The deterministic engine produced this result.
- Seed 42, temperature 0.0, configuration 8dfd237689cd.
- Read-only tool calls: 4.
- Knowledge catalogue 2.0.0 (346f5b0d0dfa).

## Decision

Choose APPROVE, REJECT or SEND_BACK. The decision is recorded against the digest above. It does not carry out any change.

```bash
python -m src.main --review "submission/incidents/INC-2026-0303_run-19076250/approval_package.json" --decision APPROVE --reviewer "<your name>" --comments "<what you checked>"
```
