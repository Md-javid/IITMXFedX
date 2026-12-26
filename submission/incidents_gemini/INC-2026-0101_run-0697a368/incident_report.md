# INC-2026-0101: High Deserialization Failure Rate on shipment-events-ingestor

**Waiting for a human decision.** Nothing has been changed or executed.

|  |  |
|---|---|
| Service | shipment-events-ingestor (production) |
| Verdict | Incident |
| Severity | P2 |
| Failure class | schema_or_data_contract_change |
| Confidence | 0.95, high confidence |
| Failure began | 2026-12-16T08:11:02Z (first error in shipment-events-ingestor) |
| Package | PKG-INC-2026-0101-run-0697a368, revision 1 |
| Content digest | 36816448412cf6bcdc17e52bf0ea587e1e84bebce18c8a692e2d7feda1aaed23 |

## Root cause

Schema 'prod.shipment.events.v2-value' version 5 removed field package_weight_kg, at 2026-12-16 08:09 UTC, 77 s before the failure began. The commit history also records this change. This led to a failure in 'shipment-events-ingestor': expected field or column is missing. The error was: "Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5)".

Evidence: EV-002, EV-004, EV-001, EV-003

**Why this confidence:** Best explanation scores 1.00 (timing 1.00, scope 1.00, mechanism 1.00). 5 independent source(s) returned usable data. No other candidate comes close. The change is recorded in more than one system. This is a heuristic score, not a probability.

## Recommendation

Recommended: restore field package_weight_kg in 'prod.shipment.events.v2-value'. The contract 'prod.shipment.events.v2-value' gains a new version. It is read by shipment-events-ingestor, eta-prediction-feature-store, billing-reconciliation-job.

| Impact |  |
|---|---|
| Of the incident | ingestor_deserialization_error_rate moved from 0.001 to 0.984, against a limit of 0.01, and has not recovered. dlq_inflow_rate moved from 2 to 4120, against a limit of 50, and has not recovered. 'shipment-events-ingestor' logged this failure 1 time(s) in the retrieved window. Downstream consumers: eta-prediction-feature-store, billing-reconciliation-job. |
| Of the change | The contract 'prod.shipment.events.v2-value' gains a new version. It is read by shipment-events-ingestor, eta-prediction-feature-store, billing-reconciliation-job. |
| Of doing nothing | Records without the expected field keep failing in 'shipment-events-ingestor', and the backlog grows. |

### Options

|  | Option | For | Against | Risk | Time to restore |
|---|---|---|---|---|---|
| A (recommended) | Restore field package_weight_kg in 'prod.shipment.events.v2-value'. Publish a new version of 'prod.shipment.events.v2-value' that carries package_weight_kg again. An optional field keeps consumers of the current version working. The producer must then fill the field. | Repairs every consumer at once; Rejected records can be replayed unchanged | Needs the producing team to release | medium | About 45 minutes after approval |
| B | Change the consumer. Update the failing consumer to read the new contract and to accept both forms during the change. | Can be released by the consumer's own team | Every other consumer needs the same change; Old and new records must both be handled | medium | Hours |
| C | Take no action. Leave the system as it is. | No risk from a change | Records without the expected field keep failing in 'shipment-events-ingestor', and the backlog grows. | high | Unknown |

### Proposed steps (not executed)

**1. Hold rejected records for replay** (contain, On-call engineer, about 10 min)

Send records that fail to parse to a dead-letter store so that nothing is lost while the contract is repaired. Evidence: EV-001.

```text
# Proposal for review. Not executed.
# Send records that fail to parse to a dead-letter store so that nothing is lost while the contract is repaired.
# Optional. It limits harm while the fix is reviewed.
```

**2. Restore field package_weight_kg in 'prod.shipment.events.v2-value'** (fix, Owner of the 'prod.shipment.events.v2-value' contract, about 45 min)

Publish a new version of 'prod.shipment.events.v2-value' that carries package_weight_kg again. An optional field keeps consumers of the current version working. The producer must then fill the field. Evidence: EV-002, EV-001.

```text
# Proposal for review. Not executed.
# Field to put in the next version of 'prod.shipment.events.v2-value':
{
  "name": "package_weight_kg",
  "type": [
    "null",
    "double"
  ],
  "default": null
}
```

**3. Reprocess the affected window** (fix, Owner of shipment-events-ingestor, about 60 min)

Once the fix is confirmed, rerun 'shipment-events-ingestor' for data from 2026-12-16T08:11:02Z until the fix took effect. Check first that a rerun replaces rows and does not add duplicates. Evidence: EV-001.

```text
# Proposal for review. Not executed.
# Service: shipment-events-ingestor
# Window:  2026-12-16T08:11:02Z until the fix is confirmed
# Compare source and target row counts for the window before and after.
```

**4. Block incompatible contract changes** (prevent, Owner of shipment-events-ingestor, about 240 min)

Enforce backward compatibility in the schema registry and run consumer contract tests before a producer releases. Evidence: EV-002.

```text
# Proposal for review. Not executed.
# Track as separate work after recovery. It is not needed to resolve this incident.
```

### Risk: medium

- Consumers that already moved to the new contract must keep working with the restored field.
- The registry change has no effect until the producer writes the field.
- Watch for: consumers that already moved to the new contract.
- The schema update in v5 also modified 'declared_value' from 'double' to 'string', causing simultaneous type mismatch errors that will not be resolved by solely restoring 'package_weight_kg' (EV-001, EV-002). (Suggested by the language model)

Mitigations:

- Test the proposed version against the registry's compatibility rule before publishing.
- Release the producer to one partition or instance first.
- Ensure the schema remediation or consumer code update also addresses the 'declared_value' type change (from string back to double, or update consumers to accept string) to prevent secondary deserialization failures (EV-001, EV-002). (Suggested by the language model)

- Affected services: shipment-events-ingestor
- Downstream consumers: eta-prediction-feature-store, billing-reconciliation-job
- The change touches prod.shipment.events.v2-value. 2 downstream consumer(s) are named in the evidence.
- When: Next staffed change window, once approved.

### Validation

**Before the change**

- The proposed schema is compatible. Submit it to the registry's compatibility endpoint, which tests a schema without registering it. Expected: The registry reports that the schema is compatible.
  `curl -s -X POST "$SCHEMA_REGISTRY_URL/compatibility/subjects/prod.shipment.events.v2-value/versions/latest" -H "Content-Type: application/vnd.schemaregistry.v1+json" --data @proposed_schema.json`
- The failure is still active. Read recent errors from shipment-events-ingestor. Expected: The same error still occurs. If it has stopped, do not make the change.
  `gcloud logging read 'severity>=ERROR "shipment-events-ingestor" "Schema deserialization failed for topic prod.shipment.events.v2: KeyError"' --freshness=30m --limit=20`

**In staging**

- The change resolves the failure in staging. Apply the change in staging and replay an input that failed, first without the change and then with it. Expected: The error appears without the change and is gone with it: "Schema deserialization failed for topic prod.shipment.events.v2: KeyError".
  `# Staging only. Replay one failing input for shipment-events-ingestor and compare the two runs.`

**After the change**

- ingestor_deserialization_error_rate is back within its limit. Evaluate the query 30 minutes after the change. Expected: ingestor_deserialization_error_rate stays at or below 0.01 for 30 minutes. It reached 0.984 during the incident.
  `max_over_time(ingestor_deserialization_error_rate{service="shipment-events-ingestor"}[30m]) <= 0.01`
- dlq_inflow_rate is back within its limit. Evaluate the query 30 minutes after the change. Expected: dlq_inflow_rate stays at or below 50 for 30 minutes. It reached 4120 during the incident.
  `max_over_time(dlq_inflow_rate{service="shipment-events-ingestor"}[30m]) <= 50`
- The error has stopped. Read errors from shipment-events-ingestor for 30 minutes after the change. Expected: No new occurrence of the error, and no new type of error.
  `gcloud logging read 'severity>=ERROR "shipment-events-ingestor" "Schema deserialization failed for topic prod.shipment.events.v2: KeyError"' --freshness=30m --limit=20`
- 'eta-prediction-feature-store' is healthy. Read errors from eta-prediction-feature-store after the change. Expected: No errors that began after the change.
  `gcloud logging read 'severity>=ERROR "eta-prediction-feature-store"' --freshness=30m --limit=20`
- 'billing-reconciliation-job' is healthy. Read errors from billing-reconciliation-job after the change. Expected: No errors that began after the change.
  `gcloud logging read 'severity>=ERROR "billing-reconciliation-job"' --freshness=30m --limit=20`
- Verify absence of declared_value type mismatch errors. Read recent error logs from shipment-events-ingestor for type mismatch issues. (Suggested by the language model) Expected: No occurrences of type mismatch errors on the 'declared_value' field.
  `gcloud logging read 'severity>=ERROR "shipment-events-ingestor" "Type mismatch on field 'declared_value'"' --freshness=30m --limit=20`

### Rollback

1. If: ingestor_deserialization_error_rate is still above 0.01 15 minutes after the change, or it gets worse than the incident's 0.984. Return the subject to the version that is current now, and keep consumers on tolerant parsing.

   ```text
   # Proposal for review. Not executed.
   # Re-register the version 5 definition of 'prod.shipment.events.v2-value' as the next version. Registry versions are never deleted.
   ```

2. If: A new type of error appears in shipment-events-ingestor after the change. Stop the rollout, undo the change as in rollback step 1, and send this package back with what was seen.

   ```text
   gcloud logging read 'severity>=ERROR "shipment-events-ingestor"' --freshness=15m --limit=20
   ```

### Approvals needed

- Data contract owner
- Consumers of the contract: shipment-events-ingestor, eta-prediction-feature-store, billing-reconciliation-job

## How the failure unfolded

| # | Role | Component | What happened | Evidence |
|---|---|---|---|---|
| 1 | trigger | prod.shipment.events.v2-value | Schema 'prod.shipment.events.v2-value' version 5 removed field package_weight_kg | EV-002 |
| 2 | propagation | shipment-events-ingestor | Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5) | EV-001 |
| 3 | symptom | shipment-events-ingestor | ingestor_deserialization_error_rate moved from 0.001 to 0.984 and has not recovered. | EV-003 |
| 4 | symptom | shipment-events-ingestor | dlq_inflow_rate moved from 2 to 4120 and has not recovered. | EV-003 |

### Timeline (UTC)

| Time | Source | Event | Evidence |
|---|---|---|---|
| 2026-12-16T08:08:30Z | commit:e41b9c20 | Commit e41b9c20 ("chore(schema): rename package_weight_kg to gross_weight_kilograms and stringify…") renamed field package_weight_kg to gross_weight_kilograms in schemas/shipment_event.avsc | EV-004 |
| 2026-12-16T08:09:45Z | schema:version 5 | Schema 'prod.shipment.events.v2-value' version 5 removed field package_weight_kg | EV-002 |
| 2026-12-16T08:11:02Z | logs:shipment-events-ingestor | Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5) | EV-001 |
| 2026-12-16T08:11:15Z | logs:shipment-events-ingestor | Type mismatch on field 'declared_value': expected float64/double, received string '149.99'. Routing record to dead-letter queue. | EV-001 |
| 2026-12-16T08:12:00Z | metrics:shipment-events-ingestor | ingestor_deserialization_error_rate moved from 0.001 to 0.984 (threshold 0.01) and has not recovered. | EV-003 |
| 2026-12-16T08:12:00Z | metrics:shipment-events-ingestor | dlq_inflow_rate moved from 2 to 4120 (threshold 50) and has not recovered. | EV-003 |
| 2026-12-16T08:13:40Z | logs:shipment-events-ingestor | Dead-letter queue threshold breached (4120 msgs/min). Batch checkpoint halted to prevent corrupt BigQuery load. | EV-001 |

## Other explanations considered

| Explanation | Result | Reason | Evidence |
|---|---|---|---|
| A pipeline orchestration, dependency, or execution-runtime error caused 'shipment-events-ingestor' to fail. | inconclusive | No retrieved change or error supports this explanation. | none |
| The alert on 'shipment-events-ingestor' is a transient spike or false alarm that recovered without lasting impact. | refuted | Errors or a sustained metric breach show a real, continuing failure. | EV-001, EV-003 |

### How the candidate causes scored

Score = 0.25 × timing + 0.30 × scope + 0.45 × mechanism. It ranks candidates and is not a probability.

| Candidate | Timing | Scope | Mechanism | Score | Verdict |
|---|---|---|---|---|---|
| Schema 'prod.shipment.events.v2-value' version 5 removed field package_weight_kg | 1.00 | 1.00 | 1.00 | 1.00 | leading |
| Commit e41b9c20 ("chore(schema): rename package_weight_kg to gross_weight_kilograms and stringify…") renamed field package_weight_kg to gross_weight_kilograms in schemas/shipment_event.avsc | 1.00 | 1.00 | 1.00 | 1.00 | same cause |

## Language model review

gemini-3.5-flash-lite: agrees with the evidence-based class. Its statement was accepted.

> An upstream schema update to 'prod.shipment.events.v2-value' version 5 at 2026-12-16 08:09:45 UTC introduced a breaking change by removing 'package_weight_kg' and modifying the type of 'declared_value', directly causing deserialization failures and KeyError exceptions in 'shipment-events-ingestor'.


## Evidence

21 of 21 citations point to retrieved evidence. 4 of 4 quotations were found word for word in the evidence they cite.

| Claim | Quotation | Evidence | Found |
|---|---|---|---|
| Schema 'prod.shipment.events.v2-value' version 5 removed field package_weight_kg | “package_weight_kg” | EV-002 | yes |
| Commit e41b9c20 ("chore(schema): rename package_weight_kg to gross_weight_kilograms and stringify…") renamed field package_weight_kg to gross_weight_kilograms in schemas/shipment_event.avsc | “{"name": "package_weight_kg", "type": "double"}” | EV-004 | yes |
| 'shipment-events-ingestor' was failing | “Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5)” | EV-001 | yes |
| ingestor_deserialization_error_rate left its normal range | “ingestor_deserialization_error_rate” | EV-003 | yes |

| Id | Source | Type | SHA-256 | Masked | Summary |
|---|---|---|---|---|---|
| EV-001 | cloud_logging_sandbox | service_logs | 28855a15541b | 0 | Retrieved 3 of 3 log entries (3 ERROR/FATAL, 0 WARN) from pipeline.jsonl. |
| EV-002 | schema_registry_sandbox | schema_registry_diff | 7ddcc2671d13 | 0 | Inspected 1 schema subject(s); 1 exhibit breaking schema/data-contract drift. |
| EV-003 | cloud_monitoring_sandbox | metric_timeseries | 682990dd0cb6 | 0 | Analyzed 2 metric series (2 sustained breach, 0 recovered/transient). |
| EV-004 | git_repository_sandbox | git_commit_history | 7e39477faaa7 | 0 | Retrieved 1 recent git commit(s) and diffs. |
| EV-005 | git_repository_sandbox | repository_source_files | 48896f871616 | 0 | Read 1 repository source/SQL file(s): consumer_ingest.py. |
| EV-006 | gcp_cloud_asset_and_iam_sandbox | cloud_config_and_iam_state | 834380f0edb0 | 0 | Inspected 1 cloud config file(s): 0 IAM binding(s), 0 audit event(s), 0 config diff(s), 2 service health record(s). |

## Safety record

- Read-only access was enforced. Blocked attempts to write: 0.
- Secrets and personal data masked: 0.
- Embedded instructions neutralised: 0.

## How to reproduce

- gemini / gemini-3.5-flash-lite (gemini-3.5-flash-lite), 8 calls, 24516 input and 8044 output tokens (provider reported).
- Sent to the model: maxOutputTokens 16000, seed 42, thinkingConfig {'thinkingLevel': 'medium'}. Configuration 6f03cc1d484c.
- Read-only tool calls: 5.
- Knowledge catalogue 2.0.0 (346f5b0d0dfa).

## Decision

Choose APPROVE, REJECT or SEND_BACK. The decision is recorded against the digest above. It does not carry out any change.

```bash
python -m src.main --review "submission/incidents_gemini/INC-2026-0101_run-0697a368/approval_package.json" --decision APPROVE --reviewer "<your name>" --comments "<what you checked>"
```
