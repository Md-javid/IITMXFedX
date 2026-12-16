# Incident Technical Brief: `INC-2026-0101` (Revision 1)

**IIT Madras · FedEx SMART Center (Shaastra 2027 — Self-Healing Platform Track)**

> **Approval Gate:** `PENDING_HUMAN_APPROVAL`  
> **Read-Only Enforced:** `True` | **Auto-Executed:** `False` | **Level:** `2`

## 1. Executive Summary

| Field | Value |
|---|---|
| **Package ID** | `PKG-INC-2026-0101-run-99eb625a` |
| **Run ID** | `run-99eb625a` |
| **Revision** | `1` |
| **Service / Environment** | `shipment-events-ingestor` (`production`) |
| **Alert Title** | High Deserialization Failure Rate on shipment-events-ingestor |
| **True Incident?** | `YES` |
| **Stage 1 Triage** | `TRUE_INCIDENT` |
| **Failure Domain** | `schema_or_data_contract_change` |
| **Severity** | `P2` |
| **Confidence Score** | `0.95` (`HIGH_CONFIDENCE`) |
| **Root Cause Citations** | `EV-002`, `EV-003`, `EV-001` |

### Primary Root Cause

Breaking upstream schema/data-contract change on 'prod.shipment.events.v2-value' (removed=['package_weight_kg'], changed=[{'field': 'declared_value', 'previous': 'double', 'current': 'string'}]) without backward-compatible consumer updates caused deserialization/field failures in 'shipment-events-ingestor'.

**Confidence Calibration Rationale:** High confidence (0.95) corroborated across 3 independent read-only telemetry sources aligning timestamped schema contract drift with consumer error logs and metrics.

## 2. Causal Chain

```mermaid
flowchart LR
    C1["TRIGGER: schemas/shipment_event.avsc<br/>Upstream commit e41b9c20: chore(schema): rename package_weight_kg to gross_weight_kilogram (EV-003)"]
    C2["PROPAGATION: prod.shipment.events.v2-value<br/>Schema registry published breaking version removing ['package_weight_kg'] and changing [{' (EV-002)"]
    C1 --> C2
    C3["IMPACT: shipment-events-ingestor<br/>Consumer 'shipment-events-ingestor' raised schema/field errors: Schema deserialization fai (EV-001)"]
    C2 --> C3
```

| Order | Stage | Component | Description | Cited Evidence |
|---|---|---|---|---|
| 1 | `TRIGGER` | `schemas/shipment_event.avsc` | Upstream commit e41b9c20: chore(schema): rename package_weight_kg to gross_weight_kilograms and stringify declared_value | `EV-003` |
| 2 | `PROPAGATION` | `prod.shipment.events.v2-value` | Schema registry published breaking version removing ['package_weight_kg'] and changing [{'field': 'declared_value', 'previous': 'double', 'current': 'string'}] while compatibility was NONE. | `EV-002` |
| 3 | `IMPACT` | `shipment-events-ingestor` | Consumer 'shipment-events-ingestor' raised schema/field errors: Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5) | `EV-001` |

## 3. Reconstructed Incident Timeline

| Timestamp (UTC) | Source | Event Type | Summary | Evidence |
|---|---|---|---|---|
| `2026-12-16T08:08:30Z` | `git:e41b9c20` | `CODE_COMMIT` | Commit e41b9c20: chore(schema): rename package_weight_kg to gross_weight_kilograms and stringify declared_value (files=['schemas/shipment_event.avsc']) | `EV-003` |
| `2026-12-16T08:09:45Z` | `schema_registry:prod.shipment.events.v2-value` | `SCHEMA_BREAKING_CHANGE` | Breaking schema change on 'prod.shipment.events.v2-value': removed=['package_weight_kg'], changed=[{'field': 'declared_value', 'previous': 'double', 'current': 'string'}]. | `EV-002` |
| `2026-12-16T08:11:02Z` | `logs:shipment-events-ingestor` | `ERROR` | Schema deserialization failed for topic prod.shipment.events.v2: KeyError('package_weight_kg') - required field missing in payload (schema_version=5) | `EV-001` |
| `2026-12-16T08:11:15Z` | `logs:shipment-events-ingestor` | `ERROR` | Type mismatch on field 'declared_value': expected float64/double, received string '149.99'. Routing record to dead-letter queue. | `EV-001` |
| `2026-12-16T08:13:40Z` | `logs:shipment-events-ingestor` | `FATAL` | Dead-letter queue threshold breached (4120 msgs/min). Batch checkpoint halted to prevent corrupt BigQuery load. | `EV-001` |

## 4. Alternative Hypotheses Evaluated

- **H-04 (`INCONCLUSIVE`):** A recent SQL query or transformation logic defect is causing runtime failures in 'shipment-events-ingestor'.  
  _Rationale:_ Log error signatures align with sql_or_transformation_error (EV-001). (Evidence: `EV-001`)
- **H-05 (`INCONCLUSIVE`):** A GCP managed-service degradation, quota exhaustion, or platform misconfiguration is impairing 'shipment-events-ingestor'.  
  _Rationale:_ Log error signatures align with gcp_service_degradation_or_misconfiguration (EV-001). (Evidence: `EV-001`)
- **H-02 (`INCONCLUSIVE`):** A pipeline orchestration, dependency, or execution-runtime error caused 'shipment-events-ingestor' to fail.  
  _Rationale:_ Initial hypothesis from Stage 1 detection (TRUE_INCIDENT). (Evidence: _No direct evidence_)
- **H-03 (`REFUTED`):** The alert on 'shipment-events-ingestor' is a transient spike or false alarm that recovered without lasting impact.  
  _Rationale:_ Updated confidence 0.02 -> 0.02 from step 2 evidence. (Evidence: `EV-001`, `EV-002`)

## 5. Epistemic Humility & Citation Verification

- **Citation Audit:** Checked `15`, Valid `15`, Invalid Stripped `0`, All Claims Cited: `True`

## 6. Proposed Remediation Plan (Advisory Only — NOT Executed)

**Summary:** Restore backward-compatible schema contract on 'prod.shipment.events.v2-value' (or deploy dual-field mapping in 'shipment-events-ingestor'), enforce BACKWARD compatibility in the registry, and replay failed/dead-lettered records.

**Overall Risk:** `MEDIUM` | **Advisory Only:** `True` | **Cited Evidence:** `EV-002`, `EV-003`, `EV-001`

### Step 1: Publish backward-compatible schema revision for 'prod.shipment.events.v2-value'
- **Action Type:** `schema_contract_patch_proposal` | **Target:** `prod.shipment.events.v2-value` | **Downtime:** `False` | **Est. Duration:** `15m` | **Executed:** `False`
- **Description:** Re-introduce backward-compatible field(s) ['package_weight_kg'] alongside new field(s) ['gross_weight_kilograms'] so consumers (['shipment-events-ingestor', 'eta-prediction-feature-store', 'billing-reconciliation-job']) deserialize cleanly.

```text
# ADVISORY SCHEMA CONTRACT PATCH PROPOSAL (NOT EXECUTED)
# Subject: prod.shipment.events.v2-value
# Restore backward compatibility for removed=['package_weight_kg'], changed=[{'field': 'declared_value', 'previous': 'double', 'current': 'string'}]
--- a/schemas/contract.json
+++ b/schemas/contract.json
- compatibility_mode: NONE
+ compatibility_mode: BACKWARD
+ restore optional alias/deprecated field: 'package_weight_kg' (until consumers migrate to ['gross_weight_kilograms'])
+ preserve field 'declared_value' as 'double' or emit dual-field bridge
```

### Step 2: Update consumer 'shipment-events-ingestor' and replay dead-letter queue
- **Action Type:** `pipeline_replay_proposal` | **Target:** `shipment-events-ingestor` | **Downtime:** `False` | **Est. Duration:** `20m` | **Executed:** `False`
- **Description:** Add defensive schema-evolution handling in consumer and replay quarantined events failed since the breaking change timestamp.

```text
# ADVISORY ONLY: After schema compatibility patch is approved & deployed,
# run staging dry-run and replay failed partitions for 'shipment-events-ingestor'.
```

### Risk Assessment & Blast Radius
- **Affected Services:** `prod.shipment.events.v2-value`, `shipment-events-ingestor`, `shipment-producer-api`
- **Downstream Consumers:** `shipment-events-ingestor`, `eta-prediction-feature-store`, `billing-reconciliation-job`
- **Estimated Impact Scope:** All pipelines consuming schema 'prod.shipment.events.v2-value' (shipment-events-ingestor, eta-prediction-feature-store, billing-reconciliation-job).
- **Recommended Change Window:** Urgent hotfix window after schema-owner + consumer sign-off.
- **Risk Factors:** Duplicate event ingestion if dead-letter replay is not idempotent.; Other downstream consumers may already expect newly added fields.
- **Mitigations:** Emit both legacy and new fields (expand-and-contract pattern).; Run idempotent replay against staging/canary partition first.

### Validation Approach
- **Schema compatibility dry-run:** Validate proposed schema version against prior version with BACKWARD mode. -> _Expected:_ Compatibility check returns is_compatible=true with 0 breaking diffs. (`# Read-only schema registry compatibility check on 'prod.shipment.events.v2-value'`)
- **Consumer error-rate recovery:** Monitor consumer deserialization error metric and DLQ inflow rate. -> _Expected:_ Deserialization error rate drops to 0% and lag drains steadily. (`# Read-only metrics query: error_rate for 'shipment-events-ingestor' == 0`)

### Rollback Plan
- **Rollback 1** (Trigger: _Schema revision causes producer serialization errors._): Pin producer & consumer to previous known-good schema version and pause replay.  
  `# ADVISORY ROLLBACK: Revert 'prod.shipment.events.v2-value' schema commit and pause DLQ replay.`

## 7. Security & Privacy Guardrails Summary

- **Strict Read-Only Enforced:** `True` (Blocked violations: `0`)
- **Secret & PII Redactions Applied:** `0` (`{}`)
- **Prompt Injection Attempts Neutralized:** `0`

## 8. Cited Evidence Catalog

| Evidence ID | Source System | Artifact Type | SHA-256 (12) | Redactions | Injection Flag | Summary |
|---|---|---|---|---|---|---|
| `EV-001` | `cloud_logging_sandbox` | `service_logs` | `1ca58035a5b0` | 0 | `False` | Retrieved 4 log entries (3 ERROR/FATAL, 0 WARN) from pipeline.jsonl. |
| `EV-002` | `schema_registry_sandbox` | `schema_registry_diff` | `1f917181a6ac` | 0 | `False` | Inspected 1 schema subject(s); 1 exhibit breaking schema/data-contract drift. |
| `EV-003` | `git_repository_sandbox` | `git_commit_history` | `7e39477faaa7` | 0 | `False` | Retrieved 1 recent git commit(s) and diffs. |
| `EV-004` | `git_repository_sandbox` | `repository_source_files` | `48896f871616` | 0 | `False` | Read 1 repository source/SQL file(s): consumer_ingest.py. |

## 9. Reproducibility & Telemetry Snapshot

- **Provider / Model:** `local_analytical` / `local-analytical-v1` (`2026.12-deterministic`)
- **Determinism:** `temperature=0.0`, `seed=42`, `config_sha256=5c3818b4a49d`
- **Usage Totals:** `llm_calls=6`, `tokens=16333` (in=`13264`, out=`3069`), `tool_calls=3`, `latency_ms=269.77`

## 10. Human Approval Gate

Execution has **HALTED** at `PENDING_HUMAN_APPROVAL`. No changes have been executed.
To record an auditable human review decision (`APPROVE`, `REJECT`, or `SEND_BACK`), run:

```bash
python -m src.main --review outputs/INC-2026-0101_run-99eb625a/approval_package.json --decision APPROVE --reviewer "oncall-sre" --comments "Reviewed evidence and validated patch."
```
