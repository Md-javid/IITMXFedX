# Incident Technical Brief: `INC-2026-0202` (Revision 1)

**IIT Madras · FedEx SMART Center (Shaastra 2027 — Self-Healing Platform Track)**

> **Approval Gate:** `PENDING_HUMAN_APPROVAL`  
> **Read-Only Enforced:** `True` | **Auto-Executed:** `False` | **Level:** `2`

## 1. Executive Summary

| Field | Value |
|---|---|
| **Package ID** | `PKG-INC-2026-0202-run-e52891c3` |
| **Run ID** | `run-e52891c3` |
| **Revision** | `1` |
| **Service / Environment** | `gcp-settlement-loader` (`production`) |
| **Alert Title** | GCP BigQuery Settlement Loader Failing with HTTP 403 PERMISSION_DENIED |
| **True Incident?** | `YES` |
| **Stage 1 Triage** | `TRUE_INCIDENT` |
| **Failure Domain** | `auth_iam_and_connectivity_failure` |
| **Severity** | `P1` |
| **Confidence Score** | `0.95` (`HIGH_CONFIDENCE`) |
| **Root Cause Citations** | `EV-002`, `EV-001`, `EV-003` |

### Primary Root Cause

IAM permission revocation/misconfiguration on 'fedex-smart-prod' (SetIamPolicy removed roles/bigquery.dataEditor from settlement-etl@fedex-smart-prod.iam.gserviceaccount.com on fedex-smart-prod during automated IAM pruning.) revoked required access for service principal 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com', causing HTTP 403 / PERMISSION_DENIED failures in 'gcp-settlement-loader'.

**Confidence Calibration Rationale:** High confidence (0.95) supported by direct Cloud Audit / IAM policy change corroborated with PERMISSION_DENIED logs and sustained failure metrics.

## 2. Causal Chain

```mermaid
flowchart LR
    C1["TRIGGER: fedex-smart-prod<br/>SetIamPolicy removed roles/bigquery.dataEditor from [REDACTED:EMAIL] (EV-002)"]
    C2["PROPAGATION: gcp-settlement-loader<br/>Service requests failed with authorization error: google.api_core.exceptions.Forbidden: 40 (EV-001)"]
    C1 --> C2
    C3["SYMPTOM: gcp-settlement-loader<br/>Analyzed 1 metric series (1 sustained breach, 0 recovered/transient). (EV-003)"]
    C2 --> C3
```

| Order | Stage | Component | Description | Cited Evidence |
|---|---|---|---|---|
| 1 | `TRIGGER` | `fedex-smart-prod` | SetIamPolicy removed roles/bigquery.dataEditor from settlement-etl@fedex-smart-prod.iam.gserviceaccount.com on fedex-smart-prod during automated IAM pruning. | `EV-002` |
| 2 | `PROPAGATION` | `gcp-settlement-loader` | Service requests failed with authorization error: google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData deni | `EV-001` |
| 3 | `SYMPTOM` | `gcp-settlement-loader` | Analyzed 1 metric series (1 sustained breach, 0 recovered/transient). | `EV-003` |

## 3. Reconstructed Incident Timeline

| Timestamp (UTC) | Source | Event Type | Summary | Evidence |
|---|---|---|---|---|
| `2026-12-16T01:00:00Z` | `metrics:gcp-settlement-loader` | `METRIC_OBSERVATION` | bq_load_task_failure_rate: baseline=0.0, peak=1.0, latest=1.0 (sustained breach). | `EV-003` |
| `2026-12-16T02:10:04Z` | `cloud_audit:fedex-smart-prod` | `SetIamPolicy` | SetIamPolicy removed roles/bigquery.dataEditor from settlement-etl@fedex-smart-prod.iam.gserviceaccount.com on fedex-smart-prod during automated IAM pruning. | `EV-002` |
| `2026-12-16T02:14:12Z` | `logs:gcp-settlement-loader` | `ERROR` | google.api_core.exceptions.Forbidden: 403 POST https://bigquery.googleapis.com/bigquery/v2/projects/fedex-smart-prod/jobs: Access Denied: Permission bigquery.tables.updateData deni | `EV-001` |
| `2026-12-16T02:16:30Z` | `logs:gcp-settlement-loader` | `ERROR` | Retry 3/3 failed with HTTP 403 PERMISSION_DENIED. Settlement SLA window at risk. | `EV-001` |

## 4. Alternative Hypotheses Evaluated

- **H-02 (`INCONCLUSIVE`):** A recent SQL query or transformation logic defect is causing runtime failures in 'gcp-settlement-loader'.  
  _Rationale:_ Updated confidence 0.55 -> 0.61 from step 3 evidence. (Evidence: `EV-001`, `EV-003`)
- **H-03 (`INCONCLUSIVE`):** A GCP managed-service degradation, quota exhaustion, or platform misconfiguration is impairing 'gcp-settlement-loader'.  
  _Rationale:_ Updated confidence 0.41 -> 0.47 from step 3 evidence. (Evidence: `EV-001`, `EV-003`)
- **H-04 (`REFUTED`):** The alert on 'gcp-settlement-loader' is a transient spike or false alarm that recovered without lasting impact.  
  _Rationale:_ Metrics show 1 sustained threshold breach(es) (EV-003). (Evidence: `EV-001`, `EV-002`, `EV-003`)

## 5. Epistemic Humility & Citation Verification

- **Citation Audit:** Checked `17`, Valid `17`, Invalid Stripped `0`, All Claims Cited: `True`

## 6. Proposed Remediation Plan (Advisory Only — NOT Executed)

**Summary:** Restore least-privilege IAM binding 'roles/bigquery.dataEditor' for principal 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com' on 'fedex-smart-prod' via Infrastructure-as-Code PR and re-verify pipeline authentication.

**Overall Risk:** `MEDIUM` | **Advisory Only:** `True` | **Cited Evidence:** `EV-002`, `EV-001`, `EV-003`

### Step 1: Restore least-privilege IAM role 'roles/bigquery.dataEditor' via IaC / Terraform PR
- **Action Type:** `iam_policy_proposal` | **Target:** `fedex-smart-prod` | **Downtime:** `False` | **Est. Duration:** `10m` | **Executed:** `False`
- **Description:** Re-grant missing role 'roles/bigquery.dataEditor' to 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com' on 'fedex-smart-prod' to resolve HTTP 403 / PERMISSION_DENIED failures in 'gcp-settlement-loader'.

```text
# ADVISORY IAM PATCH PROPOSAL (NOT EXECUTED)
gcloud projects add-iam-policy-binding fedex-smart-prod \
  --member="serviceAccount:settlement-etl@fedex-smart-prod.iam.gserviceaccount.com" \
  --role="roles/bigquery.dataEditor" \
  --condition=None
# Prefer applying via Terraform IAM module PR so IaC state remains in sync.
```

### Step 2: Trigger failed job retry after IAM propagation (~60s)
- **Action Type:** `job_retry_proposal` | **Target:** `gcp-settlement-loader` | **Downtime:** `False` | **Est. Duration:** `10m` | **Executed:** `False`
- **Description:** Wait for GCP IAM policy propagation and re-run failed tasks from checkpoint.

```text
# ADVISORY ONLY: After human IAM approval & apply, retry failed 'gcp-settlement-loader' run.
```

### Risk Assessment & Blast Radius
- **Affected Services:** `fedex-smart-prod`, `gcp-bigquery-api`, `gcp-settlement-loader`
- **Downstream Consumers:** `carrier-payout-export`, `finance-settlement-dashboard`
- **Estimated Impact Scope:** Scoped to service account 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com' on 'fedex-smart-prod'.
- **Recommended Change Window:** Immediate P1/P2 incident change window with Security/IAM approver.
- **Risk Factors:** Over-broad IAM grants violate least-privilege security posture.; Console-only IAM edits without Terraform PR will re-drift on next IaC apply.
- **Mitigations:** Scope binding strictly to 'roles/bigquery.dataEditor' on 'fedex-smart-prod' only (never roles/owner or roles/editor).; Commit change through Terraform IAM repository with security team approval.

### Validation Approach
- **Verify IAM policy binding presence:** Read-only IAM policy inspection on target resource. -> _Expected:_ Principal 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com' holds 'roles/bigquery.dataEditor'. (`gcloud projects get-iam-policy fedex-smart-prod --flatten='bindings[].members' --filter='bindings.members:settlement-etl@fedex-smart-prod.iam.gserviceaccount.com'`)
- **Verify zero 403/PERMISSION_DENIED log entries:** Query read-only logs and metrics after retry. -> _Expected:_ Job succeeds with HTTP 200 and 0 permission errors. (`# Read-only logs check: service='gcp-settlement-loader' AND level=ERROR -> 0 hits`)

### Rollback Plan
- **Rollback 1** (Trigger: _Security audit rejects role scope or unexpected access observed._): Remove binding 'roles/bigquery.dataEditor' for 'settlement-etl@fedex-smart-prod.iam.gserviceaccount.com' via Terraform revert.  
  `# ADVISORY ROLLBACK:
gcloud projects remove-iam-policy-binding fedex-smart-prod \
  --member="serviceAccount:settlement-etl@fedex-smart-prod.iam.gserviceaccount.com" --role="roles/bigquery.dataEditor"`

## 7. Security & Privacy Guardrails Summary

- **Strict Read-Only Enforced:** `True` (Blocked violations: `0`)
- **Secret & PII Redactions Applied:** `0` (`{}`)
- **Prompt Injection Attempts Neutralized:** `0`

## 8. Cited Evidence Catalog

| Evidence ID | Source System | Artifact Type | SHA-256 (12) | Redactions | Injection Flag | Summary |
|---|---|---|---|---|---|---|
| `EV-001` | `cloud_logging_sandbox` | `service_logs` | `30a5d47cd0da` | 0 | `False` | Retrieved 3 log entries (2 ERROR/FATAL, 0 WARN) from gcp_etl.jsonl. |
| `EV-002` | `gcp_cloud_asset_and_iam_sandbox` | `cloud_config_and_iam_state` | `91d7e0abc70c` | 0 | `False` | Inspected 1 cloud config file(s): 1 IAM binding(s), 1 audit event(s), 1 config diff(s). |
| `EV-003` | `cloud_monitoring_sandbox` | `metric_timeseries` | `47d6663ed0b3` | 0 | `False` | Analyzed 1 metric series (1 sustained breach, 0 recovered/transient). |

## 9. Reproducibility & Telemetry Snapshot

- **Provider / Model:** `local_analytical` / `local-analytical-v1` (`2026.12-deterministic`)
- **Determinism:** `temperature=0.0`, `seed=42`, `config_sha256=5c3818b4a49d`
- **Usage Totals:** `llm_calls=6`, `tokens=15880` (in=`13033`, out=`2847`), `tool_calls=3`, `latency_ms=263.75`

## 10. Human Approval Gate

Execution has **HALTED** at `PENDING_HUMAN_APPROVAL`. No changes have been executed.
To record an auditable human review decision (`APPROVE`, `REJECT`, or `SEND_BACK`), run:

```bash
python -m src.main --review outputs/INC-2026-0202_run-e52891c3/approval_package.json --decision APPROVE --reviewer "oncall-sre" --comments "Reviewed evidence and validated patch."
```
