# Incident Intelligence Platform: Target Architecture

Version 2.0. Scope: Level 1 (detect, investigate, diagnose) and Level 2 (recommend, package, halt).

This is the full engineering reference. The four-page submission summary is [DESIGN_DOC.md](DESIGN_DOC.md).
Section 12 states what is built and tested, and what is only designed.

---

## 1. What the system must guarantee

| # | Rule | Where it is enforced (code, not prompt) |
|---|---|---|
| R1 | Read-only against every investigated system | `ReadOnlyGuard` on tool registration and on every call; connectors expose no write method; the platform's own cloud identity holds viewer roles only |
| R2 | Mandatory human approval gate | `ApprovalGate` state machine; no executor component exists in the codebase; `execution_performed` is typed `Literal[False]` |
| R3 | No hard-coding to known incidents | Mechanism catalogue describes *failure physics* (what kind of change explains what kind of symptom), never incidents; incidents scored at first sight measure it ([EVALUATION.md](EVALUATION.md)) |
| R4 | Every claim cites retrieved evidence | Evidence IDs must exist, quotations must appear in the item they cite, and names in the root cause must occur in cited evidence |
| R5 | Reusable framework, new failure classes | The causal engine ranks changes and conditions without needing to know the class |
| R6 | Logs, commits, tickets are data | Neutralise, wrap, and validate output; injected text cannot reach a decision field |
| R7 | Secrets and personal data masked | Masking happens inside the connector boundary, before evidence, prompts, storage or logs |
| R8 | Weak evidence is declared | Confidence is computed from evidence, with hard ceilings; missing sources are listed |
| R9 | Reproducible | Prompt hashes, config hash, catalogue hash, seed and model version on every run |

Design position: **the language model is optional and never trusted.** The deterministic engine produces a
complete, cited answer on its own. When a model is configured it reviews that answer. It can lower the confidence of the
diagnosis, raise an alternative, and add risks and checks. It cannot raise that confidence, replace the cause or the fix, or
cite evidence that was not retrieved. One part is not limited yet: the first triage (stage 1) is then the model's own answer.
The diagnosis is made again from evidence, but it takes its severity from the triage. If the model fails or is unavailable, the run continues without the review and records that it did.

---

## 2. System context

```mermaid
flowchart LR
  subgraph Sources["Investigated systems (read-only)"]
    A1[Cloud Logging / files]
    A2[Cloud Monitoring / Prometheus]
    A3[Git history]
    A4[Schema registry]
    A5[IAM, audit log, config, service health]
    A6[Past incidents and runbooks]
  end
  subgraph Alerts
    B1[GCP Monitoring] 
    B2[Alertmanager]
    B3[PagerDuty]
    B4[Airflow / generic JSON]
  end
  subgraph Platform["Incident Intelligence Platform"]
    P[API, queue, investigation engine, approval gate, audit]
  end
  H[On-call engineer / approver]
  X[Existing change process: PR, IaC, CAB]
  Alerts -->|alert| P
  Sources -->|read| P
  P -->|approval package| H
  H -->|decision only| P
  H -.->|human applies approved change| X
```

The dotted arrow is the important one. The platform has no path to the change process. An approval is a
recorded decision; a person carries it out in the organisation's own tooling.

---

## 3. Components

```mermaid
flowchart TB
  subgraph Edge
    API[Versioned API /v1<br/>auth, roles, rate limits]
    UI[Review workbench]
    CLI[CLI]
  end
  subgraph Control
    ING[Intake<br/>normalise, fingerprint, deduplicate]
    Q[Durable job queue<br/>leases, retries, dead letter]
    W[Workers]
  end
  subgraph Engine["Investigation engine"]
    S1[1 Detect] --> S2[2 Investigate] --> S3[3 Diagnose] --> S4[4 Recommend] --> S5[5 Package and halt]
    C[Read-only connectors] --> S2
    F[Fact extractor] --> CE[Causal engine]
    S2 --> F
    CE --> S3
    CE --> S4
    V[Claim verifier] --- S3
    PL[Policy linter] --- S4
  end
  subgraph Trust
    G[Approval gate]
    AU[Hash-chained audit log]
  end
  DB[(State store)]
  API --> ING --> Q --> W --> S1
  S5 --> G
  UI --> API
  CLI --> S1
  G --> AU
  ING --> DB
  Q --> DB
  G --> DB
```

| Package | Responsibility |
|---|---|
| `src/tools` | Read-only connectors and the evidence bundle loader |
| `src/security` | Read-only guard, masking, injection guard |
| `src/facts` | Turns evidence into typed facts: changes, symptoms, metrics, health, dependencies |
| `src/knowledge` | Declarative mechanism catalogue (YAML) |
| `src/causal` | Candidate ranking, refutation, confidence, claim verification |
| `src/remediation` | Strategy selection, plan assembly, policy linting |
| `src/agent` | Five-stage pipeline, model client, prompts, packaging |
| `src/service` | Store, queue, workers, auth, approval gate, audit, metrics, API |
| `src/evaluation` | Incident corpora with known answers, and the scoring harness |

---

## 4. Evidence and facts

Connectors return **evidence items**: masked, hashed, numbered `EV-001` onward. Evidence is immutable for the run.

The fact extractor then produces typed facts. Every fact keeps its evidence ID, a locator (file, line, commit)
and a verbatim quote.

| Fact | Key fields |
|---|---|
| `ChangeFact` | kind, when, targets, before/after deltas, effects (for example `permission_removed`, `limit_lowered`) |
| `SymptomFact` | service, message template, count, first and last seen, matched mechanisms, upstream |
| `MetricFact` | baseline, peak, latest, threshold, breach onset, sustained or recovered |
| `HealthFact` | component, status, start and end |
| `DependencyFact` | upstream, downstream |
| `ReferenceFact` | a file that ties a service to a table, topic, secret or other resource |

**Tolerant intake.** Hidden incidents will not arrive in our folder layout. The bundle loader classifies files by
folder name, file name and content shape. It reads JSON, JSON Lines, YAML, CSV, tables, diffs and plain text, including
Cloud Logging and audit entries, Prometheus ranges, OpenTelemetry, Elasticsearch results, Kubernetes events, `git log`,
Terraform output, SQL histories, web server and database logs, and provider status pages. A file it cannot parse becomes
a declared evidence gap. It never stops a run.

A time without a year is read only when another file in the bundle fixes the year. Ambiguous dates such as 11/03/2026 are
left unread.

---

## 5. Causal engine

The engine asks one question: *which change or condition best explains the first symptom?*

```mermaid
flowchart LR
  O[Estimate onset] --> C[Collect candidates<br/>changes and conditions]
  C --> G[Group linked changes]
  G --> T[Timing<br/>before onset?]
  T --> S[Scope<br/>can it reach the failing service?]
  S --> M[Mechanism<br/>would it cause this symptom?]
  M --> R[Rank, compare margin]
  R --> D{Clear winner?}
  D -->|yes| RC[Root cause + refuted alternatives]
  D -->|close| AM[Competing causes, capped confidence]
  D -->|no| IN[Inconclusive + missing evidence list]
```

- **Timing.** A change after onset is refuted, with the time difference stated. Earlier changes decay slowly, because
  a nightly job can expose yesterday's change.
- **Scope.** Direct reference, dependency path, shared resource, or a named different service (which counts against it).
- **Mechanism.** Two routes: the catalogue says this effect explains this symptom, or the change and the error share a
  distinctive identifier such as a field, role, file or key.
- **Combination.** `0.25·timing + 0.30·scope + 0.45·mechanism`, with timing acting as a gate, and caps when scope
  or mechanism is absent. All components are reported, so a reviewer can disagree with a specific number.
- **Conditions.** Some incidents have no triggering change: provider outage, expired certificate, exhausted quota,
  bad source data. They compete as candidates on the same scale.

**Confidence** is derived from score, margin to the runner-up, number of independent sources, contradictions and
missing sources. It is a ranking heuristic, not a statistical probability; the evaluation report compares it with
observed accuracy.

A proposal to change production needs a confidence of 0.60 or more. Evidence from a single source caps it at 0.55. The
wording of the alert is never enough on its own: the retrieved errors must show the failure too.

---

## 6. Diagnosis and claim verification

1. The engine builds the root cause, chain, timeline and refuted alternatives from facts.
2. The verifier checks every evidence ID, every quotation, and the names in the root cause. What fails is removed or
   reported in the package, and invented citations lower the confidence.
3. If a model is configured, it receives the wrapped evidence and the engine's result, and reviews it as a sceptic.
4. The review goes through the same verifier. A valid disagreement is added as an alternative for the approver to weigh.
   A review that cites unknown evidence or names unknown items is kept as a note and marked as not accepted.

---

## 7. Remediation

Strategies are chosen by **cause effect**, not by incident name.

| Cause | Containment | Durable fix |
|---|---|---|
| Known change, reversible | Restore the exact prior value from the recorded delta | Forward fix with a guard test |
| Contract change | Restore the old field alongside the new | Expand and contract; compatibility mode |
| Permission removed | Re-grant only the removed role at the narrowest scope | Codify in IaC, protect from automated pruning |
| Upstream or provider fault | Backoff, circuit breaker, failover | Capacity agreement, fallback path |
| Capacity exhausted | Reduce load or raise the limit within quota | Forecasting and alerting |
| Bad source data | Quarantine, stop propagation | Contract test at ingestion, bounded backfill |
| Unknown | Read-only collection only; no production change proposed | Re-run after evidence arrives |

Every plan carries: options considered and why one is recommended, risks with mitigations, impact of the incident
and of the change, validation in three phases (before, staging, after) using the metrics that actually breached,
rollback with measurable triggers, required approver roles, and evidence IDs.

**Policy linter.** Each proposed command is checked before packaging: destructive statements, broad roles, public
access, disabled security controls and unbounded deletes are withheld and reported. Low-confidence diagnoses may not
propose production changes at all.

---

## 8. Approval gate and audit

```mermaid
stateDiagram-v2
  [*] --> PENDING_HUMAN_APPROVAL
  PENDING_HUMAN_APPROVAL --> APPROVED: approver
  PENDING_HUMAN_APPROVAL --> REJECTED: approver
  PENDING_HUMAN_APPROVAL --> SENT_BACK: approver, with comments
  SENT_BACK --> [*]: a new revision is investigated
  APPROVED --> [*]
  REJECTED --> [*]
```

- **Bound to content.** Each package has a SHA-256 digest over its canonical form. A decision names the digest it
  applies to. If the file changed after generation, the decision is refused.
- **Second look.** A revision states what changed since the previous one, and whether the reviewer's comment was read by a
  model or only influenced the order of checks. An unchanged result is not presented as an answer.
- **Final.** Approved and rejected are terminal. New information means a new revision, not an edited decision.
- **Authorised.** Only the approver role can decide. For P1 and high-risk plans the requester cannot approve their
  own request.
- **Tamper-evident.** Every state change appends an audit record containing the hash of the previous one.
  `verify` recomputes the chain and reports the first break.

---

## 9. Service layer

| Concern | Design |
|---|---|
| API | `/v1` resources: incidents, jobs, packages, decisions, audit. Idempotency key on submission |
| Authentication | API keys stored as salted hashes, compared in constant time. Roles: viewer, operator, approver, admin |
| Safe default | Without configured keys the server binds to loopback only and refuses any other address |
| Deduplication | Fingerprint of service, environment, alert type and normalised title within a time window |
| Queue | Durable table, leases with expiry, exponential backoff, dead letter after the attempt limit |
| Recovery | A worker that dies loses its lease; another worker picks the job up |
| Storage | SQLite in WAL mode behind a repository class. A Postgres implementation is the scale-out step |
| Observability | `/healthz`, `/readyz`, `/metrics` (Prometheus text), JSON logs with masking and correlation IDs |

---

## 10. Threat model

| Threat | Control |
|---|---|
| Injected text in logs or commits steers the agent | Neutralised and wrapped; decisions come from typed facts; output policy enforcement |
| Injected text forges a command in the plan | Commands are assembled from structured deltas; policy linter on the result |
| Secret leaks into package, prompt or log | Masked at the connector boundary, by pattern, by key name and by entropy; second pass on output |
| Tampered approval package | Digest binding plus hash-chained audit |
| Stolen or guessed key | Salted hashes, constant-time compare, roles, rate limit, revocation |
| Newest audit records removed | Not detectable from the chain alone. Copy the head hash to a separate system |
| Path traversal through a bundle | Containment check on every read; symlinks resolved first |
| Oversized or malformed evidence | Size, count and depth limits; parse failures recorded as gaps |
| Compromised platform identity | Viewer-only cloud roles, so there is nothing to write with |

---

## 11. Deployment on Google Cloud (reference)

```mermaid
flowchart LR
  LB[HTTPS load balancer + IAP] --> CR[Cloud Run: API]
  CR --> SQL[(Cloud SQL)]
  CR --> JOB[Cloud Run: workers]
  JOB --> SQL
  JOB -->|viewer roles| GCP[Logging, Monitoring, Asset, IAM read APIs]
  JOB --> SM[Secret Manager]
  CR --> LOGS[Cloud Logging]
```

This is the target. Today the store is SQLite, which runs on one machine: a single host with a disk, or `compose.yaml`.
Cloud SQL needs a second implementation of the store class first.

The service account needs only `roles/logging.viewer`, `roles/monitoring.viewer`, `roles/cloudasset.viewer` and
`roles/iam.securityReviewer`. The definition is in `deploy/gcp/readonly-identity.tf`.

---

## 12. Build status

"Tested" means automated tests in this repository, run with Python 3.11 on Windows 11 and, in CI, on Ubuntu and Windows.

| Area | Status |
|---|---|
| Evidence readers, facts, causal engine (33 failure mechanisms) | Built, tested, scored on 74 labelled incidents |
| Remediation planner (33 playbooks), policy linter | Built, tested |
| Approval gate, digest binding, audit chain | Built, tested |
| Queue, workers, recovery after a lost worker | Built, tested on one machine |
| API, keys and roles, metrics, health checks, masked logs | Built, tested |
| Review workbench | Built. Checked by hand in a browser, API behind it tested |
| Masking, injection guard, read-only guard | Built, tested, fuzzed with generated evidence |
| Model review | Built. Tested with scripted answers and stand-ins for the three hosted providers. Run on the five samples with one hosted model (Google `gemini-3.5-flash-lite`), and once with a local one (`qwen3:4b`). Anthropic and OpenAI not run against the real service |
| Live Git connector | Built, tested |
| Live Google Cloud connectors, `readonly-identity.tf` | Written, **not run** against a real project |
| CI workflow | Built, runs on every push to `main`: tests, labelled incidents, container image |
| `Dockerfile` | Built and started in CI: key required, readiness, sign-in. No investigation was run inside the container |
| `compose.yaml` | Written, **not run** |
| PostgreSQL store, more than one host, single sign-on | Designed only |

Known limits: the request limit counts per process; the second-person rule relies on one key name per person; named time
zones are ambiguous, and IST is read as India Standard Time; a Terraform plan without an apply record is marked as planned.
