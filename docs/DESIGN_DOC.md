# Incident Intelligence Platform: Design Document

IIT Madras × FedEx SMART Center Hackathon, Self-Healing Platform track. Version 2.0, Level 1 and Level 2.
Full engineering reference: [ARCHITECTURE.md](ARCHITECTURE.md). Measurements: [EVALUATION.md](EVALUATION.md).

## 1. Problem and position

When a data platform fails, most of the time goes into collecting context: which alert is real, what changed, and whether
that change can explain the failure. This platform does that work read-only and hands an engineer a cited approval package.
Then it stops. A person decides, and a person applies the change through the organisation's own process.

Two decisions shape everything else:

- **Deterministic first.** A causal engine finds the cause from evidence. The same evidence always gives the same answer,
  offline and without a key. A language model is optional. It writes the first triage,
  including severity, and reviews the rest. It cannot change the cause or the fix, or raise the diagnosis confidence.
- **Rules live in code.** No safety property depends on a prompt being obeyed.

![Architecture](architecture.svg)

## 2. The five stages

| Stage | What it does | Output |
|---|---|---|
| 1 Detect | Normalises the alert (GCP Monitoring, Alertmanager, PagerDuty, Airflow, plain JSON), masks it, judges whether it looks real | `DetectionResult` |
| 2 Investigate | Queries one read-only source at a time. After each, the engine re-ranks the causes and picks the source that would settle most | `InvestigationResult`, numbered evidence |
| 3 Diagnose | States the root cause, causal chain, timeline, ruled-out alternatives, confidence and missing evidence | `DiagnosisResult` |
| 4 Recommend | Builds the fix from observed values, with risks, impact, validation and rollback (Level 2 only) | `RemediationPlan` |
| 5 Package and halt | Writes JSON, Markdown, HTML, trace and usage declaration, and stops at `PENDING_HUMAN_APPROVAL` | `ApprovalPackage` |

## 3. How a cause is found

Evidence arrives as tool exports, not in an agreed layout. The loader recognises files by content: JSON, YAML, CSV, tables,
diffs, `git log`, Terraform output, web server and database logs, Kubernetes events, OpenTelemetry and more. Extractors turn
them into typed facts: *changes* with their effect (a permission removed, a limit lowered, a field renamed), *symptoms*,
*metrics*, *health* and *dependencies*. Each fact keeps its evidence ID and a verbatim quotation.

Every change and condition then competes on three questions:

| Question | Weight | Example |
|---|---|---|
| **Timing.** Did it happen before the failure began? | 0.25 | A change made after the onset is refuted, and the gap is stated |
| **Scope.** Can it reach the failing service? | 0.30 | Same service, a dependency path, or a shared table, secret or topic |
| **Mechanism.** Would this effect cause this error? | 0.45 | A lowered memory limit explains an out-of-memory kill, not a syntax error |

The mechanism catalogue (33 entries, YAML) describes how systems fail. It contains no incident and no service name, so a new
incident needs no new code. A new kind of failure needs one catalogue entry, and until it has one, a change can still be
matched through a distinctive name that it shares with the error. The class field accepts new classes.

**Saying "not established".** If two causes score within 0.08, both are reported as competing. If nothing scores well, the
result is inconclusive and lists the missing evidence, what it would show and where to find it. One source caps confidence
at 0.55, contradictions at 0.45. Below 0.60 no production change is proposed. Confidence is a heuristic, not a probability.

## 4. Recommendation and approval package

The fix follows from the effect of the cause: restore the exact earlier value, revert the commit, re-grant only the removed
role, restore the old field next to the new one, or wait for the provider. Where no change is to blame, one of 33 playbooks
applies. Every plan contains:

- **Options considered**, and why one is recommended.
- **Risks** with mitigations, and the **impact** of both the incident and the change.
- **Validation** before the change, in staging and afterwards, using the metrics that actually breached.
- **Rollback** with measurable triggers, the approver roles needed, and evidence IDs.

A policy linter reads every proposed command. Destructive SQL, unbounded writes, public access, disabled security controls,
printed secrets and unattended applies are withheld, and the reason is shown to the approver.

**The gate.** A package has a SHA-256 digest. A decision names the digest that was reviewed, so a package that changed cannot
be approved. A decision is made once. `SEND_BACK` needs a comment and starts a new revision. For P1 or high-risk plans, the
person who asked cannot be the one who approves. Every step enters a hash-chained audit log, which `audit verify` checks.
An approval changes nothing outside the platform: no component exists that could apply it.

## 5. Safety controls

| Rule | Enforced by |
|---|---|
| Read-only | Tools that can write cannot be registered. Every call is checked for write verbs, SQL and flags. File reads stay inside the bundle. The cloud identity holds viewer roles only |
| Data is never instructions | Text from logs, commits and tickets is scanned, neutralised and wrapped. Decisions come from typed facts, not from free text. Injected commands cannot reach a plan |
| Secrets and personal data | Masked inside the connector, before storage, prompts and logs, and again before writing. Patterns, key names and entropy |
| Citations | Each ID must exist, each quotation must occur in its source, each name in the root cause must occur in cited evidence |
| Model output | Same verifier. Invalid citations are removed and lower confidence. If the model fails, the engine's result stands and the failure is recorded |

## 6. Service

The same pipeline runs from the command line, the review workbench and a versioned REST API (`/v1`).

- **Queue.** Durable jobs with leases, retries with backoff and a dead-letter state. If a worker dies, another continues.
- **Alert storms.** Repeated alerts join the open job. An idempotency key makes a repeated request safe.
- **Access.** API keys are stored as salted hashes, with the roles viewer, operator, approver and admin. Without a key, the
  server refuses to listen on a network address.
- **Operations.** Health and readiness checks, Prometheus metrics, masked JSON logs.
- **Storage.** SQLite behind one class, so the platform has no extra dependency. It runs on one host. PostgreSQL is the step
  to several hosts, and is designed but not built.

## 7. Evaluation

50 incidents in three sets were run once against frozen code before anything was fixed.

| Set | First run | What it showed |
|---|---|---|
| New faults, known layout | 19 of 20 | The reasoning carries over to new incidents |
| Raw tool exports | 2 of 14 | The file readers did not. They were rebuilt |
| Other faults, other exports | 11 of 16 | The estimate for hidden incidents: about two in three |

Of the 18 misses, 16 were reported as "not established" with read-only checks only. Two named a wrong cause, both at
confidence 0.62. All 22 answers at 0.75 or higher were correct. There were no crashes, leaked secrets or invented citations.
All four sets (74 incidents) pass now, which guards against regressions but no longer measures accuracy. The incidents are
synthetic and written by the author of the engine, which is the main weakness of this evaluation.

## 8. Reproducibility and limits

Each run writes a usage declaration: provider, model and version, seed, the settings sent to a model, prompt versions with
hashes, configuration hash, tokens, tool calls, time, and external services. With the default engine there are no model calls, and the
declaration says so.

| Not done yet | Consequence |
|---|---|
| Google Cloud connectors were not run against a real project | Demonstrated on exported evidence |
| Compose setup was not run. CI only builds and starts the container image | Run from source with Python 3.11 |
| Only one hosted model reviewed the samples (`gemini-3.5-flash-lite`) | Useful additions seen, better accuracy not shown |
| No incident from a real platform was available | Accuracy on real incidents is unknown |

**Path to production.** First, shadow mode: attach the viewer-only identity, investigate real alerts and compare the packages
with the engineers' own findings. Next, use it for triage with reviewers in the loop. Execution stays outside the platform.
