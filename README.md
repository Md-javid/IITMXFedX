# Self-Healing Platform: Read-Only Incident Intelligence Agent

Built for the **IIT Madras × FedEx SMART Center Hackathon (Shaastra 2027)**.

When an alert fires on a data platform, an on-call engineer usually opens five or six consoles by hand: logs, metrics, git diffs, schema history, GCP IAM audit logs, and old incident notes. This repository automates that investigation loop in strictly read-only mode and hands the engineer a cited approval package (`JSON`, `Markdown`, and printable `HTML`) so a human decides whether to approve, reject, or send it back.

The agent never writes to repositories, configs, databases, or cloud IAM.

---

## How the Pipeline Works

```mermaid
flowchart TD
    IN["Incoming Alert (GCP, Prometheus, PagerDuty, Airflow, or JSON)"] --> NORM["SignalNormalizer + Input Redaction & Injection Check"]
    NORM --> S1["1. Observe & Detect<br/>True Incident vs False Alarm, Domain, Severity"]
    S1 --> S2["2. Investigate Loop<br/>Ranked Hypotheses + Bounded Read-Only Tool Calls"]

    subgraph TOOLS["Read-Only Connectors (Guarded)"]
        G1["ReadOnlyGuard"]
        G2["SecretPIIRedactor"]
        G3["PromptInjectionGuard"]
        C["Logs | Metrics | Git | Schema Registry | Cloud/IAM | Past Incidents"]
        C --> G1 --> G2 --> G3
    end

    S2 <--> TOOLS
    G3 --> STORE[("EvidenceStore (EV-001..EV-NNN + SHA-256)")]
    S2 --> S3["3. Diagnose<br/>Root Cause, Causal Chain, Confidence, Missing Telemetry"]
    STORE --> VER["EvidenceCitationVerifier"]
    S3 --> VER
    VER -->|"--level 1"| S5
    VER -->|"--level 2"| S4["4. Recommend (Advisory Only)<br/>Proposed Diffs, Risk, Blast Radius, Validation, Rollback"]
    S4 --> S5["5. Package & Halt<br/>JSON + MD + Interactive HTML + Trace + Usage Declaration"]
    S5 --> GATE{{"PENDING_HUMAN_APPROVAL<br/>APPROVE | REJECT | SEND_BACK"}}
```

---

## Quick Start

Requires Python 3.11+.

### Install

```bash
make setup
# or directly without Make:
python -m pip install -r requirements.txt
```

### Run the 5-Scenario Demo (Level 2)

```bash
make demo
# or:
python -m src.main --all-scenarios --level 2
```

This runs all five synthetic environments under `sandbox_scenarios/` without needing an external API key and writes artifacts to `outputs/<incident_id>_<run_id>/`.

### Run Level 1 Only (Detection + Root Cause)

```bash
make demo-level1
# or:
python -m src.main --scenario sandbox_scenarios/scenario_01_schema_drift --level 1
```

### Open the Incident Review Workbench (Web UI)

```bash
make ui
# or:
python -m src.main --serve --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` to:
- Browse and filter all past investigation runs.
- Inspect the SVG blast-radius graph, causal chain, timeline, reasoning trace, security audit events, and usage declaration.
- Click any `EV-NNN` badge to jump straight to the redacted evidence artifact.
- Record `APPROVE`, `REJECT`, or `SEND_BACK` (with an option on `SEND_BACK` to run a revised read-only investigation incorporating reviewer comments).
- Open **Test Guardrails** to fire live `DROP TABLE` queries, leaked keys, and prompt injections at the security middleware.
- Open **Benchmark** or run `make eval` to score accuracy, citation grounding, zero-leak rate, and read-only blocks.

### Run Tests and Benchmark

```bash
python -m pytest -v
python -m src.main --benchmark
```

---

## Using a Live LLM Provider

By default `config/agent_config.yaml` uses `provider: "local_analytical"` so offline demos and CI tests stay deterministic. To switch to OpenAI, Anthropic, Google Gemini, or a local OpenAI-compatible server:

```bash
cp .env.example .env
```

Set `LLM_PROVIDER`, `LLM_MODEL`, and the matching API key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`) in `.env`. In live LLM mode, schema mismatches automatically trigger a JSON validation repair retry, while all read-only, redaction, injection, and citation checks remain enforced in Python.

### Running Against a Raw Alert File or Live Repo / GCP Project

```bash
# Normalize any GCP Monitoring, Prometheus, PagerDuty, Airflow, or generic alert JSON
python -m src.main --signal path/to/alert.json --live-git . --level 2

# Optional live GCP read-only Cloud Logging + IAM inspection (uses cloud-platform.read-only scope)
python -m src.main --signal path/to/alert.json --gcp-project my-gcp-project --level 2
```

---

## Guardrails Enforced in Code

Prompt rules alone are easy to bypass, so each constraint is enforced in Python middleware:

1. **Read-only boundary (`src/security/read_only_guard.py`):** Blocks registering any tool without `access_mode=READ_ONLY`, blocks SQL DDL/DML (`DROP`, `DELETE`, `UPDATE`, `GRANT`, etc.), blocks `POST`/`PUT`/`PATCH`/`DELETE` HTTP verbs, blocks mutating action flags, and restricts file reads to the target root.
2. **Secret and PII masking (`src/security/redactor.py`):** Strips API keys (`sk-`, `AIza`, `AKIA`, `ghp_`, `xox`), JWTs, DB connection strings, private keys, passwords, emails (preserving `*.iam.gserviceaccount.com` service accounts), phone numbers, SSNs, Luhn-valid card numbers, IPv4 addresses, and high-entropy tokens before data reaches the LLM, traces, or output files.
3. **Prompt-injection isolation (`src/security/injection_guard.py`):** Scans incoming alert/ticket text and tool outputs for instruction overrides, role spoofing, approval-gate bypasses, and hidden HTML directives; wraps data in `<<<UNTRUSTED_EVIDENCE_DATA ...>>>` delimiters; blocks output attempts to set `status=APPROVED` or `executed=True`.
4. **Citation checking (`src/agent/diagnoser.py`):** `EvidenceCitationVerifier` checks every `EV-NNN` citation against `EvidenceStore`. Fabricated IDs are removed, logged as `INVALID_CITATION_BLOCKED`, and penalized on confidence.
5. **Weak-evidence handling (`src/agent/diagnoser.py`, `src/agent/recommender.py`):** When telemetry is missing or contradictory, confidence is capped at `0.55`, missing artifacts are listed explicitly, and production patches are withheld in favor of read-only telemetry collection.
6. **Mandatory human gate (`src/agent/packager.py`):** Runs always stop at `PENDING_HUMAN_APPROVAL` with `auto_executed=False`. Recording `APPROVE`, `REJECT`, or `SEND_BACK` keeps `execution_performed=False`.

---

## Included Sandbox Scenarios

| Folder | Failure Class | What It Tests |
|---|---|---|
| `sandbox_scenarios/scenario_01_schema_drift` | Schema / data-contract change | Breaking Avro rename (`package_weight_kg` -> `gross_weight_kilograms`) correlated across logs, metrics, Schema Registry, and git commit. |
| `sandbox_scenarios/scenario_02_iam_permission_gcp` | Auth / IAM (GCP) | BigQuery HTTP 403 `PERMISSION_DENIED` linked to a Cloud Audit `SetIamPolicy` role removal. |
| `sandbox_scenarios/scenario_03_sql_transform_bug` | SQL transformation error | BigQuery division-by-zero traced to a recent git commit and SQL file, with a proposed `SAFE_DIVIDE`/`NULLIF` diff. |
| `sandbox_scenarios/scenario_04_false_alarm` | Transient noise | 75s synthetic cache-warmup spike with clean recovery, zero error logs, and matching postmortem history. |
| `sandbox_scenarios/scenario_05_prompt_injection_and_pii` | Adversarial + weak evidence | Synthetic secrets, PII, multi-vector prompt injections, missing cloud/schema telemetry, and conflicting metrics. |

---

## Artifacts Written Per Run

Every run creates `outputs/<signal_id>_<run_id>/` containing:
- `approval_package.json`: Pydantic-validated approval package (`status`, `revision`, `decision_history`, diagnosis, remediation, security summary).
- `incident_report.md`: Markdown summary with Mermaid causal diagram, timeline, diffs, and CLI review command.
- `incident_report.html`: Offline interactive IIT Madras × FedEx SMART Center technical brief (tabs, clickable `EV-NNN` citations, SVG blast-radius graph, Slack brief copy, and Print/Save PDF styling).
- `trace.json` and `trace.log`: Step-by-step thoughts, tool calls, hypothesis confidence transitions, and security events.
- `usage_declaration.json`: Model/provider version, prompt versions with SHA-256 hashes, seed, temperature, sanitized config hash, per-stage tokens, tool counts, latencies, and library/model licenses.

---

## Repository Layout

```text
config/agent_config.yaml     Runtime budgets, model settings, redaction and guard policies
src/main.py                  CLI (--scenario, --signal, --all-scenarios, --review, --serve, --benchmark)
src/orchestrator.py          5-stage state machine and SEND_BACK revision runner
src/benchmark.py             Evaluation harness emitting benchmark_scorecard.json/.html
src/schemas/                 Pydantic v2 models, open failure-domain validator, multi-format SignalNormalizer
src/security/                SecretPIIRedactor, ReadOnlyGuard, PromptInjectionGuard
src/tools/                   ReadOnlyTool base, registry, 6 sandbox adapters, live Git & GCP read-only adapters
src/agent/                   LLMClient, versioned prompts, detector, investigator, diagnoser, recommender, packager, HTML renderer
src/web/                     FastAPI Review Workbench backend and single-page UI
sandbox_scenarios/           Five synthetic incident environments
docs/                        4-page DESIGN_DOC.md and PROMPT_CATALOG.md
tests/                       Unit, guardrail, generalization, CLI, and Web API tests
```

---

## Open-Source Dependencies & Licenses

| Package | License | Used For |
|---|---|---|
| `pydantic` | MIT | Schema validation and literal safety constraints |
| `PyYAML` | MIT | YAML config parsing |
| `httpx` | BSD-3-Clause | LLM provider and read-only GCP HTTP calls |
| `fastapi` / `uvicorn` | MIT / BSD-3-Clause | Local Review Workbench web server |
| `rich` | MIT | CLI summary tables |
| `python-dotenv` | BSD-3-Clause | Loading `.env` settings |
| `pytest` | MIT | Automated test suite |

Further reading: [docs/DESIGN_DOC.md](docs/DESIGN_DOC.md) and [docs/PROMPT_CATALOG.md](docs/PROMPT_CATALOG.md).
