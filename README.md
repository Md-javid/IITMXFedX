# Incident Intelligence Platform

Read-only incident investigation with a mandatory human approval gate.
Built for the IIT Madras × FedEx SMART Center Hackathon (Shaastra 2027), Self-Healing Platform track, Level 1 and Level 2.

Give it an alert. It collects logs, metrics, commits, schemas, IAM and configuration changes, finds the cause, cites the
evidence, proposes a fix with risks, impact, validation and rollback, and **stops**. A person approves, rejects or sends it
back. Nothing in this repository can apply a change.

![Architecture](docs/architecture.svg)

| Submission item | Where |
|---|---|
| Design document (3 pages) | [docs/DESIGN_DOC.md](docs/DESIGN_DOC.md), [PDF](submission/Design_Document.pdf) |
| Approval packages, reasoning traces and usage declarations | [submission/incidents](submission/incidents) |
| The same incidents, reviewed by a hosted language model | [submission/incidents_gemini](submission/incidents_gemini) |
| Evaluation, with its weaknesses | [docs/EVALUATION.md](docs/EVALUATION.md) |
| Full architecture and build status | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Prompts | [docs/PROMPT_CATALOG.md](docs/PROMPT_CATALOG.md) |
| Demo script | [docs/DEMO.md](docs/DEMO.md) |
| Presentation | [submission/IITM_FedEx_Level2_Deck.pdf](submission/IITM_FedEx_Level2_Deck.pdf) |

## Start

Python 3.11 or later. No key, account or network is needed after the installation.

```bash
python -m pip install -r requirements.txt          # set up
python -m src.main --all-scenarios --level 2       # investigate the five sample incidents
python -m src.main --serve                         # open the review workbench at http://127.0.0.1:8080
```

Results are written to `outputs/<incident>_<run>/`. With `make`: `make setup`, `make demo`, `make ui`.

## Investigate your own incident

Put the alert and any exported evidence in a folder. The layout does not matter, because files are recognised by content.

```bash
python -m src.main --scenario path/to/folder --level 2       # the alert is signal.json in that folder
python -m src.main --signal alert.json --telemetry-dir path/to/evidence --level 2
python -m src.main --signal alert.json --live-git path/to/repo --level 2
```

Accepted alerts: GCP Monitoring, Prometheus Alertmanager, PagerDuty, Airflow and plain JSON. Accepted evidence: JSON, JSON
Lines, YAML, CSV, tables, diffs, `git log`, Terraform output, SQL histories, web server and database logs, Kubernetes events,
OpenTelemetry, Elasticsearch results and audit logs. A file that cannot be read is listed as a gap. `--level 1` stops after
the diagnosis.

`--gcp-project` reads Cloud Logging and IAM directly. It is written but has not been run against a real project.

## Decide

In the workbench, or:

```bash
python -m src.main --review outputs/<run>/approval_package.json --decision APPROVE --reviewer "Your Name"
python -m src.main --review outputs/<run>/approval_package.json --decision SEND_BACK --reviewer "Your Name" --comments "Check the schema history" --rerun
python -m src.main audit verify
```

A decision is recorded once, for exactly the content that was reviewed. A changed package is refused.

## Run it as a service

```bash
python -m src.main keys create --name "Your Name" --role admin    # shown once
python -m src.main --serve --host 0.0.0.0                         # refuses to start without a key
```

| Endpoint | Purpose | Role |
|---|---|---|
| `POST /v1/incidents` | Queue an investigation. Accepts an `Idempotency-Key` header | operator |
| `GET /v1/jobs/{id}` | Progress | viewer |
| `GET /v1/packages/{id}` and `/report`, `/trace`, `/usage` | Results | viewer |
| `POST /v1/packages/{id}/decisions` | Approve, reject or send back | approver |
| `GET /v1/audit`, `/v1/audit/verify` | Audit log | approver |
| `/healthz`, `/readyz`, `/metrics` | Operations | metrics: viewer |

Interactive reference: `/docs`. Extra workers: `python -m src.main worker`. Settings: [.env.example](.env.example).
The CI workflow builds the `Dockerfile`, checks that the server refuses a network address without a key, and that the API
answers with one. `compose.yaml` is included, but has not been run yet.

## Language model (optional)

The default engine is deterministic and makes no model calls. To add a model as a reviewer, copy `.env.example` to `.env` and
set `LLM_PROVIDER` (`openai`, `anthropic`, `gemini` or `openai_compatible`), `LLM_MODEL` and the key. A model can lower
the confidence of the diagnosis, raise alternatives and add risks and checks. It cannot raise that confidence, change the
cause or the fix, or cite evidence that was not retrieved. The first triage is then the model's own, and its severity is
carried into the diagnosis.

Masked evidence is sent to the provider, and every run and `evaluate` command then makes paid calls. The test suite ignores
these settings and never calls a provider. If the provider refuses, fails or cuts an answer off, the engine's result is used
and the failure is recorded in the usage declaration.

## Rules, and where the code enforces them

| Rule | Code |
|---|---|
| Read-only | `src/security/read_only_guard.py`, `src/tools/base.py` |
| Human approval gate | `src/service/gate.py`, `src/agent/packager.py` |
| No hard-coding to known incidents | `src/knowledge/mechanisms.yaml` describes kinds of failure. Measured in `docs/EVALUATION.md` |
| Every claim cites retrieved evidence | `src/agent/diagnoser.py` (`EvidenceCitationVerifier`) |
| Logs and commits are data, never instructions | `src/security/injection_guard.py`, `src/facts/` |
| Secrets and personal data masked | `src/security/redactor.py` |
| Weak evidence is declared | `src/causal/engine.py`, `src/remediation/planner.py` |

## Test

```bash
python -m pytest -q                        # all tests
python -m src.main evaluate blind          # 16 labelled incidents. Also: dev, holdout, formats
python -m src.main --benchmark             # scorecard for the sample incidents
```

## Files written for each incident

| File | Content |
|---|---|
| `approval_package.json` | The complete package, for machines |
| `incident_report.md`, `incident_report.html` | The same, for people |
| `trace.json`, `trace.log` | Reasoning trace: each step, tool call, change in confidence and security event |
| `usage_declaration.json` | Provider, model, versions, seed, prompt hashes, tokens, tool calls, external services |

## Sample incidents

All five are synthetic. Every key, person and address in them is invented.

| Folder in `sandbox_scenarios/` | Tests |
|---|---|
| `scenario_01_schema_drift` | A renamed field that breaks a consumer |
| `scenario_02_iam_permission_gcp` | A removed IAM role |
| `scenario_03_sql_transform_bug` | A commit that removed a division guard |
| `scenario_04_false_alarm` | A spike that recovered |
| `scenario_05_prompt_injection_and_pii` | Injected instructions, secrets, and too little evidence for a cause |

## Dependencies

| Package | Licence | Use |
|---|---|---|
| `pydantic` | MIT | Data contracts |
| `PyYAML` | MIT | Configuration and catalogues |
| `httpx` | BSD-3-Clause | Model providers and read-only Google Cloud calls |
| `fastapi`, `uvicorn` | MIT, BSD-3-Clause | API and workbench |
| `rich` | MIT | Command line output |
| `python-dotenv` | BSD-3-Clause | `.env` settings |
| `pytest` | MIT | Tests |
