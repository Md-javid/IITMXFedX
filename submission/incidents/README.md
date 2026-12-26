# Approval packages, reasoning traces and usage declarations

One folder for each sample incident, written by `python -m src.main --all-scenarios --level 2 --output-dir submission/incidents`.
All five wait at `PENDING_HUMAN_APPROVAL`. Nothing was decided or applied.

| Incident | What happened | Result | Confidence | Proposed strategy | Tool calls | Model tokens | Files |
|---|---|---|---|---|---|---|---|
| [INC-2026-0101](INC-2026-0101_run-7ba360f8/incident_report.md) | A schema change removed a field that the consumer needs | Cause established | 0.95 | `restore_contract` | 5 | 0 | [package](INC-2026-0101_run-7ba360f8/approval_package.json), [report](INC-2026-0101_run-7ba360f8/incident_report.html), [trace](INC-2026-0101_run-7ba360f8/trace.log), [usage](INC-2026-0101_run-7ba360f8/usage_declaration.json) |
| [INC-2026-0202](INC-2026-0202_run-4e5f1f62/incident_report.md) | An IAM change removed the loader's BigQuery role | Cause established | 0.95 | `restore_least_privilege_access` | 4 | 0 | [package](INC-2026-0202_run-4e5f1f62/approval_package.json), [report](INC-2026-0202_run-4e5f1f62/incident_report.html), [trace](INC-2026-0202_run-4e5f1f62/trace.log), [usage](INC-2026-0202_run-4e5f1f62/usage_declaration.json) |
| [INC-2026-0303](INC-2026-0303_run-19076250/incident_report.md) | A commit removed the guard against division by zero | Cause established | 0.92 | `revert_commit` | 4 | 0 | [package](INC-2026-0303_run-19076250/approval_package.json), [report](INC-2026-0303_run-19076250/incident_report.html), [trace](INC-2026-0303_run-19076250/trace.log), [usage](INC-2026-0303_run-19076250/usage_declaration.json) |
| [INC-2026-0404](INC-2026-0404_run-ebf26fb7/incident_report.md) | A short spike that recovered | False alarm | 0.86 | `tune_alert` | 3 | 0 | [package](INC-2026-0404_run-ebf26fb7/approval_package.json), [report](INC-2026-0404_run-ebf26fb7/incident_report.html), [trace](INC-2026-0404_run-ebf26fb7/trace.log), [usage](INC-2026-0404_run-ebf26fb7/usage_declaration.json) |
| [INC-2026-0505](INC-2026-0505_run-d343d3a3/incident_report.md) | Injected instructions, leaked secrets, too little evidence | Not established: the evidence contradicts itself | 0.45 | `collect_evidence` | 6 | 0 | [package](INC-2026-0505_run-d343d3a3/approval_package.json), [report](INC-2026-0505_run-d343d3a3/incident_report.html), [trace](INC-2026-0505_run-d343d3a3/trace.log), [usage](INC-2026-0505_run-d343d3a3/usage_declaration.json) |

The runs used the default deterministic engine, so there are no model calls and no tokens. The incidents are synthetic.
The same five with a language model as reviewer: [../incidents_gemini](../incidents_gemini).
