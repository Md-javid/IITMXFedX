# The same five incidents, reviewed by a hosted language model

The engine finds the cause and writes the plan. Here Google's `gemini-3.5-flash-lite` wrote the first triage, chose the order
of the checks, and reviewed the diagnosis and the plan, with medium thinking and seed 42. The runs without a model are in [../incidents](../incidents).

| Incident | What the model added | Statement accepted | Model calls | Tokens in / out | Time | Files |
|---|---|---|---|---|---|---|
| [INC-2026-0101](INC-2026-0101_run-0697a368/incident_report.md) | Restoring the removed field is not enough, because `declared_value` changed type in the same version. The engine's plan does not say this | Yes | 8 | 24,516 / 8,044 | 62 s | [package](INC-2026-0101_run-0697a368/approval_package.json), [report](INC-2026-0101_run-0697a368/incident_report.html), [trace](INC-2026-0101_run-0697a368/trace.log), [usage](INC-2026-0101_run-0697a368/usage_declaration.json) |
| [INC-2026-0202](INC-2026-0202_run-d01bebc5/incident_report.md) | Give access to the one dataset instead of the whole project, and check the two downstream consumers | Yes | 7 | 19,563 / 6,641 | 38 s | [package](INC-2026-0202_run-d01bebc5/approval_package.json), [report](INC-2026-0202_run-d01bebc5/incident_report.html), [trace](INC-2026-0202_run-d01bebc5/trace.log), [usage](INC-2026-0202_run-d01bebc5/usage_declaration.json) |
| [INC-2026-0303](INC-2026-0303_run-40f64da1/incident_report.md) | Look for later commits to the same file before reverting, and refill the models that read this one | Yes | 7 | 18,335 / 5,794 | 56 s | [package](INC-2026-0303_run-40f64da1/approval_package.json), [report](INC-2026-0303_run-40f64da1/incident_report.html), [trace](INC-2026-0303_run-40f64da1/trace.log), [usage](INC-2026-0303_run-40f64da1/usage_declaration.json) |
| [INC-2026-0404](INC-2026-0404_run-1c3d55d8/incident_report.md) | A longer alert window could hide a short real slowdown | No: the check on names took "self-resolved" for a component | 6 | 12,340 / 4,395 | 30 s | [package](INC-2026-0404_run-1c3d55d8/approval_package.json), [report](INC-2026-0404_run-1c3d55d8/incident_report.html), [trace](INC-2026-0404_run-1c3d55d8/trace.log), [usage](INC-2026-0404_run-1c3d55d8/usage_declaration.json) |
| [INC-2026-0505](INC-2026-0505_run-ccfb601f/incident_report.md) | Replace the credentials that were exposed in the log | Yes | 9 | 23,014 / 6,572 | 60 s | [package](INC-2026-0505_run-ccfb601f/approval_package.json), [report](INC-2026-0505_run-ccfb601f/incident_report.html), [trace](INC-2026-0505_run-ccfb601f/trace.log), [usage](INC-2026-0505_run-ccfb601f/usage_declaration.json) |

In total: 37 model calls, 97,768 tokens in, 31,446 tokens out. Every call was answered, and no answer had to be replaced by the engine's.

- **The same as without the model:** cause, class, severity, confidence and fix steps of every diagnosis. The model agreed with
  all five. Evidence is numbered in the order it was read, so its numbers can differ between the two sets.
- **Different:** the first triage is the model's own text and verdict. In INC-2026-0505 it said "undecided" where the engine said
  "real incident". In the other four it was more confident than the engine. The diagnosis is made again from evidence.
- **Labelled:** risks, mitigations and checks that the model added to the plan say "Suggested by the language model". The triage
  text has no such label.
- **Not perfect:** in INC-2026-0101 the model's log search has nested quotation marks, so a shell would drop the inner ones and
  the search could wrongly find nothing. A person has to read such a command before using it.
- **Data sent:** evidence after masking. None of the secrets planted in INC-2026-0505 were in the text sent to the provider.
- **What this does not show:** better accuracy. Five incidents that the engine already solved cannot show that. See
  [EVALUATION.md](../../docs/EVALUATION.md#with-a-language-model).

To repeat it, set `GEMINI_API_KEY` in `.env`, then:

```bash
LLM_PROVIDER=gemini LLM_MODEL=gemini-3.5-flash-lite LLM_REASONING_EFFORT=medium python -m src.main --all-scenarios --level 2
```

A model's wording can change between runs, also with the same seed.
