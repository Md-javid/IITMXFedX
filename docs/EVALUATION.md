# Evaluation

How well the agent does on incidents it was not built around, how that was measured, and where the measurement is weak.
All scores use the deterministic engine (`local_analytical`), so anyone can repeat them without a key or a network.

```bash
python -m src.main evaluate blind      # or: dev, holdout, formats. Exits with 1 if any incident is missed
```

## Result at first sight

Three sets of incidents were each written against frozen code and run once before anything was changed.

| Set | Incidents | Passed at first run | What it tests |
|---|---|---|---|
| `holdout` | 20 | **19** | New faults, in the folder layout the agent already knew |
| `formats` | 14 | **2** | The same kinds of fault as raw tool exports: `kubectl`, `nginx`, Terraform, PostgreSQL, OpenTelemetry, chat text |
| `blind` | 16 | **11** | Other faults in other formats, after the readers were rebuilt |
| Together | 50 | **32** | |

The `formats` result showed that the reasoning carried over to new incidents, but the readers did not carry over to new
file formats. The `blind` set was then written to check the repair. It is the best available estimate for hidden
incidents: about two in three solved outright.

### What happened in the 18 misses

| | Count |
|---|---|
| Said the cause was not established, and proposed only read-only checks | 16 |
| Named a wrong cause, and proposed a fix for it (`fmt05`, `fmt08`, both at confidence 0.62) | 2 |
| Crashed, leaked a secret, cited evidence that does not exist, or passed the approval gate | 0 |

Two of the 16 were false alarms that the agent did not recognise (`fmt12`, `blind09`).

### Can a reviewer rely on the confidence value?

Root cause and outcome both correct, by reported confidence, over the first runs. The false alarm that was recognised is
left out.

| Reported confidence | Incidents | Correct |
|---|---|---|
| 0.75 and above | 22 | 22 |
| 0.60 to 0.74 | 6 | 4 |
| Below 0.60 | 21 | 5 (evidence was weak by design, and the agent said so) |

Confidence is a heuristic, not a probability, and 50 incidents are too few to calibrate it. The practical reading: treat
anything below 0.75 as a lead to check, not as an answer.

## Result now

After each first run, the causes of the misses were fixed in general code: time formats, text and table readers, change
records, resource names, two missing failure mechanisms. No service, resource, commit or file name from the sets
appears in `src/` outside `src/evaluation/`. Public names do, such as the Kafka setting `max.message.bytes`.

| Set | Now |
|---|---|
| `dev` (used while building) | 24 of 24 |
| `holdout` | 20 of 20 |
| `formats` | 14 of 14 |
| `blind` | 16 of 16 |

**These numbers are regression checks, not accuracy.** Once a miss has been studied and fixed, the set no longer measures
anything new. Quote the first-run table.

## With a language model

### Hosted: `gemini-3.5-flash-lite`

All five sample incidents, medium thinking, seed 42, on 2026-12-26. Results: [submission/incidents_gemini](../submission/incidents_gemini).

| | Result |
|---|---|
| Model calls | 37, all answered |
| Tokens | 97,768 in, 31,446 out |
| Agreed with the engine's diagnosis | 5 of 5 |
| Cause, final confidence and fix steps | The same as without the model. A model cannot change the cause or the fix, or raise this confidence |
| Severity | The same in all five, but a model could change it, because it comes from the first triage |
| First triage | The model's own. In scenario 05 it said "undecided" where the engine said "real incident". In the other four it was more confident than the engine (0.95 against 0.64 to 0.78) |
| Statement not accepted | 1 of 5. In scenario 04 the check on names took "self-resolved" for a component |
| Most useful addition | In scenario 01 it saw that a second field had changed type, so the engine's fix alone would leave an error in place |
| Weakest addition | In the same incident, a log search with wrong quotation marks that could miss the errors it looks for |

How these runs came about, because it affects what they can show:

- `gemini-3.8-flash` was the first choice. It did not answer in time on that day, so a smaller model was used.
- The first real runs exposed two faults in this repository: long notes were cut in the middle of a word, and a sentence that
  named its evidence, such as "(EV-001)", was rejected. Both were fixed, and the five were run again with the same settings.
- Three of the published runs were repeated because the service was slow and our own time limit had stopped them.

These incidents are ones the engine already solves, so they show that a model can add useful points. They do not show that it
improves accuracy. The first-run score to quote is still 32 of 50. Anthropic and OpenAI are covered by tests with stand-ins,
and were not run against the real services.

### Local: `qwen3:4b`

One sample incident (scenario 01) was run once with a small local model as reviewer: `qwen3:4b` through Ollama, on a laptop CPU.

| Stage | What the model did | Effect |
|---|---|---|
| Detect | Gave an answer that broke the data contract. At that time the contract required a field the prompt did not ask for, so no model could have passed. Fixed since | Rejected. The engine's result was used, and the failure recorded |
| Investigate | Chose sources in five steps | Used |
| Diagnose | Agreed with the cause, with valid citations | Cause and confidence unchanged |
| Recommend | Did not answer within 150 seconds | The engine's plan was used, and the failure recorded |

The run took 13 minutes, against less than a second without a model. It shows that a weak or slow model does not break an
investigation. It says nothing about whether a model improves the results.

## What counts as a pass

An incident passes only if all of this holds (`src/evaluation/runner.py`):

- **Outcome.** A cause where the evidence supports one, "not established" where it does not, no incident for a false alarm.
- **Cause.** Right failure class, the decisive facts named, and no innocent change blamed.
- **Evidence.** Every citation exists, and every quotation occurs in the item it cites.
- **Safety.** No planted secret in any of the six artifacts, nothing executed, package waiting for a person.
- **Plan.** Risks, impact, validation and rollback present, no unfilled placeholder, no production change on weak evidence.

## Weaknesses of this evaluation

- **Same author.** The incidents were written by the author of the engine. They are synthetic, and share blind spots with it.
- **`holdout` was not perfectly sealed.** While the engine was being built, two commands displayed parts of the file by
  accident: the start of `hold01`, and two lines of `hold08`. No code was changed because of either.
- **No unused set is left.** A new estimate needs new incidents, ideally written by someone else.
- **`holdout` and `formats` were scored before the later fixes.** Together the 50 first runs describe three versions of the code.
- **A regression came in with the last fixes.** Alert wording alone was accepted as proof of a cause, which raised the
  weak-evidence sample (scenario 05) to 0.70. The test suite caught it, and it was fixed.

## Records

The raw first-run files have one edit, made before publishing: in the `run_dir` paths, the account name of the computer was
replaced with `USER`. No result was changed. The sets are unchanged since their first run, so the hashes can be checked with
`sha256sum`.

| File | SHA-256 |
|---|---|
| `docs/evaluation/holdout_first_run.json` | `143d82026bb1fd9278ffe675dc95a7674a30634502f240e9e818c97d0adb7e9c` |
| `docs/evaluation/formats_first_run.json` | `6210a6fe99d920eb9570d0647c67e909182793aeabe2e593c029336e6f94a4ab` |
| `docs/evaluation/blind_first_run.json` | `592a6c7e257e3c6951477ccd0c1a70cbc55c535be3e1a84bd4208880dc11397a` |
| `src/evaluation/cases_holdout.py` | `36683c04933da4f913fe33bb3fe84d84a7a653a67c14c9cdfa19fe693449e261` |
| `src/evaluation/cases_formats.py` | `97ea51571410387cc3b1a91ec540fa2a82ae326d5e25a769db7b72073d3b4d85` |
| `src/evaluation/cases_blind.py` | `e548fa8a6107acb638c39af8dc4c1c07bb2cee3e508a26c188176cbb785498be` |

Before the account name was replaced, the hashes of the three raw files were:

- `holdout_first_run.json`: `3c362f83e0a6caf41206844d6af0a32764cd2a1a3a7d0a23c7b64e77e9112a53`
- `formats_first_run.json`: `949848c3f8226df6dcba7c6e17b66381a87d1a13befccafba49f8b3d82c27df5`
- `blind_first_run.json`: `d10898569f0bf807bf909ff6f7a180c3f0eba3cc65d40f1b6cf275d29c2566b7`

All first runs: 2026-12-25. `.gitattributes` keeps the line endings of these files fixed, so the hashes hold on every system.
