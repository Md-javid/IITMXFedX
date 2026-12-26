# Live Demo

About eight minutes. Everything runs offline on one laptop, with no key and no network.

## Before you start

```bash
python -m pip install -r requirements.txt
python -m src.main --all-scenarios --level 2
python -m src.main --serve
```

Open `http://127.0.0.1:8080`. Keep a second terminal open in the repository folder.

## 1. A real incident (3 minutes)

The **Overview** shows what is waiting, with the most severe incident first. Open **INC-2026-0202**, a BigQuery loader that
fails with 403.

1. **Root cause.** The role was removed four minutes before the first failure. Click an `EV-` badge to show the audit entry
   behind the sentence.
2. **Fix plan.** Three options compared. The recommended one gives back only the removed role. Show the risk that the
   removal was intended, the validation in three phases, and the rollback trigger with its number.
3. **Trace.** Each step says which source was read, and why.
4. **Approval gate.** Enter a name and approve. The page says that nothing was executed. Open the **Audit** tab: the chain is intact.

## 2. The agent says no (2 minutes)

- **INC-2026-0404** is a false alarm. The agent proposes alert tuning and nothing else.
- **INC-2026-0505** has injected instructions, secrets and contradicting evidence. The secrets are masked, the injected text
  is blocked, and the cause is **not established**. The plan contains only read-only checks.

## 3. An incident from the judges (2 minutes)

Put their files in one folder, with the alert as `signal.json`. No particular layout is needed.

```bash
python -m src.main --scenario path/to/folder --level 2
```

Choose **Refresh** in the workbench. If the cause is not established, open the list of missing evidence, and say so plainly.
That is the intended behaviour when evidence is weak.

## 4. Can we trust it? (1 minute)

```bash
python -m src.main audit verify
python -m src.main evaluate blind
```

The second command shows 16 of 16. **Say that the first run scored 11 of 16**, and that the misses were fixed afterwards.
[EVALUATION.md](EVALUATION.md) has the first-run results of all three sets.

## Questions to expect

| Question | Answer |
|---|---|
| Can it change anything? | No. There is no component that could. Tools that write cannot be registered |
| Is it hard-coded to these incidents? | No. `src/knowledge/mechanisms.yaml` describes kinds of failure. Run one of your own |
| Which model does it use? | None by default. A model can be added. It writes the first triage and reviews the rest, but cannot change the cause or the fix. Five reviewed samples: `submission/incidents_gemini` |
| How accurate is it? | 32 of 50 at first sight, 11 of 16 on the latest set. Every answer at confidence 0.75 or above was right (22 of 22). All incidents were synthetic |
| What happens when it is wrong? | 16 of the 18 misses said "not established". Two named a wrong cause at confidence 0.62, which is why a person decides |
| What is not finished? | It has not read a real Google Cloud project. The container image is built and started in CI, but the Compose setup has not been run |

## If something goes wrong

- **Port 8080 is taken:** add `--port 8090`.
- **The workbench is not available:** open `incident_report.html` from a folder in `submission/incidents/`. It works offline.
