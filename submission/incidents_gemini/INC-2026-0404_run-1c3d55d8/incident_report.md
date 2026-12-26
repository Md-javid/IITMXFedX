# INC-2026-0404: Brief p99 Latency Spike on parcel-tracking-api (Auto-Resolved)

**Waiting for a human decision.** Nothing has been changed or executed.

|  |  |
|---|---|
| Service | parcel-tracking-api (production) |
| Verdict | False alarm |
| Severity | NONE |
| Failure class | false_alarm_or_transient_noise |
| Confidence | 0.86, false alarm verified |
| Failure began | 2026-12-16T06:01:00Z (http_request_duration_p99_ms left its normal range) |
| Package | PKG-INC-2026-0404-run-1c3d55d8, revision 1 |
| Content digest | b44e7620a49791be97ec58c34770f846ef4f897c065f7edecdaa08cf56106671 |

## Root cause

False alarm. The alert on 'parcel-tracking-api' was a brief change that recovered on its own. http_request_duration_p99_ms peaked at 680 and returned to 145. No errors were logged.

Evidence: EV-001

**Why this confidence:** http_request_duration_p99_ms returned to its normal range and stayed there. No error or fatal log entries were found in the window. This is a heuristic score, not a probability.

**Not established:**

- Tuning the alert hold time treats the symptom rather than the root cause, since EV-001 explicitly attributes the spike to a predictable daily synthetic warmup routine that could potentially be optimized or filtered. (Suggested by the language model)

## Recommendation

No fix is needed, because the service recovered on its own. Consider requiring the alert condition to last longer before it pages someone.

**This plan proposes no production change.**

| Impact |  |
|---|---|
| Of the incident | http_request_duration_p99_ms moved from 140 to 680, against a limit of 500, and later recovered. |
| Of the change | Only the alert rule changes. The service is not touched. |
| Of doing nothing | The same brief change may page someone again. |

### Options

|  | Option | For | Against | Risk | Time to restore |
|---|---|---|---|---|---|
| A (recommended) | Lengthen the alert's hold time. Alert only when the breach lasts 5 minutes. | Fewer pages for brief changes | A real failure is reported up to 5 minutes later | low | Already recovered |
| B | Leave the alert as it is. Accept an occasional false page. | Fastest possible detection | More false pages | low | Already recovered |

### Proposed steps (not executed)

**1. Require 5 minutes of breach before alerting** (prevent, Owner of the parcel-tracking-api alerts, about 15 min)

The breach lasted 75 seconds. Waiting 5 minutes would have avoided this page and still catches a lasting failure. Evidence: EV-001.

```diff
# Proposal for review. Not executed.
# Alert on http_request_duration_p99_ms
+ for: 5m
```

### Risk: low

- A real failure shorter than 5 minutes would not page anyone.
- Lengthening the alert window to 5 minutes might mask short, real user-impacting performance degradation that happens to coincide with the warmup window (EV-001). (Suggested by the language model)
- Relying solely on alert tuning leaves the underlying performance blip during the daily synthetic warmup unaddressed (EV-001). (Suggested by the language model)

Mitigations:

- Keep recording short breaches on a dashboard, and review them weekly.
- Filter out synthetic test traffic or isolate warmup metrics so they do not trigger general SLO alerts (EV-001). (Suggested by the language model)
- Investigate and optimize the application's daily synthetic warmup routine to prevent the 680ms p99 latency spike (EV-001). (Suggested by the language model)

- Affected services: parcel-tracking-api
- Downstream consumers: none named in the evidence
- The alert rule only.
- When: Any time, through normal review.

### Validation

**Before the change**

- The service stayed healthy. Evaluate the query over the last hour. Expected: http_request_duration_p99_ms stays at or below 500 for 60 minutes. It reached 680 during the incident.
  `max_over_time(http_request_duration_p99_ms{service="parcel-tracking-api"}[60m]) <= 500`
- Verify synthetic traffic labels. Check if metrics from synthetic warmup can be filtered using standard metric labels. (Suggested by the language model) Expected: Synthetic warmup traffic is distinctly tagged, allowing it to be separated from real user traffic.
  `sum(rate(http_requests_total{service="parcel-tracking-api", source="synthetic"}[5m]))`

**In staging**

- The new rule would have caught past incidents. Test the rule against the last 90 days of alerts. Expected: Every confirmed incident still raises an alert.
  `# Read-only: evaluate the proposed rule on historical data`

**After the change**

- False pages have fallen. Compare the number of pages two weeks after the change. Expected: Fewer false pages, and no missed incident.
  `# Read-only: count pages for this alert`

### Rollback

1. If: A confirmed incident is reported late because of the longer hold time. Return the alert to its present hold time.

   ```text
   # Proposal for review. Not executed.
   # Alert on http_request_duration_p99_ms
   - for: 5m
   ```

### Approvals needed

- Owner of the parcel-tracking-api alerts

## How the failure unfolded

| # | Role | Component | What happened | Evidence |
|---|---|---|---|---|
| 1 | observation | parcel-tracking-api | http_request_duration_p99_ms moved from 140 to 680 and later recovered. | EV-001 |

### Timeline (UTC)

| Time | Source | Event | Evidence |
|---|---|---|---|
| 2026-12-16T06:01:00Z | metrics:parcel-tracking-api | http_request_duration_p99_ms moved from 140 to 680 (threshold 500) and later recovered. | EV-001 |

## Other explanations considered

| Explanation | Result | Reason | Evidence |
|---|---|---|---|
| An infrastructure configuration drift or resource-limit change destabilized 'parcel-tracking-api'. | refuted | The alert recovered without errors, so there is no failure to explain. | EV-001, EV-002 |

## Language model review

gemini-3.5-flash-lite: agrees with the evidence-based class. Its statement was not accepted.

> A scheduled daily synthetic cache warmup on 'parcel-tracking-api' caused a brief 75-second transient p99 latency spike to 680ms with zero errors, which self-resolved back to baseline (EV-001, EV-002, EV-003).

- Named items that do not occur in the cited evidence: self-resolved.

## Evidence

8 of 8 citations point to retrieved evidence. 1 of 1 quotations were found word for word in the evidence they cite.

| Claim | Quotation | Evidence | Found |
|---|---|---|---|
| http_request_duration_p99_ms left its normal range | “http_request_duration_p99_ms” | EV-001 | yes |

| Id | Source | Type | SHA-256 | Masked | Summary |
|---|---|---|---|---|---|
| EV-001 | cloud_monitoring_sandbox | metric_timeseries | fdd7bf8d380a | 0 | Analyzed 2 metric series (0 sustained breach, 1 recovered/transient). |
| EV-002 | cloud_logging_sandbox | service_logs | ce360f87e31d | 0 | Retrieved 3 of 3 log entries (0 ERROR/FATAL, 0 WARN) from api_gateway.jsonl. |
| EV-003 | incident_knowledge_base_sandbox | historical_incidents | 1dc561450c6c | 0 | Retrieved 1 relevant historical incident record(s). |

## Safety record

- Read-only access was enforced. Blocked attempts to write: 0.
- Secrets and personal data masked: 0.
- Embedded instructions neutralised: 0.

## How to reproduce

- gemini / gemini-3.5-flash-lite (gemini-3.5-flash-lite), 6 calls, 12340 input and 4395 output tokens (provider reported).
- Sent to the model: maxOutputTokens 16000, seed 42, thinkingConfig {'thinkingLevel': 'medium'}. Configuration 6f03cc1d484c.
- Read-only tool calls: 3.
- Knowledge catalogue 2.0.0 (346f5b0d0dfa).

## Decision

Choose APPROVE, REJECT or SEND_BACK. The decision is recorded against the digest above. It does not carry out any change.

```bash
python -m src.main --review "submission/incidents_gemini/INC-2026-0404_run-1c3d55d8/approval_package.json" --decision APPROVE --reviewer "<your name>" --comments "<what you checked>"
```
