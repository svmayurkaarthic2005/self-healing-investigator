# Design

Level 2 of the Shaastra 2027 FedEx SMART Center hackathon, problem "Self-Healing Platform". Its parts exist in prior
work (lineage tools, data tests, counterfactual replay, model-based root cause assistants); our focus is on showing
what the agent could not check. The code was written with an AI coding tool (see [USAGE.md](USAGE.md)).

## 1. Problem

A data platform raises an abnormal signal, such as a failed job or a wrong metric. An engineer has to learn what
happened, where it started, why, what should change and how sure anyone can be. The investigator reads an incident
folder, packages that answer and stops for a person to decide. A confident wrong answer costs more than "I do not
know, and here is what to check".

## 2. Architecture

```
incident folder -> load + mask -> group alerts -> triage (false alarm?)
                                                        |
        evidence (upstream, time window) -> causes (changes, playbooks) -> replay (SQL, sealed DuckDB)
                                                        |
              confidence rules -> verdict -> gaps -> severity, impact, proposed change -> package
                                                        |
                  local model: orders ties, words the summary   (cannot change the decision)
                                                        |
              out/<incident>.json and .html, traces/<incident>.jsonl -> human gate: approve, reject, investigate
```

Python 3.11, its standard library and DuckDB. The model is `llama3.1:8b` on the local Ollama (Groq only if asked for), and is optional. An
optional React page, served on `127.0.0.1` by `web.py`, only runs the `run.py` commands.

## 3. Investigation steps

1. **Load, mask, group.** Records get ids; secrets and personal data are masked by pattern; instructions in text are
   flagged and cut. Alerts within 2 hours and connected in lineage are one incident.
2. **Triage.** A value inside its expected range, or inside the spread of at least two earlier same-weekday runs, is
   a false alarm.
3. **Admit evidence.** Only upstream of the alert, after the last good run and no later than the failure (log lines:
   the alert). The last good run is never the latest one, nor one showing the wrong value.
4. **Find candidates.** Changes sharing an `event_id` are one; a change with no behavioural effect is ruled out;
   errors no change explains become candidates from the playbooks.
5. **Replay** a candidate's SQL change, then **rank and decide** by the rules below. Every claim cites record ids.
6. **Find the gaps.** Remove each event and re-run; try each unseen source as found, not found and unavailable.
7. **Package** severity, downstream impact, timeline and a proposed change marked not applied. The model or a template
   words the summary, and the pipeline waits at the human gate.

## 4. Confidence rules

| Condition, in order | Confidence |
|---|---|
| replay refuted the change | insufficient |
| the failed run's error names the changed object, or shares two or more words with the change, and replay confirmed | high |
| one of those three: named, two shared words, replay confirmed | medium |
| no change explains it, but the failed run and a log show the same class of external error | medium |
| anything else (time and lineage only, or one shared word) | insufficient |

- A missing source, a run and log that disagree, or a listed unseen gap caps the result at medium.
- A tie at the top, or a best candidate at insufficient, gives `insufficient_evidence` with what is missing.
- A change sharing exactly one word with the error is not blamed, and the report never says there is no change record.
- An errors-only cause stays insufficient when the change history is missing; when lineage is missing and another
  component changed since the last good run; when a configuration change just before the failures names the limit
  or access setting; when a `permission` change on it or on what it reads precedes an access error; or when a change was set aside only
  because its message calls it a comment or a reorder.
- An outage starts where it was logged, if the run error names it. A false alarm is reported as medium. Severity and failure domain are also rules: see [SPEC.md](SPEC.md) section 16.

**Replay** loads the CSVs into an in-memory DuckDB, then turns external access off and locks it. Old SQL must
reproduce the last good run and new SQL the failing run (rows and nulls exact, total within 0.001 percent, failures by
category and column), or the replay is rejected. A revert is `confirmed` when the alerted value is back in range and
the output differs from the failing one.

## 5. Failure classes

A class is one row in `agent/playbooks.json`; no Python change is needed. **Generic fallback:** errors matching no row
are classed `generic`. With no change to blame, that says where it failed but not why, so the verdict is insufficient
evidence and the report quotes the error.

```json
{"class": "expired_certificate", "standalone": true, "pattern": "certificate (has )?expired",
 "check": "the certificate's expiry date", "external_type": "escalate", "limit": "memory|disk"}
```

| Field | Meaning |
|---|---|
| `class`, `pattern` | the name, also the failure domain; a regular expression matched against ERROR and WARN lines and failed runs |
| `standalone` | true: matching errors can be a cause with no change record |
| `check`, `external_type` | optional: what to inspect, and `wait` or `escalate` for the proposal |
| `limit` | optional: words naming the setting behind these errors; a config change naming one blocks an errors-only answer |

To add one, follow [docs/ADDING_A_CLASS.md](docs/ADDING_A_CLASS.md). The first match wins; keep the `default` row.

## 6. Tools

Reading the files of one incident folder, one SELECT on its sample data in a sealed DuckDB, reverting one SQL change
there, and one prompt (with one retry) to the local model. No connector, no shell, no write outside `out/` and
`traces/`, and the model has no tools. Commands: `run.py`, `run_all`, `tests/score.py`, `tests/test_core.py`.

## 7. Guardrails

| Risk | Measure |
|---|---|
| Changing the platform | No connector exists; a proposal is text marked not applied |
| Secrets and personal data | Text is masked at load by pattern, before anything else sees it (CSV cells: section 10) |
| Instructions hidden in data | Flagged by a pattern list, cut out and not sent to the model |
| The model changing the answer | It runs last; it may only reorder equal candidates and word the summary |
| Hostile SQL or page text | Sealed DuckDB, one SELECT, 512 MB, 30 s; every string HTML-escaped |
| Data leaving the machine | An investigation calls only `localhost`, proxies off; `run_all` setup downloads DuckDB |

## 8. Human gate

`run.py --decide` records `approve`, `reject` or `investigate`, with a name and a reason, bound to the report's
SHA-256. It is refused if the report or inputs changed, a decision exists, or approval is asked for anything but
`root_cause_found`. `investigate` allows three rounds, then names whom to escalate to. Nothing is applied. The name is
whatever was typed: **there is no authentication**. `--verify` checks a later export.

## 9. Results on incidents the rules were not built on

All figures are runs: each incident with nothing hidden and with each of four sources hidden.

| Set, at its first run | Runs | Confidently wrong |
|---|---|---|
| five incidents added after the first rules | 25 | 6 |
| six incidents added after Phase 2 to 8, answers recorded first | 30 | 2 |
| four incidents another AI model wrote from the format document only | 20 | 1 |

The first two sets changed the rules, so their 0 of 80 shows only that the rules do what was intended. Fully right with
nothing hidden, for sets AI models wrote: 1 of 4, 0 of 6 (one run confidently wrong), then with rules frozen first 2, 1
and 4 of 6 (the last by Gemini; 0 of 90 runs confidently wrong). No person outside the team has written a set.

## 10. Known limits

**Linking a change to an error is word matching.**
- Direction is read only for raised limits and for grants. Other changes that cannot be the cause can be blamed.
- A change worded differently from its error is missed. Only permissions and listed settings are held back, so
  another can read as a fault with no change, at medium: confidently wrong.
- A commit summary saying "comment" or "reorder" rules out a change when the bundle has no old and new files.
- Two unrelated errors of the same class on one component can reach medium.

**Text in the data can be forged.**
- Forged text sharing words in both a commit message and the run's error changed the answer on 4 of the first ten
  incidents: three became `insufficient_evidence`, one blamed a wrong change.
- One forged log line matching a real failed run lifts a no-change cause to medium. Run records, change records and
  lineage are trusted as given, so a forged one can name the account a grant goes to; a log line cannot.
- The injection list is a pattern list. A reworded instruction passes it.

**Replay does not prove a revert is safe.** It runs small sample data in DuckDB, not production. Only the alerted
number has to return to range; lost rows or new nulls are shown to the reviewer but do not change the verdict. Only
SQL is replayed: configuration, permission, infrastructure and code fixes are never tried, and the report then says
"Not tested". It runs the masked SQL, so
a query depending on a masked value is usually rejected, and a timed-out revert is not run.

**Personal data in sample rows** is hidden by column name and by shape. All text is hidden, as are birth and
identity columns, numbers of nine digits or more outside count and total columns, and dates over 10 years before the
run. A recent date of birth or a short identity number under another column name still shows, as do amounts such as
salaries. A column named like a count or total shows whatever number it holds.

**Other.**
- Masking is a pattern list: a secret with no known prefix or field name gets through.
- "Last good run", weekday false alarms and "the symptom predates the change" are heuristics with no noise tolerance.
- The model's prose can be wrong: the checks catch unknown numbers and names, not false statements.
- **The incidents are made up**, by us, with tables under 1,000 rows. Nothing was tested on a real platform.
- **Cut or not built:** live connectors (it reads a folder), applying or rolling back a change, replay of non-SQL
  fixes, a latency incident, `data_correction` proposals, and sign-in for the gate.
