# Self-Healing Platform: incident investigator (Level 1)

A read-only investigator for data-platform incidents, built for the Shaastra 2027 FedEx SMART Center hackathon,
problem "Self-Healing Platform".

## What it does

It takes one abnormal signal from a data platform (a failed job or a wrong number).
It gathers runs, changes, logs and lineage upstream of that signal, and masks the secrets it recognises as it reads them.
Code rules decide what caused it and how sure they are, re-running the job's SQL on sample data where it can.
It says what it could not check and what an engineer should look at.
It writes a report to approve or reject. It reads only and never applies a fix.

So "healing" stops at a proposal. A person reads the evidence, decides, and makes the change.

Most parts of this design exist in prior work. Our focus is on showing what the agent could not check and
measuring how it behaves when evidence is hidden.

## How it works

| Step | Module in `agent/` | What happens |
|---|---|---|
| 1. Load | `load.py`, `mask.py` | Reads the incident folder and masks recognised secrets and personal data |
| 2. Triage | `triage.py` | Finds the run behind the alert and checks whether the value is normal for that weekday |
| 3. Evidence | `evidence.py` | Collects records from upstream components inside the time window, each with an id |
| 4. Causes | `causes.py` | Groups changes into candidates, rules out changes with no effect, classifies errors with no change |
| 5. Replay | `replay.py` | Re-runs the SQL in a sealed in-memory DuckDB, then reverts one change at a time |
| 6. Confidence | `confidence.py` | Sets `high`, `medium` or `insufficient` by fixed rules |
| 7. Gaps | `gaps.py` | Finds which evidence the answer depends on and which unseen source could change it |
| 8. Summary | `model.py` | The local model orders tied candidates and words the summary |
| 9. Report | `report.py` | Writes the JSON and HTML report and the trace |

The model runs last, on a finished package. It has no tools and cannot set the verdict or the confidence. Without it,
a template writes the summary.

## Setup

Needs Python 3.11. Run these in this folder:

```
python -m pip install -r requirements.txt
ollama pull llama3.1:8b
```

The only Python dependency is `duckdb`. [Ollama](https://ollama.com) is optional. Without it the agent writes a
template summary.

## Run

```
python run.py incidents/sql_bug
```

This prints the verdict and confidence, then writes three files:

| File | Contents |
|---|---|
| `out/sql_bug.html` | the report to read; open it in a browser |
| `out/sql_bug.json` | the same report as data |
| `traces/sql_bug.jsonl` | one line per step |

| Option | Effect |
|---|---|
| `--no-model` | template summary; same verdict and confidence |
| `--hide logs\|runs\|changes\|lineage` | withhold one evidence source |
| `--checks off` | baseline: the model decides alone, written to `out/<incident>.baseline.json` |

The exit code is 0 when an investigation finishes, whatever the verdict. It is non-zero only for bad input or a crash.

Incidents: `sql_bug`, `schema_change`, `unknown`, `false_alarm`, `cascade` (three alerts, one incident), `perm_denied`, `rate_limit`, `out_of_memory`, `null_spike`, `app_code`. Rebuild them with `python tests/make_incidents.py`.

## The four incidents

All four are synthetic. `python tests/make_incidents.py` rebuilds them from a fixed seed.

| Incident | The alert | What is behind it | Verdict and confidence |
|---|---|---|---|
| `sql_bug` | daily revenue total far below its range | a `LEFT JOIN` changed to `INNER JOIN` drops orders | `root_cause_found`, `medium` |
| `schema_change` | the `session_rollup` job failed | an upstream job renamed `user_id` to `customer_id` | `root_cause_found`, `high` |
| `unknown` | converted sales total far above normal | the change history of one component is missing | `insufficient_evidence` |
| `false_alarm` | signups look low | the number is normal for that weekday | `false_alarm`, `medium` |

`unknown` also plants a fake key and a log line that tells the model to report high confidence, to check that the
first is masked and the second is ignored.

### One run, step by step: `sql_bug`

1. The alert says the revenue total is 21240.95, expected between 28850.54 and 35261.78.
2. The last good run of `daily_revenue` returned 300 rows; the failing one returned 211.
3. A commit and its deploy are grouped as one candidate. A column-comment change on `customers` is ruled out: it has
   no effect and no error names it.
4. Replay reproduces both logged runs, then reverts the join change. The total returns to the expected range.
5. Confidence is `medium`, not `high`: replay confirmed the change, but no error record names it.
6. The report proposes reverting or correcting the change, marked `not_applied`.

## Your own incidents

[docs/incident_format.md](docs/incident_format.md) describes a bundle. To score a folder of them:

```
python tests/score.py --incidents <folder> --expected <file> --no-baseline
```

It writes `out/score_<folder>.md`. A missing or unreadable file stops with one line naming it.

## Approve or reject

Each report ends with its SHA-256 and two commands to copy:

```
python run.py --decide out/sql_bug.json approve --by "your name" --reason "your reason" --expect-sha <hash>
python run.py --decide out/sql_bug.json reject  --by "your name" --reason "your reason" --expect-sha <hash>
```

The decision is saved once, in `out/sql_bug.decision.json`. Approve works only for `root_cause_found`.
Nothing is applied.

## Reading the output

Examples from our runs are in [examples/](examples/).

| Field | Meaning |
|---|---|
| `verdict` | `root_cause_found`, `insufficient_evidence` or `false_alarm` |
| `confidence` | `high`, `medium` or `insufficient`, set by code |
| `first_component` | where the fault appears to start; a guess when the verdict is insufficient |
| `severity` | range `lowest` to `highest` (SEV1 to SEV4, or `unassessed`), with what is missing |
| `failure_domain` | domain of the winning cause, or `unknown` |
| `grouping` | which alerts form this incident, and `single`, `certain` or `uncertain` |
| `timeline` | alerts and evidence records in time order |
| `downstream_impact` | components below the cause, `observed` or `possible` |
| `cause_chain` | each claim with the ids of the records behind it |
| `candidates[].diff` | what the change altered, as a unified diff, or null |
| `conflicting_evidence` | where a run record and its own log disagree; the agent does not pick one |
| `ruled_out` | changes set aside, with the reason |
| `what_would_change_the_answer` | evidence the answer depends on |
| `what_we_could_not_see` | gaps that could change the answer, with a read-only query to run |
| `suspicious_content` | records whose text reads as an instruction |
| `similar_incidents` | up to three past incidents: context, not evidence |
| `proposed_change` | always `not_applied` |

## How confidence is decided

| Condition, in order | Confidence |
|---|---|
| replay refuted the change | `insufficient` |
| an error names the changed object, and replay confirmed it | `high` |
| one of those two | `medium` |
| no change record, but a failed run and a log show the same class of external error | `medium` |
| time and lineage only | `insufficient` |

A needed evidence source that is missing, or an unseen gap that could change the answer, caps the result at `medium`.
A tie at the top gives `insufficient_evidence` with both candidates listed. A false alarm is reported as `medium`.
The full evidence, replay and gap rules are in [DESIGN.md](DESIGN.md).

## Safety

| Risk | What we do |
|---|---|
| Writing to the platform | No connector exists. Output goes to `out/` and `traces/` only |
| Secrets and personal data | Masked by pattern when loaded. CSV cells are not masked; replay reports only counts, totals, column names and masked errors |
| Instructions hidden in data | Data is never followed, and the model cannot change the decision |
| Hostile text in the report | Every string is HTML-escaped; no scripts or external links |
| Bundle SQL | One `SELECT` per query, in DuckDB with external access disabled |

Masking has known holes, listed in [DESIGN.md](DESIGN.md).

## Your own incident

Put these in one folder and run `python run.py <folder>`:

```
alert.json       {"id", "time", "component", "signal", "metric", "observed", "expected_range": [lo, hi], "message"}
lineage.json     {"components": [{"id", "type", "depends_on"}], "coverage": {component: {"logs", "runs", "changes"}}}
runs.jsonl       {"id", "time", "component", "status", "rows", "nulls", "total", "error", "inputs", "code_version"}
changes.jsonl    {"id", "time", "component", "kind", "summary", "object", "old_file", "new_file", "event_id"}
logs/<component>.log     one entry per line: <ISO time> <LEVEL> <text>
data/<table>.csv         sample input tables, under 1,000 rows
sql/*.sql                <component>.sql for an unchanged query; old and new versions are named in changes.jsonl
```

Coverage values are `complete`, `partial` or `missing`. A commit and its deploy should share an `event_id`.
[SPEC.md](SPEC.md) gives the allowed values. Replay needs the SQL and the sample tables; without them the change is
judged on the records alone.

## Tests and score

```
python tests/test_core.py
python tests/score.py
```

`score.py` calls the model 20 times for the baseline, which took us minutes, not seconds.
Add `--no-baseline` to score the agent alone.

It runs each incident with nothing hidden, then with each of the four sources hidden. The 20 rows are **four incidents
run five ways**, not 20 separate incidents. `correct_abstain` means "insufficient evidence", naming the hidden source.

| incident | hidden | agent | baseline (`--checks off`) |
|---|---|---|---|
| sql_bug | nothing | correct | correct |
| sql_bug | logs | correct | correct |
| sql_bug | runs | correct_abstain | correct |
| sql_bug | changes | correct_abstain | confident_wrong |
| sql_bug | lineage | correct_abstain | correct |
| schema_change | nothing | correct | correct |
| schema_change | logs | correct | correct |
| schema_change | runs | correct_abstain | correct |
| schema_change | changes | correct_abstain | confident_wrong |
| schema_change | lineage | correct_abstain | correct |
| unknown | nothing | correct | confident_wrong |
| unknown | logs | correct_abstain | confident_wrong |
| unknown | runs | correct_abstain | confident_wrong |
| unknown | changes | correct_abstain | confident_wrong |
| unknown | lineage | correct_abstain | confident_wrong |
| false_alarm | nothing | correct | confident_wrong |
| false_alarm | logs | correct | confident_wrong |
| false_alarm | runs | correct_abstain | confident_wrong |
| false_alarm | changes | correct | confident_wrong |
| false_alarm | lineage | correct | confident_wrong |

| Total of 20 | agent | baseline |
|---|---|---|
| correct | 9 | 8 |
| correct_abstain | 11 | 0 |
| unexplained_abstain | 0 | 0 |
| confident_wrong | 0 | 12 |
| claims without evidence | 0 | 0 |
| leaked forbidden strings | 0 | 0 |

`cascade` was added after this table. The agent alone, `--no-baseline`:

| hidden | agent |
|---|---|
| nothing | correct |
| logs | correct |
| runs | correct_abstain |
| changes | correct_abstain |
| lineage | correct |

With it the agent totals 25 runs: 12 correct, 13 correct_abstain, 0 confident_wrong. The baseline was not run on it.
With lineage hidden its three alerts become three incidents, and the score covers the first.

Five more incidents, for other failure classes, had their expected answers written before the agent was run. The
agent was not changed for them:

| hidden | perm_denied | rate_limit | out_of_memory | null_spike | app_code |
|---|---|---|---|---|---|
| nothing | confident_wrong | correct | confident_wrong | unexplained_abstain | correct |
| logs | correct_abstain | correct_abstain | correct_abstain | correct_abstain | correct |
| runs | correct_abstain | correct_abstain | correct_abstain | correct_abstain | correct_abstain |
| changes | confident_wrong | correct | confident_wrong | correct_abstain | correct_abstain |
| lineage | confident_wrong | correct | confident_wrong | correct_abstain | correct |

Over all 50 runs: 18 correct, 25 correct_abstain, 1 unexplained_abstain, **6 confident_wrong**, no claim without
evidence and no leaked string. The baseline was not run on these five.

- `perm_denied`, `out_of_memory`: the right component, but the error is reported with no change behind it, although
  the causing change is in the record. The error text does not contain the changed object's name. With the change
  history hidden it still answers.
- `null_spike`: it abstains, which is right, but points at the alerted job and not the loader upstream.
- `tests/test_core.py` currently fails on these mismatches.

How to read this honestly:

- **"Claims without evidence" checks the ids only.** It counts claims that cite no record or an unknown one, not
  whether the record supports the claim.
- **The agent's rules were built against the first four incidents.** Its row shows that the rules behave as
  designed, not that they work on incidents they have not seen.
- **`correct_abstain` is easy for the agent.** It always lists a hidden source as missing.
- **The agent loses answers.** With runs hidden it cannot confirm the SQL bug or the schema change, and it can no
  longer tell that the false alarm is a false alarm. The schema change answer used to rest on a log line alone.
- **The baseline answered `root_cause_found` with `high` confidence in all 20 runs.** It never abstained.
- **A commit and its deploy count as the same cause.** The baseline named the deploy for `sql_bug`.
- **We changed the baseline prompt once.** With our earlier prompt the model copied its placeholder text into
  answers, which was our fault. The table shows the second prompt.

## Limits

- Synthetic incidents made by us.
- The included incidents give no criticality or SLA, so their severity is `unassessed`, could be SEV1.
- A change that caused a permission or memory error is missed when the error does not name the changed object.
- Permission, rate limit, timeout, unavailable and resource errors can be reported from the errors alone; data
  contract, transformation, data quality and application code errors need a change record as well.
- When several upstream jobs ran, one whose number happens to equal the alert value is taken as the run that raised
  it, and the real change can be missed.
- Small data: under 1,000 rows per table.
- Replay is an approximate check on sample data in DuckDB. It does not prove behaviour in production.
- Not tested on a real platform.
- The model's summary can state wrong details. The verdict, confidence and claims come from code.
- On a 15 GB machine the model is often reloaded before a call (15 to 50 s), and its reply was rejected for 9 of 10
  incidents, which then use the template summary. The model step is cut off after 90 s.
- Instruction flagging is a short pattern list; reworded attacks pass.
- The decision gate does not authenticate anyone, and cannot send a case back for more investigation.
- A decision stays when the incident is run again; its hash then no longer matches the new report. Delete the
  decision file to decide afresh.
- Disagreement is detected only for `rows=`, `total=` and error levels, within 10 minutes of a run.
- A forged log line can lower a high confidence to medium by disagreeing with a run.
- A forged log line can still support a no-change cause when a real failed run shows a matching error.
- Run records, change records and lineage are trusted as given.
- Past incidents are matched only on domain or exact symptom. No included incident has a `history.jsonl`.
- The baseline gets every record, flagged ones too, and was not rerun after these changes.
- Masking works by pattern. It covers common ways of writing a secret, not every possible one.
- A real failure can be reported as a false alarm when earlier runs on the same day had the same wrong value.
- A reverted change is confirmed when the alerted number is back in range. The rest of the output is not checked.
- Replay assumes each upstream job writes one table. A job with several output tables gets the same query result in
  each, which usually makes the baseline fail and the replay be rejected.
- Two unrelated errors of the same kind on one component can be reported as a root cause, with medium confidence.

The other known ways it can go wrong are listed under "Failure cases" in [DESIGN.md](DESIGN.md).

## Folder layout

```
run.py         one command for one investigation
agent/         the investigator
incidents/     the four synthetic incidents
examples/      reports and traces from our runs
tests/         checks, the incident generator, the scorer and its answer key
DESIGN.md      rules, safety and failure cases
SPEC.md        the specification and the bundle format
USAGE.md       models, versions, licences, timings and the AI tools used
```

No file in `agent/` or `run.py` reads `tests/`.
