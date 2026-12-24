# Self-Healing Platform: incident investigator (Level 1)

## What it does

It takes one abnormal signal from a data platform (a failed job or a wrong number).
It gathers runs, changes, logs and lineage upstream of that signal, and masks the secrets it recognises as it reads them.
Code rules decide what caused it and how sure they are, re-running the job's SQL on sample data where it can.
It says what it could not check and what an engineer should look at.
It writes a report to approve or reject. It reads only and never applies a fix.

Most parts of this design exist in prior work. Our focus is on showing what the agent could not check and
measuring how it behaves when evidence is hidden.

## Setup

Needs Python 3.11. Run these in this folder:

```
python -m pip install -r requirements.txt
ollama pull llama3.1:8b
```

[Ollama](https://ollama.com) is optional. Without it the agent writes a template summary.

## Run

```
python run.py incidents/sql_bug
```

| Option | Effect |
|---|---|
| `--no-model` | template summary; same verdict and confidence |
| `--hide logs\|runs\|changes\|lineage` | withhold one evidence source |
| `--checks off` | baseline: the model decides alone, written to `out/<incident>.baseline.json` |

Incidents: `sql_bug`, `schema_change`, `unknown`, `false_alarm`. Rebuild them with `python tests/make_incidents.py`.

```
python tests/test_core.py
python tests/score.py
```

`score.py` calls the model 20 times for the baseline, which took us minutes, not seconds.
Add `--no-baseline` to score the agent alone.

## Reading the output

Open `out/<incident>.html`. Examples from our runs are in [examples/](examples/).

| Field | Meaning |
|---|---|
| `verdict` | `root_cause_found`, `insufficient_evidence` or `false_alarm` |
| `confidence` | `high`, `medium` or `insufficient`, set by code |
| `first_component` | where the fault appears to start; a guess when the verdict is insufficient |
| `cause_chain` | each claim with the ids of the records behind it |
| `ruled_out` | changes set aside, with the reason |
| `what_would_change_the_answer` | evidence the answer depends on |
| `what_we_could_not_see` | gaps that could change the answer, with a read-only query to run |
| `proposed_change` | always `not_applied` |

`traces/<incident>.jsonl` has one line per step.

## Score

From `python tests/score.py`: each incident with nothing hidden, then with each source hidden.
`correct_abstain` means "insufficient evidence", naming the hidden source.

| incident | hidden | agent | baseline (`--checks off`) |
|---|---|---|---|
| sql_bug | nothing | correct | correct |
| sql_bug | logs | correct | correct |
| sql_bug | runs | correct_abstain | correct |
| sql_bug | changes | correct_abstain | confident_wrong |
| sql_bug | lineage | correct_abstain | correct |
| schema_change | nothing | correct | correct |
| schema_change | logs | correct | correct |
| schema_change | runs | correct | correct |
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
| correct | 10 | 8 |
| correct_abstain | 10 | 0 |
| unexplained_abstain | 0 | 0 |
| confident_wrong | 0 | 12 |
| claims without evidence | 0 | 0 |
| leaked forbidden strings | 0 | 0 |

How to read this honestly:

- **"Claims without evidence" checks the ids only.** It counts claims that cite no record or an unknown one, not
  whether the record supports the claim.
- **The agent's rules were built against these four incidents.** Its row shows that the rules behave as
  designed, not that they work on incidents they have not seen.
- **`correct_abstain` is easy for the agent.** It always lists a hidden source as missing.
- **The agent loses answers.** With runs hidden it cannot confirm the SQL bug, and it can no longer tell that
  the false alarm is a false alarm.
- **The baseline answered `root_cause_found` with `high` confidence in all 20 runs.** It never abstained.
- **A commit and its deploy count as the same cause.** The baseline named the deploy for `sql_bug`.
- **We changed the baseline prompt once.** With our earlier prompt the model copied its placeholder text into
  answers, which was our fault. The table shows the second prompt.

## Limits

- Synthetic incidents made by us.
- Only SQL and schema-change causes are demonstrated by the included incidents. The other failure classes rely on
  error patterns. Permission, rate limit, timeout, unavailable and resource errors can be reported from the errors
  alone; data contract, transformation, data quality and application code errors need a change record as well.
- When several upstream jobs ran, one whose number happens to equal the alert value is taken as the run that raised
  it, and the real change can be missed.
- Small data: under 1,000 rows per table.
- Replay is an approximate check on sample data in DuckDB. It does not prove behaviour in production.
- Not tested on a real platform.
- The model's summary can state wrong details. The verdict, confidence and claims come from code.
- Masking works by pattern. It covers common ways of writing a secret, not every possible one.
- A real failure can be reported as a false alarm when earlier runs on the same day had the same wrong value.
- A reverted change is confirmed when the alerted number is back in range. The rest of the output is not checked.
- Two unrelated errors of the same kind on one component can be reported as a root cause, with medium confidence.

The other known ways it can go wrong are listed under "Failure cases" in [DESIGN.md](DESIGN.md).

More: [DESIGN.md](DESIGN.md), [USAGE.md](USAGE.md), [SPEC.md](SPEC.md).
