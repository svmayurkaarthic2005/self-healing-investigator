# Design

Level 1 of the Shaastra 2027 FedEx SMART Center hackathon, problem "Self-Healing Platform".

Most parts of this design exist in prior work. Our focus is on showing what the agent could not check and
measuring how it behaves when evidence is hidden.

## Problem

A data platform raises one abnormal signal: a failed job, a wrong metric, a schema error. An engineer has to
learn what happened, where it started, why, what should change and how sure anyone can be. The investigator
collects evidence and packages that answer for approval or rejection. It reads only, and never applies a fix.
A confident wrong answer costs more than "I do not know, and here is what to check".

## Architecture

```mermaid
flowchart TD
    B[Incident bundle] --> L[load + mask]
    L --> T[triage: false alarm?]
    L --> E[evidence: upstream, time window]
    E --> C[causes: change groups and playbooks]
    C --> R[replay: SQL in sealed DuckDB]
    R --> F[confidence rules]
    F --> V[verdict]
    V --> G[gaps: removals and unseen sources]
    T --> P[package]
    G --> P
    P --> M[local model: order ties, word summary]
    M --> O[out: JSON and HTML]
    M --> X[traces]
```

Code decides verdict and confidence. The model (`llama3.1:8b` through Ollama) runs last, on a finished package.
It has no tools. It may reorder candidates of equal confidence and word the summary.
It may cite only the alert and the winner's evidence, and sees at most 40 lines of the winner's diff as untrusted data.
The report shows that diff, and labels commit summaries as the author's description.

## Evidence rules

- Every record has an id. A claim without a retrieved id raises an error.
- A record is admissible only from the alert component or something it depends on, after that component's last
  good run, and no later than the failure (log lines: no later than the alert).
- The last good run is never the component's latest run, nor a run with a wrong value where the signal appears.
- Change records sharing an `event_id` are one candidate. A log line with the same component and time as a
  change counts as its echo.
- A change is ruled out if it has no behavioural effect and no error record names its object. When old and new
  files exist, they decide this, not the commit summary. Text inside quotes is compared exactly, and where block
  comments nest only identical files count as the same code. Without both files the summary decides: one that says
  comment or reorder counts as no effect.
- Failed runs and ERROR, WARN, CRITICAL or FATAL lines can name a changed object, and only from the changed
  component or one that depends on it; only the run's own error raises confidence. Errors with no change record
  become playbook candidates, from the classes in `agent/playbooks.json`.

## Confidence rules

| Condition, in order | Confidence |
|---|---|
| replay refuted | insufficient |
| a failed run's error names the changed object, and replay confirmed | high |
| one of the two | medium |
| no change record, but a failed run and a log show the same class of external error | medium |
| time and lineage only | insufficient |

A `missing` source that the claim needs, or a run and log that disagree on a cited record, caps the result at medium, and so does any listed unseen gap. A tie at
the top gives `insufficient_evidence` with both candidates listed. A false alarm is reported as medium.

A failure with no change record (a `403` seen in both the failed run and a log) reaches `medium`, never `high`,
because no object changed and there is nothing to replay. With only one of the two it stays `insufficient`.

A timeout or resource error also stays `insufficient` when a configuration change to the same component, made just
before the failures began, names a limit (time limit, memory, size) that nothing links to the error. The words are
listed per class in `agent/playbooks.json`, so a limit changed under another name is still passed over.

## Replay protocol

1. Load the bundle CSVs into an in-memory DuckDB, then disable external access and lock the configuration.
2. Accept one SELECT per query.
3. Good baseline: old SQL against the logged last good run. Bad baseline: new SQL against the logged failing run.
   Rows and null counts exact, total within 0.001 percent, failures by error category and column.
4. A baseline that does not match gives `replay_rejected`. A rejected replay is never evidence.
5. Revert one candidate at a time. It is `confirmed` if the result succeeds, lands inside `expected_range` and
   differs from the bad baseline; otherwise `refuted`. A candidate with no SQL is `not_run`.

Replay runs the masked SQL. A query whose result depends on a masked value will usually fail to match its
baseline, and the replay is then rejected.

Replay is an approximate check on sample data in DuckDB. It does not prove behaviour in production.

## Severity and failure domain

Both are rules, not model output. The levels are in [SPEC.md](SPEC.md) section 16. Severity is a range: `lowest`
rests on the evidence, `highest` assumes the worst for every unknown, so missing data never reads as low severity.
The failure domain comes from the winning candidate through one table in `agent/severity.py`.

## Grouping, timeline and impact

Alerts close in time and connected in lineage form one incident, investigated from the most upstream alerted
component. A link that rests only on a shared ancestor with undeclared lineage is reported as uncertain. The package
also carries a timeline and the downstream components, split into observed and possible. Details are in
[SPEC.md](SPEC.md) section 17.

## Gap analysis

**What would change the answer.** All records of one event are removed together and the rules re-run. Removals
that change confidence or the top candidate are listed.

**What we could not see.** Each upstream source with incomplete coverage is tried as found, not found and still
unavailable. It is listed only if the three differ, with a read-only query for the engineer to run.
"Unavailable" never counts as "nothing happened". "Found" is a best case: a found change is assumed to pass
replay. Simulated records are marked `simulated: true` and never appear in the evidence.

## Model time

The model step has a 90-second budget for both attempts, after which the template is used. In our measurements most
of the variation came from Ollama reloading the model when memory was short, which the agent does not control.

## Human gate

The engineer records approve or reject with `run.py --decide`. The record holds the hash of the report that was
reviewed, is written once, and applies nothing. The name is whatever was typed: there is no authentication.

## Safety

| Risk | Measure |
|---|---|
| Writing to the platform | No connector exists; output goes to `out/` and `traces/` only |
| Secrets and personal data | Masked in `load.py`, by pattern, before anything else sees the text |
| Instructions hidden in data | Data is never executed as instructions; the model cannot change the decision |
| Text that gives orders | Flagged by a pattern list, shown to the engineer, not sent to the model; the rules cut the instruction out and read the rest |
| Hostile SQL | Sealed DuckDB, single SELECT, memory cap |
| Hostile names in a pasted query | Characters outside letters, digits, `_ . -` are replaced |
| Hostile text in the page | Every string HTML-escaped; no scripts or external links |
| Data leaving the machine | Model requests go to localhost with proxies disabled |

The instruction patterns are a short list. **A reworded attack will pass the flag.** What protects the decision then
is that code, not the model, decides it.

**What is masked.** Private key blocks, passwords inside URLs, bearer tokens, keys with a known prefix, email
addresses, phone numbers, and the value after a password, token, secret or API key name (`name=value`,
`name: value`, `"name": "value"`). In SQL code only a quoted value counts, because `a_key = b.a_key` is a join;
comments get every rule. A quoted value that does not close cleanly takes the rest of its line with it, so some
ordinary text can be hidden too.

**Known holes.** Masking is a pattern list. A bare secret with no known prefix or name gets through, and so does a
number or nested object under a secret-like field name. Unusual quoting split over lines can leave part of a value
visible. CSV cells are loaded unmasked for replay, and only counts, totals, column names and masked errors leave
it. A replay that runs longer than 30 s is interrupted.

## Failure cases

- **The model's prose can be wrong.** Checks catch unknown numbers and names, not false statements. In our runs
  one summary claimed a job wrote to a table that no longer existed, which was false and passed.
- **The model often fails the format.** It then falls back to the template.
- **Forged error lines still have some weight.** A forged line cannot raise a change's confidence, but next to a
  real failed run with a matching error it can raise a no-change candidate to medium. A forged run record is trusted.
- **Last good run is a heuristic.** An upstream job that succeeded with bad output for several days moves the
  window past the change that broke it.
- **Weekday false alarms use the minimum and maximum of past runs.** Noisy data needs a tolerance band. Earlier
  runs from the same day are included, so two broken runs that morning can turn a real failure into a false alarm.
- **Replay checks one number.** A revert is confirmed when the alerted metric is back in range and the output
  differs from the failing one. Lost rows or new nulls are not noticed unless the alert is about them.
- **A commit summary can rule out a change** when the bundle has no old and new files for it.
- **Runs need to record the alerted metric.** Without it no earlier run counts as good where the signal appears,
  and replay is skipped.
- **Echo matching uses equal timestamps.** Real log lines and change records rarely match to the second.
- **The run behind an alert is guessed.** It is the nearest upstream run that failed or shows the alerted value, so
  a healthy job with the same number can be picked and the real change left out of the evidence.
- **Two unrelated errors can look like one.** The failed run and the log line are matched by error class and
  component, not by the resource they name. A 403 from one service and a permission error from another, on the
  same job, still reach medium.
- **Replay covers SQL only.** Configuration, permission, infrastructure and application changes are `not_run`.

## Prior work and what is ours

| Prior work | What it covers |
|---|---|
| Lineage tools (OpenLineage, DataHub) | Dependency graphs between jobs and tables |
| Data tests and observability (dbt tests, Great Expectations, commercial monitors) | Detecting abnormal values |
| Delta debugging and counterfactual replay | Reverting one change and re-running to test a cause |
| Model-based root cause assistants, in research and in products | Reading incident data and proposing causes |

We use none of their code. Ours is the code in this repository: the admissibility and confidence rules as
written, the small replay harness, the two gap analyses, the synthetic incidents and the hidden-source scorer.
The code was written with an AI coding tool (see [USAGE.md](USAGE.md)). The libraries we depend on are Python
and DuckDB.
