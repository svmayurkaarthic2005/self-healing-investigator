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

## Evidence rules

- Every record has an id. A claim without a retrieved id raises an error.
- A record is admissible only from the alert component or something it depends on, after that component's last
  good run, and no later than the failure (log lines: no later than the alert).
- The last good run is never the component's latest run, nor a run with a wrong value where the signal appears.
- Change records sharing an `event_id` are one candidate. A log line with the same component and time as a
  change counts as its echo.
- A change is ruled out if it has no behavioural effect and no error record names its object. When old and new
  files exist, they decide this, not the commit summary.
- Only failed runs and ERROR/WARN lines can name a changed object. Errors with no change record become
  playbook candidates (permission, rate limit, timeout, unavailable, resource exhaustion, or generic).

## Confidence rules

| Condition, in order | Confidence |
|---|---|
| replay refuted | insufficient |
| an error names the changed object, and replay confirmed | high |
| one of the two | medium |
| no change record, but a failed run and a log show the same external error | medium |
| time and lineage only | insufficient |

A `missing` source that the claim needs caps the result at medium, and so does any listed unseen gap. A tie at
the top gives `insufficient_evidence` with both candidates listed. A false alarm is reported as medium.

A failure with no change record (a `403` seen in both the failed run and a log) reaches `medium`, never `high`,
because no object changed and there is nothing to replay. With only one of the two it stays `insufficient`.

## Replay protocol

1. Load the bundle CSVs into an in-memory DuckDB, then disable external access and lock the configuration.
2. Accept one SELECT per query.
3. Good baseline: old SQL against the logged last good run. Bad baseline: new SQL against the logged failing run.
   Rows and null counts exact, total within 0.001 percent, failures by error category and column.
4. A baseline that does not match gives `replay_rejected`. A rejected replay is never evidence.
5. Revert one candidate at a time. It is `confirmed` if the result succeeds, lands inside `expected_range` and
   differs from the bad baseline; otherwise `refuted`. A candidate with no SQL is `not_run`.

Replay is an approximate check on sample data in DuckDB. It does not prove behaviour in production.

## Gap analysis

**What would change the answer.** All records of one event are removed together and the rules re-run. Removals
that change confidence or the top candidate are listed.

**What we could not see.** Each upstream source with incomplete coverage is tried as found, not found and still
unavailable. It is listed only if the three differ, with a read-only query for the engineer to run.
"Unavailable" never counts as "nothing happened". "Found" is a best case: a found change is assumed to pass
replay. Simulated records are marked `simulated: true` and never appear in the evidence.

## Safety

| Risk | Measure |
|---|---|
| Writing to the platform | No connector exists; output goes to `out/` and `traces/` only |
| Secrets and personal data | Masked in `load.py`, by pattern, before anything else sees the text |
| Instructions hidden in data | Data is never executed as instructions; the model cannot change the decision |
| Hostile SQL | Sealed DuckDB, single SELECT, memory cap |
| Hostile names in a pasted query | Characters outside letters, digits, `_ . -` are replaced |
| Hostile text in the page | Every string HTML-escaped; no scripts or external links |
| Data leaving the machine | Model requests go to localhost with proxies disabled |

Known holes: masking is a pattern list, so a bare secret with no known prefix, `name=` or `name:` gets through. CSV cells
are loaded unmasked for replay, and only counts, totals, column names and masked errors leave it. Replay has no
run-time limit.

## Failure cases

- **The model's prose can be wrong.** Checks catch unknown numbers and names, not false statements. In our runs
  one summary claimed a job wrote to a table that no longer existed, which was false and passed.
- **The model often fails the format.** It then falls back to the template.
- **Forged error lines count as evidence.** An injected ERROR line naming a changed object would raise that
  change to medium.
- **Last good run is a heuristic.** An upstream job that succeeded with bad output for several days moves the
  window past the change that broke it.
- **Weekday false alarms use the minimum and maximum of past runs.** Noisy data needs a tolerance band.
- **Echo matching uses equal timestamps.** Real log lines and change records rarely match to the second.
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
