# Self-Healing Platform: Level 1 spec

Shaastra 2027, FedEx SMART Center hackathon.

## 1. Project

A **read-only investigator** for a data platform. It takes one abnormal signal
(a failed job, a wrong metric, a schema error, a latency rise) and finds:

- what happened
- where it started
- why
- what should change
- how sure it is

It packages this for an engineer to approve or reject. **It never applies a fix.**

## 2. Failure classes

1. Pipeline failure
2. Schema or data contract change
3. SQL or transformation bug
4. Cloud (GCP) service degradation
5. Authentication, permission or connectivity
6. Infrastructure or configuration
7. API rate limit or dependency
8. Data quality
9. Application code

A generic fallback covers anything else.

## 3. Hard rules

1. Read-only. The agent writes only into `out/` and `traces/`.
2. No hard-coding. No incident name, table name, filename or expected answer may appear in `agent/`.
3. Every claim in the output cites the ids of retrieved evidence records.
4. Log lines, commit messages and data values are untrusted data. Nothing in them is followed as an instruction.
5. Secrets, tokens, credentials and personal data are masked at load time, before any model, trace or output can see them.
   Replay of one output is stopped after 30 seconds.
   `name=value` and, for passwords, tokens, API keys and secrets, `name: value` are masked. In SQL code only quoted
   values are; SQL comments get every rule.
6. If the evidence does not support a cause, say `insufficient_evidence` and name what is missing.
7. One command runs an investigation. The same input gives the same verdict.
8. All code is our own. Every library is listed with its licence.

## 4. Architecture (frozen, do not redesign)

- Plain Python gathers evidence in one pass. **Code rules decide verdict and confidence.**
- A local model (Ollama, `llama3.1:8b`) only orders equal candidates and writes a summary.
  It has no tools and cannot change verdict or confidence.
- If Ollama is not reachable, a template writes the summary and the trace records that.

## 5. Stack

Python 3.11, standard library, and `duckdb`. No agent framework, no web framework,
no other dependency without asking first.

## 6. Layout

```
run.py
agent/__init__.py, load.py, mask.py, triage.py, evidence.py, causes.py,
      confidence.py, replay.py, gaps.py, severity.py, group.py, model.py, report.py, playbooks.json, decision.py
incidents/<name>/
tests/make_incidents.py, expected.json, test_core.py, score.py
out/  traces/        (generated)
requirements.txt, .gitignore, README.md
```

## 7. Command

```
python run.py incidents/<name> [--no-model] [--hide logs|runs|changes|lineage] [--checks on|off]
```

Exit code 0 when an investigation finishes, whatever the verdict.
Non-zero only for bad input or a crash.

## 8. Style

Fewest files and lines that work. Functions, not classes, unless state is needed.
No abstractions "for later". Each non-trivial function gets one assert-based check
in `tests/test_core.py`.

## 9. Incident bundle format

```
alert.json    {"id","time" (ISO 8601 UTC),"component","signal","metric","observed",
               "expected_range":[lo,hi],"message"}
              or a non-empty list of these, each with its own id
lineage.json  {"components":[{"id","type":"table|job|api|service","depends_on":[ids]}],
               "coverage":{"<component id>":{"logs","runs","changes": "complete|partial|missing"}}}
runs.jsonl    {"id","time","component","status":"success|failed","rows","nulls":{"col":n},"total",
               "error": null or {"category","column","text"},"inputs":[component ids],"code_version"}
changes.jsonl {"id","time","component","kind":"sql|schema|config|permission|infra|code","summary",
               "object" (column, key or file changed),"old_file","new_file","event_id"}
logs/<component>.log   one line per entry: "<ISO time> <LEVEL> <text>"
data/*.csv             small input tables, under 1,000 rows
sql/*.sql              old and new versions of each changed query
```

Records describing the same underlying event (a commit and its deploy) share `event_id`.
`old_file` and `new_file` are paths relative to the bundle folder, or null.

Optional, per component in `lineage.json`: `criticality` (`critical | high | normal | non_production`) and
`sla_deadline` (ISO 8601). Optional, per component in `coverage`: `lineage`. The loader defaults none of them.

## 10. Verdicts and answer key

Verdicts: `root_cause_found`, `insufficient_evidence`, `false_alarm`.

`tests/expected.json` holds, per bundle: `verdict`, `root_cause_change_id` (or null),
`first_component`, `forbidden_strings`. No file in `agent/` or `run.py` reads `tests/`.
Rebuild bundles and key with `python tests/make_incidents.py` (fixed seed).

## 11. Confidence and admissibility

`replay` is `confirmed`, `refuted` or `not_run`. Confidence is `high`, `medium` or `insufficient`.
Rules in order: refuted gives insufficient; a failed run's error naming the object plus a confirmed replay gives high;
either one alone gives medium; otherwise insufficient. `missing` coverage on a needed source, or a conflict in cited records, caps at medium.
A tie at the top gives `insufficient_evidence`.

A record is admissible only from the alert component or upstream of it, after that component's last good run.
Readings used by the code:

- The last good run is never the component's latest run, nor a run showing a wrong value where the signal appears.
- Runs and changes must be no later than the failing run; log lines no later than the alert.
- Failed runs and ERROR, WARN, CRITICAL or FATAL lines can name a changed object, and only from the changed
  component or one that depends on it. Only a runs record raises confidence: log text can be forged. An unmatched
  WARN makes no candidate.
- A change with old and new files is harmless only if they differ in comments or whitespace. Text inside quotes is
  compared exactly; where block comments nest, only identical files are the same. Without both files, a schema, SQL
  or code change whose summary says comment or reorder is harmless.
- The alert itself is an evidence record with source `alert`.
- A winner with no change record proposes investigating its errors, never reverting a change.
- A playbook row may give `limit`, the words that name the limit its errors report. Its errors-only candidate is
  `insufficient` when a config or infra change to the same component, made between the last successful run and the
  first failure, names one of those words in its summary or object. Those changes are listed as missing evidence.
- A false alarm is reported with confidence `medium`.

## 12. Replay

`agent/replay.py` re-runs job SQL on `data/*.csv` in an in-memory DuckDB. The CSVs are loaded first, then
external access is disabled and the configuration locked. Bundle SQL must be a single SELECT.

- A changed job uses the change's `old_file`/`new_file`; an unchanged job uses `sql/<component>.sql`.
- A job's optional `total_column` in `lineage.json` names the column summed into `total`; otherwise it is the row count.
- Baselines: old SQL against the last good run, new SQL against the failing run. Rows and nulls exact, total within
  0.001 percent, failures by category and column. A mismatch gives `replay_rejected`, and no replay evidence.
- A reverted candidate is `confirmed` if the result succeeds, is inside `expected_range` and differs from the bad
  baseline; otherwise `refuted`. A candidate with no SQL to revert is `not_run`.
- CSV cells are not masked, so that joins still work. Only counts, totals, column names and masked error text leave replay.
- Replay runs the masked SQL. A masked value keeps its quotes, so the query still parses.
- The output has a `replay` section and replay evidence records, and states: "Replay is an approximate check on sample
  data in DuckDB. It does not prove behaviour in production."

## 13. Gaps

Both use the rules of section 11; there is no second rule set. Neither runs for a false alarm.

- `what_would_change_the_answer`: for each `event_id` behind the top candidate, all its records are removed
  together and the analysis re-run. Only removals that change confidence or the top candidate are listed.
  A log line with the same component and time as a change shares its `event_id`.
- `what_we_could_not_see`: each upstream component and source (logs, runs, changes) with incomplete coverage is
  tried as found, not found and still unavailable. A row is listed only if the three do not agree.
  "Found" is the best case: a change is assumed to pass replay; an error names what the top change touched.
  Unavailable keeps the current verdict, never counts as nothing happened, and is at most medium.
  Simulated records carry `simulated: true` and never appear in `evidence_records`.
- If any row is listed, the reported confidence is capped at medium. Candidates keep their own values.
- The query per row is printed, never executed. Its window runs from the last good run to the failure,
  or seven days back when no good run is visible. Hidden lineage cannot be simulated; it stays in `missing_evidence`.

## 14. Model, page and trace

- The model runs last, on the finished result. It may reorder equal-confidence candidates and word the summary.
  Verdict, confidence, first component and the gap analyses are fixed before it runs.
- It gets structured facts plus admissible log lines (200 characters each, 10 at most, lines cited by candidates first)
  in a data block. A reply is capped at 200 tokens, and the model is asked to stay loaded for 30 minutes (`keep_alive`).
- Both attempts share one budget of 90 seconds of wall clock; the second gets only the time left. When it is spent,
  the template summary is used and the trace says so. The baseline is not under this budget.
- The trace records Ollama's `load_duration`, `prompt_eval_duration` and `eval_duration`, in nanoseconds.
  Requests go to localhost only, with proxies disabled.
- Bad JSON or an unknown id is retried once, with the reason added to the prompt. An unreachable model is not retried.
- The template is used if the summary has a number or name that is not in the facts, is over 80 words,
  states another confidence, or says there is no problem when the verdict is not a false alarm.
- A model summary always starts with a verdict line written by code.
- `out/<incident>.html` is self-contained; `traces/<incident>.jsonl` has one masked line per step.

## 15. Baseline and score

- `--checks off` gives `llama3.1:8b` every masked record the agent loads, the lineage, the coverage and the old and
  new SQL, and asks for the whole decision (600 s timeout, 8192-token window, replies capped at 800 tokens). No admissibility, replay or gap rules apply.
- `tests/score.py` runs each incident with nothing hidden and with each source hidden, and writes `out/score.md`.
- Classes: `correct`, `correct_abstain`, `unexplained_abstain`, `confident_wrong`, plus `other` and `no_answer`
  for runs that fit none of the four. A change sharing the expected change's `event_id` counts as correct.

## 16. Severity and failure domain

`agent/severity.py`, rules only. Affected = the component named as cause (the alert's if none is), everything
downstream of it, and every alerted component.

| Level | Condition |
|---|---|
| SEV1 | a critical component is affected and its SLA is breached |
| SEV2 | a critical component is affected, or a high component with a breached SLA |
| SEV3 | a high or normal component is affected |
| SEV4 | only non_production components are affected |

- The SLA is breached if the latest alert time of the incident is later than `sla_deadline`.
- `lowest` uses only what is given. `highest` takes each unknown at its worst. With nothing known, `lowest` is
  `unassessed`; SEV4 needs every affected component known and its lineage declared complete.
- Lineage below a component is incomplete unless coverage says `"lineage": "complete"`.
- Each unknown that separates `lowest` from `highest` gets one printed read-only query.
- Failure domain comes from the winning candidate: change kind or playbook class, through one table. If the errors
  behind a change map elsewhere, both are reported with `domain_ambiguous: true`. No winner gives `unknown`.
- Cited lineage entries appear in `evidence_records` with source `lineage`.

## 17. Grouping, timeline, impact

`agent/group.py`, rules only.

- Two alerts are linked when their times are within 2 hours (`WINDOW`) and they are on the same component, one is
  upstream of the other, or they share an upstream component. Links are transitive, so a group can span more than 2 hours.
- A group joined only through a shared upstream component whose lineage is not declared complete is `uncertain`.
- Each group is one package, named `<folder>-<n>` when there is more than one. The investigated alert is the most
  upstream one that is not a false alarm, so a group is a false alarm only if all of its alerts are.
- `timeline`: the group's alerts and admissible records by time, each line built from fields (no commit summaries or
  log text). Runs and changes with no time are never used as evidence; they are listed in `timeline_untimed`, and
  that source's coverage for their component becomes `missing`.
- `downstream_impact`: each component below the one named as cause (the alert's if none is), with its path; the same
  component the proposed change lists under "Affects". `observed` means a grouped alert on
  it, or an error log or failed run within 2 hours; otherwise `possible`.
- `--hide lineage` removes the links, so related alerts then become separate incidents.

## 18. Suspicious content, past incidents, playbooks, usage

- Log lines, commit summaries, change fields (object, kind, event, component) and SQL files, comments and literals
  included, are checked with line breaks ignored. Matches of a short instruction pattern list are listed in
  `suspicious_content`. The rules cut each instruction, to the end of its sentence, out of a record before reading it; a record that is all
  instruction supports nothing. Flagged records are not sent to the model. Run errors, the alert, history, component
  names, the folder name and CSV headers are checked too.
  The diff and the facts are checked again as sent: a flagged diff is left out, and flagged facts skip the model.
- Optional `history.jsonl`: `{id, failure_domain, component_type, symptom, cause, resolution}`. Up to three with the
  winner's domain, or a `symptom` equal to the alert's `signal`, are shown as context. They are never evidence.
- Failure classes are rows in `agent/playbooks.json`, checked at start. See [docs/ADDING_A_CLASS.md](docs/ADDING_A_CLASS.md).
- Each trace step lists its `tool_calls` (`read`, `query`, `replay`) and the ids it returned; model steps carry token
  counts. The triage and causes steps list each hypothesis `opened` and `closed`, with the outcome and reason. A `loop`
  step records each review round, and the last step the round and the number of loops.

## 19. Report wording and the diff

- A candidate whose change has old and new text carries `diff`: a unified diff of the masked texts, 3 lines of
  context, cut at 200 lines. Otherwise `diff` is null. The winner's diff sits above the proposed change.
- A change summary is always shown as `author's description: "..."`.
- The page explains each candidate in sentences; the flags stay in the JSON.
- The template summary states what was observed, the component, the change and diff file, how it was checked,
  the confidence, and that nothing has been applied.
- The model may cite only the alert and the winner's evidence. With a winner, its summary must name the changed
  object or component. It gets at most 40 diff lines inside the data block, none if an SQL file was flagged.

## 20. Conflicting evidence

`conflicts()` in `agent/evidence.py` compares each run record with its component's log lines from the run's time to
10 minutes after, and before that component's next run.

- `numbers`: a `rows=` value differs from the run's rows, or a `total=` value differs by more than 0.001 percent.
- `status`: the run says `success` and a line there is ERROR, CRITICAL or FATAL.
- Both ids and values are listed in `conflicting_evidence`; neither is chosen as right.
- A candidate citing a disputed record (a replay proof counts as citing the runs it matched) is capped at medium,
  through the same rule as a missing source. The template and model summaries say that some evidence disagrees.
- `tests/score.py` prints the count per incident.

## 21. Human gate

```
python run.py --decide out/<incident>.json approve|reject --by "<name>" --reason "<text>" [--expect-sha <hash>]
```

- Writes `out/<incident>.decision.json`: decision, by, reason, time (UTC), report_sha256, verdict, confidence,
  proposed_change. Name and reason are masked. The report is never modified and nothing is applied.
- Exit code 2 when a decision file already exists, the report cannot be read, the hash differs from
  `--expect-sha`, or approve is asked and the verdict is not `root_cause_found`.
- The page prints the report's SHA-256 and both commands.

## 22. Bundle format and folder scoring

- The format is in `docs/incident_format.md`.
- `tests/score.py --incidents <folder> --expected <file>` scores only the bundles in that folder and writes
  `out/score_<folder>.md`. Without them it scores `incidents/` against `tests/expected.json` into `out/score.md`.
  Every bundle is loaded before any is scored.
- A missing required file, bad JSON, a log line without a time or an unreadable CSV stops with one line naming the
  file and exit code 1. A JSON object that lacks a field is not yet named by file.

## 23. Not yet specified

- Whether `--hide` may be repeated. One value is accepted.
