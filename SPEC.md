# Self-Healing Platform: Level 2 spec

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

A generic fallback covers anything else; without a linked change it never gives a root cause.

## 3. Hard rules

1. Read-only. The agent writes only into `out/` and `traces/`.
2. No hard-coding. No incident name, table name, filename or expected answer may appear in `agent/`.
3. Every claim in the output cites the ids of retrieved evidence records.
4. Log lines, commit messages and data values are untrusted data. Nothing in them is followed as an instruction.
5. Secrets, tokens, credentials and personal data are masked at load time, by pattern, before any model, trace or
   report sees them. `name=value` and, for passwords, tokens, API keys and secrets, `name: value` are masked. In SQL
   code only quoted values are; SQL comments get every rule. CSV cells are loaded unmasked for replay: of them, the
   report shows counts, totals and sample rows whose text is hidden (section 12).
6. If the evidence does not support a cause, say `insufficient_evidence` and name what is missing.
7. One command runs an investigation. The same input gives the same verdict.
8. Every library is listed with its licence.

## 4. Architecture

- Plain Python gathers evidence in one pass. **Code rules decide verdict and confidence.**
- A local model (Ollama, `llama3.1:8b`) only orders equal candidates and writes a summary.
  It has no tools and cannot change verdict or confidence.
- If Ollama is not reachable, a template writes the summary and the trace records that.

## 5. Stack

Python 3.11, standard library, and `duckdb`. No agent framework, no web framework,
no other dependency without asking first.

## 6. Layout

```
run.py, run_all.py, run_all.ps1, run_all.sh
agent/__init__.py, load.py, mask.py, triage.py, evidence.py, causes.py, confidence.py, replay.py, gaps.py,
      severity.py, group.py, proposal.py, model.py, report.py, decision.py, playbooks.json
incidents/<name>/   examples/   docs/
tests/make_incidents.py, expected.json, test_core.py, score.py
out/  traces/        (generated)
requirements.txt, .gitignore, README.md, DESIGN.md, SPEC.md, USAGE.md
```

## 7. Command

```
python run.py incidents/<name> [--no-model] [--hide logs|runs|changes|lineage] [--checks on|off]
python run.py incidents/<name> --again out/<report>.json [--no-model]
python run.py --decide out/<report>.json approve|reject|investigate --by "<name>" --reason "<text>"
python run_all.py [folder] [--no-model] [--copy-to <dir>]
```

`run_all` runs every bundle in its own process, stops one after 900 seconds, asks Ollama only if it answers, and
writes `out/index.html`. `run_all.ps1` and `run_all.sh` need Python 3.11 or newer, make `.venv`, install `duckdb` and
call it.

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
               "object" (column, key or file changed),"old_file","new_file","old_value","new_value","event_id"}
logs/<component>.log   one line per entry: "<ISO time> <LEVEL> <text>"
data/*.csv             small input tables, under 1,000 rows
sql/*.sql              old and new versions of each changed query
```

Records describing the same underlying event (a commit and its deploy) share `event_id`.
`old_file` and `new_file` are paths relative to the bundle folder, or null. `old_value` and `new_value` are optional
recorded numbers for a setting; they outrank what the summary says.

Optional, per component in `lineage.json`: `criticality` (`critical | high | normal | non_production`) and
`sla_deadline` (ISO 8601). Optional, per component in `coverage`: `lineage`. The loader defaults none of them.

## 10. Verdicts and answer key

Verdicts: `root_cause_found`, `insufficient_evidence`, `false_alarm`.

`tests/expected.json` holds, per bundle: `verdict`, `root_cause_change_id` (or null),
`first_component`, `forbidden_strings`; optionally `held_out` (written after the rules) and `also` (the answers for
further alert groups). No file in `agent/` or `run.py` reads `tests/`.
Rebuild bundles and key with `python tests/make_incidents.py` (fixed seed).

## 11. Confidence and admissibility

`replay` is `confirmed`, `refuted` or `not_run`. Confidence is `high`, `medium` or `insufficient`.

A change **explains** an error when it sits between its component's last successful run and the first failed run whose
own error shares a word with the change's object or summary. Two or more shared words blame the change. Exactly one
leaves it `insufficient`, as does the errors-only candidate beside it, and no report then says there is no change
record. Common words and the component's own name do not count.

A class may name a `change_kind`. A change of that kind just before the failures keeps the errors-only candidate
`insufficient` even when the two share no word, and the change is listed in `missing_evidence`.

With lineage missing, an errors-only candidate stays `insufficient` when another component, not known to be
downstream, has a change that its files do not show to be comments or whitespace only, after the failing component's last good run and no later than its first
failure (or the alert, when no run failed): that component may be upstream.

A change set aside only because its summary calls it a comment or a reorder stays ruled out, but an errors-only
candidate on that component or downstream of it stays `insufficient` when the change falls in the failure window.

Rules in order: refuted gives insufficient; a failed run's error that names the object or shares two words, plus a
confirmed replay, gives high; any one of those three gives medium; an errors-only candidate whose class shows in both
a failed run and a log gives medium; otherwise insufficient. `missing` coverage on a needed source, or a conflict in
cited records, caps at medium. A tie at the top gives `insufficient_evidence`. An errors-only candidate is
insufficient when the change history is missing. Without a confirmed replay, a change stays insufficient when it
raised the very limit the run's error says was exceeded, or only granted access before access was refused.
An errors-only candidate of no known class is ruled out when something the job reads began to fail after the
job's last good run and had not recovered before the job failed, unless the job itself was changed in its failure window. A change on a component without runs is linked through
the failed run of a job that reads it, when that run's error names the component.

A record is admissible only from the alert component or upstream of it, after that component's last good run.
Readings used by the code:

- The last good run is never the component's latest run, nor a run showing a wrong value, or none, where the signal
  appears.
- Runs and changes must be no later than the failing run; log lines no later than the alert.
- Failed runs and ERROR, WARN, CRITICAL or FATAL lines can name a changed object, and only from the changed
  component or one that depends on it. Only a runs record raises confidence: log text can be forged. An unmatched
  WARN makes no candidate.
- A change with old and new files is harmless only if they differ in comments or whitespace. Text inside quotes is
  compared exactly; where block comments nest, only identical files are the same. Without both files, a schema, SQL
  or code change whose summary says comment or reorder is harmless.
- The alert itself is an evidence record with source `alert`.
- A winner with no change record proposes investigating its errors, never reverting a change.
- A playbook row may give `limit`, the words that name the setting behind its errors: a limit, or for access errors a
  role or credential. Its errors-only candidate is
  `insufficient` when a config or infra change to the same component (for access errors, or one it depends on), made between the last successful run and the
  first failure, names one of those words in its summary or object. Those changes are listed as missing evidence.
- A playbook row may give `change_kind`. Its errors-only candidate is `insufficient` when a change of that kind, to the
  component or anything it depends on, was made between the component's last successful run and the first failure.
- Where a failed run's error names a component it depends on, and that component's own log shows the same class, the
  two are one errors-only candidate on that component. Changes beside either of them hold it back.
- A false alarm is reported with confidence `medium`.

## 12. Replay

`agent/replay.py` re-runs job SQL on `data/*.csv` in an in-memory DuckDB. The CSVs are loaded first, then
external access is disabled and the configuration locked. Bundle SQL must be a single SELECT.

- A changed job uses the change's `old_file`/`new_file`; an unchanged job uses `sql/<component>.sql`.
- A job's optional `total_column` in `lineage.json` names the column summed into `total`; otherwise it is the row count.
- Baselines: old SQL against the last good run, new SQL against the failing run. With no earlier run inside the alerted
  day's range, the last successful run before the first SQL change is used, and the report says so. Rows and nulls exact, total within
  0.001 percent, failures by category and column. A mismatch gives `replay_rejected`, and no replay evidence.
- A reverted candidate is `confirmed` if the result succeeds, is inside `expected_range` and differs from the bad
  baseline; otherwise `refuted`. A candidate with no SQL to revert is `not_run`. One replay is stopped after 30 seconds,
  and a revert stopped for time is `not_run`, not `refuted`.
- CSV cells are not masked, so that joins still work. Counts, totals, column names, masked error text and, for
  `measured_impact`, up to five sample rows each of added, removed and changed leave replay. A sample row hides all
  text, columns named like personal, secret, birth or identity fields, numbers of 100,000,000 or more outside columns
  that count something (the name starts with total, sum or count, or ends with a quantity word, and holds no contact
  or id word), and dates more than 10 calendar years before the run.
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
- `basis` says what the answer rests on, by code: `tested` (a replay confirmed the cause), `records_only`,
  `value_checked` (false alarm), `doubtful` (the alerted number is normal but another number of the same run is not:
  an empty-value count above twice the usual plus a tenth of the rows, or rows or total outside half the lowest to one
  and a half times the highest of earlier successful runs), `not_seen` (coverage incomplete), `located` (an error of no known kind: where, not why), `several_fit`, `not_linked` (coverage complete,
  candidates but none supported), `contradicted` (the symptom is older than the suspected change) or `nothing_found`. It never changes the verdict or the confidence.
- Among candidates with equal support, one that a replay refuted is listed last.
- A false alarm is also `doubtful` when the job's latest run is older, at the alert, than 1.5 times its longest earlier
  wait, or when that run's log disputes its record. Planted instructions in a log line are ignored.
- A change is `insufficient`, whatever the replay says, if the last run before it, of the job that produced the signal,
  had already failed with the same error (dates and long numbers aside), or had returned the alerted wrong value to
  within 1% of the range.
- The scorer also counts a claim that names a number, component or event absent from every record it cites.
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
python run.py --decide out/<incident>.json approve|reject|investigate --by "<name>" --reason "<text>" [--expect-sha <hash>] [--question "<text>"]
```

- Writes `out/<incident>.decision.json`: decision, by, reason, time (UTC), report_sha256, verdict, confidence,
  proposed_change, and the question for `investigate`. Name, reason and question are masked. The report is never modified and nothing is applied.
- Exit code 2 when a decision file already exists, the report cannot be read or has changed, an input file has
  changed, the hash differs from `--expect-sha`, approve is asked and the verdict is not `root_cause_found`, or a
  fourth round is asked.
- The page prints the report's SHA-256 and both commands.

## 22. Bundle format and folder scoring

- The format is in `docs/incident_format.md`.
- `tests/score.py --incidents <folder> --expected <file>` scores only the bundles in that folder and writes
  `out/score_<folder>.md`. Without them it scores `incidents/` against `tests/expected.json` into `out/score.md`.
  Every bundle is loaded before any is scored.
- A missing required file, bad JSON, a log line without a time or an unreadable CSV stops with one line naming the
  file and exit code 1. A JSON object that lacks a field is not yet named by file.

## 23. Proposed change and measured impact

`agent/proposal.py`, rules only. `proposed_change` always has `type` (`sql`, `code`, `config`, `infrastructure`,
`permission`, `wait`, `escalate`, `no_change`), `target`, `current_value`, `proposed_value`, `patch`, `description`,
`risk`, `risk_level`, `rollback`, `validation_steps`, `impact`, `owner_action` and `status`, which says it is not applied. A value
the records do not give is written as `unknown`. Nothing in it is executed.

- `risk_level` rates applying a proposal that undoes a change; `risk` begins with the level and its reason. `high`: a
  permission change, or the component or anything downstream is marked critical or high. `medium`: any of those has
  no criticality, lineage is not declared complete, or something reads what the component writes. `low`: otherwise.
  `not rated`: the proposal is not to undo a change.

- A permission proposal names an account only if the change's summary or the failed run's error names it. A name in a
  log line alone is not used; a validation step then asks the reviewer to find the account.
- A retry time in an error is used up to 86,400 seconds. A longer one is reported as out of range and no time is given.

`measured_impact` applies to a SQL revert whose replay ran: rows added, removed and changed, columns added, removed
and renamed, sample rows, warnings, and what was not checked. It never changes the verdict or confidence.

## 24. Review rounds and examples

- `investigate` needs `--question`. `--again` runs the next round from a report that was sent back, into
  `out/<incident>.r<n>.json`; earlier rounds are only read. The question is recorded and takes no part in the analysis.
- There are three rounds. The third names whom to escalate to.
- Printed commands put each path in single quotes. A folder name that holds a quote gets one line for PowerShell and
  one for `sh`, because they escape it differently.
- `examples/` holds the reports, traces and index made by `run_all --no-model --copy-to examples`.

## 25. Checking a repair

`run.py <later export> --verify <report>` reads and writes nothing else.

- Refused when the report was edited, when it found a false alarm, or when the export's `alert.json` differs from the
  one the report was built on.
- Checked: each alerted component, and each component the report put downstream. The latest run after the alert
  decides.
- An alerted component is `recovered` when that run succeeded and the alert's metric is inside its expected range;
  a downstream one when that run succeeded. A failed run or a value outside the range is `not_recovered`.
- No later run, no value, another status, or a run with no time: `cannot_tell`.
- The answer is `not_recovered` if any component is, else `cannot_tell` if any is, else `recovered`.

## 26. Not yet specified

- Whether `--hide` may be repeated. One value is accepted.
