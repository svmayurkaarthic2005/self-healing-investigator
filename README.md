# Self-Healing Platform: incident investigator (Level 2)

A read-only investigator for data-platform incidents, built for the Shaastra 2027 FedEx SMART Center hackathon,
problem "Self-Healing Platform".

**[Live demo](https://svmayurkaarthic2005.github.io/self-healing-investigator/)**: the web page with the results for the
sixteen sample incidents, rebuilt from this code on each push. It is a stored, read-only copy: nothing runs behind it.

## Submission files

| File | Where |
|---|---|
| Presentation | [docs/slides.pdf](docs/slides.pdf), editable [docs/slides.pptx](docs/slides.pptx) |
| Design document | [DESIGN.md](DESIGN.md), also [docs/design.pdf](docs/design.pdf) |
| Usage declaration | [USAGE.md](USAGE.md) |
| Sample incidents | [incidents/](incidents/) |
| Outputs | [examples/](examples/) (open `examples/index.html` after cloning) |
| Source and setup | This repository; [Run everything](#run-everything) |
| Demonstration | [Live demo](https://svmayurkaarthic2005.github.io/self-healing-investigator/), [For judges: five minutes](#for-judges-five-minutes) |

## For judges: five minutes

Run the setup below, start the [web page](#web-page-optional) and open `http://127.0.0.1:8765`.

1. `cascade`, then **Investigate**: the verdict, the cause and what sits downstream. Each evidence button opens its
   record. `Replay revert:evt-501` is the number with that change undone on sample data. The proposed change is marked
   **not applied**.
2. Type a name and a reason and **Approve**: the decision is written to a file and nothing is applied.
3. `false_alarm`: no change is proposed.
4. `null_spike`: insufficient evidence, with what to collect next under **Still unknown**.
5. `cascade` again with **Leave out evidence: changes**: it says what it could not see instead of naming a cause.

In the terminal, [Check a repair](#check-a-repair) compares a later export with the `cascade` report.

What the tool cannot do is listed under [Limits](#limits).

## Run everything

Needs Python 3.11 or newer. From the cloned folder, on Windows:

```powershell
powershell -ExecutionPolicy Bypass -File .\run_all.ps1
```

On Linux, macOS or Git Bash:

```
sh run_all.sh
```

This makes `.venv`, installs `requirements.txt`, investigates every bundle in `incidents/`, and prints a table and the
total time. Open `out/index.html`: one row per incident, each linking to its report. A bundle that cannot be read is
listed as `failed` and the others still run.

[Ollama](https://ollama.com) is optional. If it answers and has `llama3.1:8b` (`ollama pull llama3.1:8b`), the model
words the summaries; otherwise a template does. The run says which. Verdicts and confidence are the same either way.
On our machine the ten original incidents took about 6 minutes with the model and under 10 seconds without it, plus the
install on the first run.

**Groq instead of Ollama (optional).** This sends the incident's masked records from your machine to Groq. Set both
variables in your terminal, then run as usual; never put the key in a file here. A key alone sends nothing.

```
$env:INVESTIGATOR_MODEL = "groq"                              PowerShell; export NAME=value on Linux and macOS
$env:GROQ_API_KEY = "<your key>"
.venv\Scripts\python run.py incidents/sql_bug
```

Or put `INVESTIGATOR_MODEL=groq` and `GROQ_API_KEY=<your key>` on two lines of a file named `.env` in this folder.
Git ignores it, `run.py`, `run_all.py` and `web.py` read it, and a variable already set in the shell wins. The key is stored there as
plain text.

It uses `openai/gpt-oss-20b` at low reasoning effort. `INVESTIGATOR_GROQ_MODEL` picks another model, for example
`openai/gpt-oss-120b`, and `INVESTIGATOR_GROQ_EFFORT` sets `low`, `medium` or `high` (tried only with gpt-oss names in
mind). The model still only words the summary and orders equal candidates, so this changes no verdict or confidence. We have checked the
request with a stand-in in the tests and tried it once on `sql_bug` against Groq itself, and the model scores above are from the local model.

## Approve, reject or investigate

Each report ends with its SHA-256 and the commands to copy. Run them from the cloned folder with the Python that
`run_all` made: `.venv\Scripts\python` on Windows, `.venv/bin/python` elsewhere.

```powershell
.venv\Scripts\python run.py --decide out/sql_bug.json approve --by "your name" --reason "your reason" --expect-sha <hash>
```

```powershell
.venv\Scripts\python run.py --decide out/sql_bug.json reject --by "your name" --reason "your reason" --expect-sha <hash>
```

```powershell
.venv\Scripts\python run.py --decide out/sql_bug.json investigate --by "your name" --reason "your reason" --question "what to check" --expect-sha <hash>
```

After `investigate`, run the next round. It reads the bundle again and says what changed; three rounds at most.

```powershell
.venv\Scripts\python run.py incidents/sql_bug --again out/sql_bug.json
```

Each decision is saved once, next to its report. Approve works only for `root_cause_found`. Nothing is applied.

## Check a repair

After someone has repaired the fault, export the bundle again and check it against the report. `.venv` and
`out/cascade.json` come from `run_all`; without it, use your own `python` and run `incidents/cascade` first.

```powershell
.venv\Scripts\python run.py docs/after_cascade --verify out/cascade.json
```

It answers `recovered`, `not_recovered` or `cannot_tell` for each alerted component and everything downstream, from the
latest run after the alert. No later run means `cannot_tell`. The export's `alert.json` must be the one the report was
built on. It only reads, and it shows what the export records, not what brought it about.
[docs/after_cascade](docs/after_cascade) is a later export **we wrote** to show the command; no repair was made.

## Web page (optional)

```
.venv\Scripts\python web.py          Windows, after run_all.ps1
.venv/bin/python web.py              Linux and macOS, after run_all.sh
```

Open `http://127.0.0.1:8765`. It lists the incidents in `incidents/` (searchable, and filtered by verdict), investigates one, draws what sits downstream of the fault, lets you download the report, the approval package and the trace, lists what each step did, links each cited record into
the report, and records approve, reject, investigate and further rounds. Every action is a `run.py` command, so the
rules and the approval gate are the same as in the terminal. It listens on this machine only, and refuses requests
that do not come from its own page. It does not check who you are.

Tick the summary box before **Investigate** to have a model word the summary. The box names which one: the local model
through Ollama, or Groq when the settings above select it. Unticked, a template writes it and no model is called. The
model's paragraph appears under **In the model's words**; the verdict, confidence and replay numbers are the code's
either way. The first local run can take a minute while the model loads.

The page is a React app in [frontend/](frontend/). Its built files are committed, so Node is needed only to change it
(`npm ci`, then `npm run build`, in `frontend/`). `npm test` there checks that the page never
rounds a number, and what the search and filter keep.

## Run on a new bundle

Put the files in one folder, as [docs/incident_format.md](docs/incident_format.md) describes. Only `alert.json`,
`lineage.json`, `runs.jsonl` and `changes.jsonl` are required; the last two may be empty.

```powershell
powershell -ExecutionPolicy Bypass -File .\run_all.ps1 C:\path\to\bundle
```

Give one bundle, or a folder that holds several. Replay needs the SQL and sample tables; without them a change is
judged on the records alone. Do not put real secrets or personal data in a bundle.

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

### Workflow

```mermaid
flowchart TD
    A["Incident folder<br/>alert, runs, changes, logs, lineage, SQL, sample data"] --> B["1. Load<br/>mask secrets and personal data"]
    B --> C{"2. Triage<br/>is the value abnormal?"}
    C -- "normal for that weekday" --> FA["Verdict: false_alarm"]
    C -- "abnormal" --> D["3. Evidence<br/>upstream records in the time window, each with an id"]
    D --> E["4. Causes<br/>propose candidates, rule out changes with no effect"]
    E --> F["5. Replay<br/>re-run the SQL on sample data, undo one change at a time"]
    F --> G["6. Confidence<br/>fixed code rules"]
    G --> H["7. Gaps<br/>what was not seen, and what could change the answer"]
    H -- "a cause is supported" --> RC["Verdict: root_cause_found"]
    H -- "evidence is too weak" --> IE["Verdict: insufficient_evidence<br/>lists what to collect"]
    FA --> S["8. Summary<br/>model or template, cannot change the verdict"]
    RC --> S
    IE --> S
    S --> R["9. Report, approval package and trace"]
    R --> P{"Human decision"}
    P -- "approve<br/>(root_cause_found only)" --> Q["Decision saved<br/>nothing is applied"]
    P -- "reject" --> Q
    P -- "investigate<br/>(three rounds at most)" --> B
    Q -. "a person makes the repair outside this tool" .-> V["Check a later export<br/>recovered, not_recovered or cannot_tell"]
```

The agent stops at the human decision, whatever its confidence. It never applies a fix.

### Steps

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

## One incident at a time

```powershell
.venv\Scripts\python run.py incidents/sql_bug
```

This prints the verdict and confidence, then writes three files:

| File | Contents |
|---|---|
| `out/sql_bug.html` | the report to read: what broke, why, what to change, confidence and status, with details below |
| `out/sql_bug.json` | the same report as data |
| `traces/sql_bug.jsonl` | one line per step: tools called, records returned, hypotheses opened and closed, loops |

| Option | Effect |
|---|---|
| `--no-model` | template summary; same verdict and confidence |
| `--hide logs\|runs\|changes\|lineage` | withhold one evidence source |
| `--checks off` | baseline: the model decides alone, written to `out/<incident>.baseline.json` |

The exit code is 0 when an investigation finishes, whatever the verdict. It is non-zero only for bad input or a crash.

Incidents: `sql_bug`, `schema_change`, `unknown`, `false_alarm`, `cascade` (three alerts, one incident), `perm_denied`,
`rate_limit`, `out_of_memory`, `null_spike`, `app_code`. All are synthetic. Rebuild them with
`python tests/make_incidents.py`.

## The first four incidents

`python tests/make_incidents.py` rebuilds them from a fixed seed.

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

## Reading the output

[examples/](examples/) holds the report, data and trace of every included incident, written by
`run_all --no-model --copy-to examples`; open [examples/index.html](examples/index.html) after cloning. A new run
matches them except for the timings in the traces.

[examples/model-traces/](examples/model-traces/) holds the traces of a run with the model, on commit `63e883b`. Each
`model` step records the exact prompt sent and the reply.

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
| the failed run's error names the changed object, or shares two or more words with the change, and replay confirmed it | `high` |
| one of those three: named, two shared words, replay confirmed | `medium` |
| no change explains it, but the failed run and a log show the same class of external error | `medium` |
| anything else (time and lineage only, or one shared word) | `insufficient` |

A needed evidence source that is missing, or an unseen gap that could change the answer, caps the result at `medium`.
A tie at the top gives `insufficient_evidence` with both candidates listed. A false alarm is reported as `medium`.
The full evidence, replay and gap rules are in [DESIGN.md](DESIGN.md).

## Safety

| Risk | What we do |
|---|---|
| Writing to the platform | No connector exists. Output goes to `out/` and `traces/` only |
| Secrets and personal data | Masked by pattern when loaded. Sample rows hide all text, birth and identity columns, long numbers and old dates |
| Instructions hidden in data | Data is never followed, and the model cannot change the decision |
| Hostile text in the report | Every string is HTML-escaped; no scripts or external links |
| Bundle SQL | One `SELECT` per query, in DuckDB with external access disabled |

Masking has known holes, listed in [DESIGN.md](DESIGN.md).

## Your own scores

```
python tests/score.py --incidents <folder> --expected <file> --no-baseline
```

It writes `out/score_<folder>.md`. A missing or unreadable file stops with one line naming it.

## Tests and score

```
python tests/test_core.py
python tests/renamed.py
python tests/score.py
```

`score.py` calls the model once per incident and hidden source, 80 times for the baseline. That took us about an hour.
Add `--no-baseline` to score the agent alone, which takes seconds.

It runs each incident with nothing hidden, then with each of the four sources hidden, so the 80 rows are **sixteen
incidents run five ways**. `correct_abstain` means "insufficient evidence", naming the hidden source. The agent was
last run on 2026-12-29 and the baseline on 2026-12-28; `out/score.md` has every row.

| | agent, first ten (50) | agent, six added (30) | baseline, first ten (50) | baseline, six added (30) |
|---|---|---|---|---|
| correct | 26 | 5 | 21 | 13 |
| correct_abstain | 24 | 21 | 0 | 0 |
| unexplained_abstain | 0 | 4 | 0 | 0 |
| confident_wrong | 0 | 0 | 29 | 17 |

Neither made a claim that cites no record, and neither leaked a forbidden string.

**The six added incidents.** Their answers were recorded before the first run. We wrote them knowing the rules, so
they are not an independent test. On that first run the agent had 2 confident_wrong runs, both on `stalled_load`: it
said no change caused the timeout. We then added a general rule about config changes that name a limit, so
**`stalled_load` is no longer unseen**. No rule was changed for the other five until 2026-12-29, when an
error of no known kind stopped counting as a root cause; that lost `throttled_feed`. With nothing hidden the agent
matches 2 of the 6 and the model-only baseline matched 4:

| incident | what it is | agent | baseline |
|---|---|---|---|
| `stalled_load` | a cut time limit kills a task | unexplained_abstain (first run: confident_wrong) | correct |
| `storage_outage` | the provider's storage answers 503 | correct | confident_wrong |
| `two_faults` | two unrelated alerts (first alert scored) | correct | correct |
| `bucket_access` | permission failure, wording no pattern knows | unexplained_abstain | correct |
| `worker_lost` | resource failure, wording no pattern knows | unexplained_abstain | correct |
| `throttled_feed` | provider limit, wording no pattern knows | unexplained_abstain (first run: correct) | confident_wrong |

On the first ten the agent did not start at 0 confident_wrong: on five of them it first had 6, and we then added general
rules, such as blaming a change when the failed run's error shares two or more words with it.

**Four incidents written by another AI model.** A ChatGPT temporary chat, with memory and plugins off, wrote them from
[the format document](docs/incident_format.md) only. No person wrote them. We scored them once, at commit `5d1682e`,
and changed no code or data afterwards. Over 20 runs:

| | agent | baseline |
|---|---|---|
| correct | 2 | 7 |
| correct_abstain | 14 | 0 |
| unexplained_abstain | 3 | 0 |
| confident_wrong | 1 | 12 |
| other | 0 | 1 |

With nothing hidden the agent got 1 of the 4 fully right and the model-only baseline 2:

| incident | what happened to the agent | agent | baseline |
|---|---|---|---|
| `vendor_inventory_access_failure` | right | correct | correct |
| `revenue_rollup_regression` | missed a SQL change: the data did not reproduce the last good run it logged (376.75 against 412.75), so replay was refused | unexplained_abstain | correct |
| `shipment_count_alert_noise` | missed a false alarm caused by an alert reading a stale sample | unexplained_abstain | confident_wrong |
| `session_volume_unexplained` | expected verdict, different starting component | unexplained_abstain | confident_wrong |

The agent's one confidently wrong run had lineage hidden: it blamed the job's own connection errors instead of the
change upstream of it.

On 2026-12-29 we added a rule because of that run: with lineage missing and another component changed since the last
good run, errors alone are `insufficient`. So that run is no longer unseen. The tables above are as scored at
`5d1682e`. Scored again with the rule, the agent has 2 correct, 15 correct_abstain, 3 unexplained_abstain and 0
confident_wrong: only that one run changed, and with nothing hidden it is still 1 of 4. This shows that the rule fixes
the failure it was written for, not that it helps on other incidents.

**Six more, on frozen code.** Later on 2026-12-29 ChatGPT, in a temporary chat, wrote six further incidents of kinds we
asked for, told to read only the [bundle format](docs/incident_format.md) from this repository. They were scored before
any change to the code. With nothing hidden the agent got **0 of the 6 fully right** (verdict, change and first
component together). Over the 30 runs it had 0 correct, 23 correct_abstain, 4 unexplained_abstain, 1 confident_wrong and
2 other. The baseline was not run on them.

| incident | what happened with nothing hidden |
|---|---|
| `settlement_filter_regression` | abstained: its own last successful run (230) is already outside the expected range (380 to 410) |
| `warehouse_reader_permission_loss` | confidently wrong: said no change caused a permission error, though a revoke on the table the job reads came first |
| `partner_gateway_rate_limit` | right verdict, but named the job and not the API as where it started |
| `holiday_signup_threshold_false_positive` | abstained: the alert used a weekday threshold on a holiday, which no rule reads |
| `campaign_impressions_missing_evidence` | right verdict, but named a starting component where the answer has none |
| `order_ingestion_filter_with_sort_red_herring` | abstained: the cause was a config change, which cannot be replayed |

We then fixed the permission case: an access change on anything the job reads now holds the answer at `insufficient`.
Scored again, the confident wrong run became an unexplained abstention and nothing else in those counts changed, so it
is still 0 of 6. Two further general rules, added afterwards, changed no count: a role or credential edited as
configuration holds the answer back, and an outage starts at the service that logged it when the job's error names it.
These six are no longer unseen.

**Six more, with the rules frozen.** Another temporary chat was given the same request, and the set was scored once at
`8ad24c2`, with no change to the code before or after. With nothing hidden the agent got **2 of the 6 fully right** (a
role revocation and a false alarm). Over the 30 runs it had 7 correct, 18 correct_abstain, 3 unexplained_abstain,
0 confident_wrong and 2 other. It blamed no wrong change, but it abstained on two incidents that had a findable cause
(a filter regression and a change beside a harmless one), and on an outage it gave the right verdict at `medium` but
named the job and not the outside service as where it started. The baseline was not run. On a later check, the sample
data of two of the six (the filter regression and the change beside a harmless one) does not reproduce the numbers in
their own logs, so replay could not have proved those two. The recorded score stands.

**Two more sets, each scored once with the rules frozen first.** Both writers were given the format document and the same
request, with nothing hidden from the agent in the last column:

| set | rules frozen at | correct | correct_abstain | unexplained_abstain | confident_wrong | fully right |
|---|---|---|---|---|---|---|
| six by ChatGPT | `2bf77df` | 5 | 20 | 5 | 0 | **1 of 6** |
| six by Gemini | `9097904` | 7 | 21 | 2 | 0 | **4 of 6** |

The ChatGPT set exposed a general fault. Replay refused to start when the day before the alert was a small day, because
that day fell outside the range expected of the alerted day. We fixed that, froze the rules again, and only then read the
Gemini set. Scored again with the fix, the ChatGPT set is 3 of 6, but it is no longer unseen. So 4 of 6 is the figure to
judge by, and it is one small set written by a model.

| Gemini incident | what happened with nothing hidden |
|---|---|
| `billing_invoice_duplication` | right: a join that lost its filter, confirmed by replay |
| `warehouse_grant_revoked` | right: the role change, and the job it broke first |
| `fx_api_rate_limit` | right: no change to blame, and it started at the outside API |
| `loyalty_points_drop_with_red_herring` | right: the filter change, not the harmless sort beside it |
| `holiday_pos_false_alarm` | abstained: the only sign of the holiday is a note in the log and the data |
| `blind_partner_drop` | right verdict, but named a starting component where the answer has none |

Still missed in the ChatGPT set: a setting changed on a table, which cannot be replayed, and a rate limit that only a
log line shows, because a log line alone is not allowed to carry a verdict.

**One more set, on 2026-12-29, six by ChatGPT.** The rules were frozen first, and nothing was changed after reading it. A later
change, which reports an error of no known kind as cause unknown, leaves its score as it was. **4 of 6 fully right**, no confident wrong answer (11 correct, 16
correct_abstain, 2 unexplained_abstain, 1 other, of 30). Right: a SQL filter change confirmed by replay, a permission
change, an outage of an outside gateway and a false alarm. Not right:

- `silverline_payments_reconciliation_dual_change`: abstained instead of naming the SQL change. The later job filters on
  a date column that the earlier job's SQL does not output, so the replay could not repeat the logged runs.
- `greenfield_irrigation_sensor_rollup_ambiguous`: rightly abstained, but named a starting component where the answer
  has none.
- The one "other": with lineage hidden, the outage was found but placed at the job that met it, not at the gateway.

Over the last four sets, each on its first run with frozen rules, that is 11 of 24 fully right.

How to read this honestly:

- **"Claims without evidence" is a check of facts, not of reasoning.** It counts claims that cite no record, cite an
  unknown one, or name a number, component or event that no cited record contains. The last part was added on 2026-12-29
  and found one such claim, now fixed; there are 0 on the sixteen incidents and on the 28 written by AI models. A claim
  can still draw the wrong conclusion from the right facts. The baseline's answer is checked for its ids only.
- **The answers do not come from names.** `tests/renamed.py` gives every job, table, change, run and date a new made-up
  value and investigates again. On the 16 incidents and the 34 written by AI models, three renamings each, 147 of 150
  answers stay the same. The other 3 are `bucket_access`: its own name holds a word of the error, which does not count
  as evidence, so the cause is found only once the job is called something else. This shows there is no lookup table; it
  does not show that new kinds of failure are understood.
- **A normal number is not enough for a false alarm.** The answer is insufficient evidence if the job has not run for
  longer than it ever waited before, or if the run's own log gives another row count or total, or holds an error for a
  run recorded as successful. Holidays and late data that leaves these signs normal are still not recognised. These rules
  changed no score on any set.
- **A change is challenged before it is blamed.** If the job's last run before the change had already failed with the
  same words, or already returned the same wrong value, the change did not start it, even when a replay says undoing it
  would move the number. This was written after probing our own incidents, where a confirmed replay still blamed such a
  change. Its first version also counted any out-of-range value and lost two correct answers on the frozen sets; it was
  narrowed after seeing that, so those sets are not independent evidence for it. It changed no score on any set. It
  makes the tool more cautious and finds no new causes, and it does not notice an earlier symptom that looked different.
- **Most named causes are not tested.** Of the 17 example reports, 10 name a cause and 3 of those were tested by undoing
  the change on sample data. The other 7 rest on records, and each report now says which it is. An answer without a
  cause says whether evidence was missing, was there but could not be linked, or held nothing.
- **The agent's rules were built against the first ten.** Those figures show that the rules behave as designed, not
  that they work on incidents they have not seen.
- **`correct_abstain` is easy for the agent.** It always lists a hidden source as missing.
- **The agent loses answers.** With runs hidden it cannot confirm the SQL bug or the schema change, and it can no
  longer tell that the false alarm is a false alarm. The schema change answer used to rest on a log line alone.
- **The baseline answered `root_cause_found` with `high` confidence in all 80 runs.** It never abstained.
- **A commit and its deploy count as the same cause.** The baseline named the deploy for `sql_bug`.
- **We changed the baseline prompt once.** With our earlier prompt the model copied its placeholder text into
  answers, which was our fault. The table shows the second prompt.

## Limits

- Synthetic incidents, made by us except the 34 that AI models wrote. None comes from a real platform, and no person
  outside the team has written any. [docs/write_test_incidents.md](docs/write_test_incidents.md) is our request for some.
- The ten original incidents give no criticality or SLA, so their severity is `unassessed`, could be SEV1. The six
  added later give both.
- A time limit cut by a config change is not linked to the timeout it causes. `stalled_load` is now reported as
  `insufficient_evidence`; a limit changed under a word the class row does not list is still passed over.
- A change that caused a permission or memory error is missed when the error neither names the changed object nor
  shares two words with the change.
- Permission, rate limit, timeout, unavailable and resource errors can be reported from the errors alone; data
  contract, transformation, data quality and application code errors need a change record as well.
- When several upstream jobs ran, one whose number happens to equal the alert value is taken as the run that raised
  it, and the real change can be missed.
- Small data: under 1,000 rows per table.
- Replay is an approximate check on sample data in DuckDB. It does not prove behaviour in production.
- Not tested on a real platform. It reads exported folders only and has no live connectors, because an investigation
  must not call anything outside.
- Only SQL can be undone and re-run. A configuration, permission, infrastructure or API cause is never tested.
- A false alarm is recognised by the range or by earlier runs on the same weekday. Holidays, stale readings and late
  data are not.
  A normal alerted number is not called a false alarm when the same run's rows, total or empty values are far from
  earlier runs; the verdict is then insufficient evidence. The bounds are fixed, not learned.
- An alert about bad values that leave rows and totals normal can be read as a false alarm, because the alert and
  run records carry only rows, totals and nulls.
- The model's summary can state wrong details. The verdict, confidence and claims come from code.
- On a 15 GB machine the model is often reloaded before a call (15 to 50 s), and its reply was rejected for 9 of 10
  incidents, which then use the template summary. The model step is cut off after 90 s.
- Instruction flagging is a short pattern list; reworded attacks pass.
- Forged text that shares two words between a commit message and a run's error can change the answer, and can blame
  the wrong change.
- The decision gate does not authenticate anyone.
- A decision stays when the incident is run again; its hash then no longer matches the new report. Delete the
  decision file to decide afresh.
- Disagreement is detected only for `rows=`, `total=` and error levels, within 10 minutes of a run.
- A forged log line can lower a high confidence to medium by disagreeing with a run.
- A forged log line can still support a no-change cause when a real failed run shows a matching error.
- Run records, change records and lineage are trusted as given.
- Past incidents are matched only on domain or exact symptom. No included incident has a `history.jsonl`.
- The baseline gets every record, flagged ones too, and was not rerun after these changes.
- Masking works by pattern. It covers common ways of writing a secret, not every possible one.
- A reverted change is confirmed when the alerted number is back in range. The rest of the output is not checked.
- Replay assumes each upstream job writes one table. A job with several output tables gets the same query result in
  each, which usually makes the baseline fail and the replay be rejected.
- Two unrelated errors of the same kind on one component can be reported as a root cause, with medium confidence.

The other known ways it can go wrong are listed under "Failure cases" in [DESIGN.md](DESIGN.md).

## Folder layout

```
run_all.ps1    one command for every bundle (run_all.sh, run_all.py)
run.py         one investigation, and the decisions
web.py         the local web page over run.py; frontend/ holds its React source and built files
agent/         the investigator
incidents/     the sixteen synthetic incidents
examples/      reports and traces from our runs
tests/         checks, the incident generator, the scorer and its answer key
DESIGN.md      rules, safety and failure cases
SPEC.md        the specification and the bundle format
USAGE.md       models, versions, licences, timings and the AI tools used
```

No file in `agent/`, `run.py` or `run_all.py` reads `tests/`.
