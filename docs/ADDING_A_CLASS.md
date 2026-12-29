# Adding a failure class

Edit [agent/playbooks.json](../agent/playbooks.json). No Python change is needed.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `class` | text | the class name; it is also the failure domain shown in the report |
| `standalone` | true or false | true: matching errors can be a cause with no change record |
| `pattern` | text | a Python regular expression, matched ignoring case against ERROR/WARN lines and failed runs |
| `limit` | text, optional | a regular expression for words that name the limit these errors report, such as `memory\|disk`. A config change beside them that names one keeps an errors-only answer `insufficient` |
| `change_kind` | text, optional | the kind of change behind these errors, such as `permission`. One just before them keeps an errors-only answer `insufficient`, however it is worded |
| `check` | text, optional | what to look at when these errors have no change behind them |
| `external_type` | text, optional | `wait` or `escalate` for the proposal; `escalate` if left out, and `wait` whenever the error gives a retry time |

The row whose class is `default` is not a failure class. It holds the proposal wording and check queries, per
kind of change, with `{slots}` filled from the evidence. Keep it: without it the run stops with a Python error. The
class rows may all be removed; errors are then `generic`, and without a linked change
give no root cause.

Rows are tried in order and the first match wins, so put a narrow pattern above a broad one. An error that matches
nothing is `generic`. In JSON a backslash is written twice: `\\b429\\b`.

A missing key, a wrong type or a bad regular expression stops the run with one line that names the row.

## Worked example: an expired certificate

Add this row at the top of the list:

```json
{"class": "expired_certificate", "standalone": true, "pattern": "certificate (has )?expired"}
```

What it gives:

- A failed run and a log line that both match, with no change record: `root_cause_found`, confidence `medium`. This
  needs a complete change history: where a bundle says it is missing, a change cannot be ruled out and the candidate
  stays `insufficient`.
- Only one of the two: a candidate at confidence `insufficient`.
- A change record that explains the error: the change is the candidate, and the class is its error domain.

## How to test it

1. Before adding the row, run `python tests/score.py --no-baseline` and keep a copy of `out/score.md`.
2. Add the row.
3. Copy `incidents/rate_limit` to a new folder. In its `runs.jsonl` and `logs/fetch_orders.log`, replace the error
   text with `certificate has expired`.
4. Run `python run.py <folder> --no-model`. In `out/<folder>.json` the verdict is `root_cause_found`, confidence
   `medium`, and the first entry of `candidates` has your class.
5. Run `python tests/test_core.py`. `check_added_class` tries a smaller case by itself: one log line on a copy of
   `incidents/unknown`. It checks only that the class is detected.
6. Run `python tests/score.py --no-baseline` again and compare with the copy from step 1.

A new `standalone` class only adds a class for errors. It does not add replay for it, and it does not add a domain
for a new change kind; that table is in `agent/severity.py`.
