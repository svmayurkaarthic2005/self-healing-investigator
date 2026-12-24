# Adding a failure class

Edit [agent/playbooks.json](../agent/playbooks.json). No Python change is needed.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `class` | text | the class name; it is also the failure domain shown in the report |
| `standalone` | true or false | true: matching errors can be a cause with no change record |
| `pattern` | text | a Python regular expression, matched ignoring case against ERROR/WARN lines and failed runs |

Rows are tried in order and the first match wins, so put a narrow pattern above a broad one. An error that matches
nothing is `generic`. In JSON a backslash is written twice: `\\b429\\b`.

A missing key, a wrong type or a bad regular expression stops the run with one line that names the row.

## Worked example: an expired certificate

Add this row at the top of the list:

```json
{"class": "expired_certificate", "standalone": true, "pattern": "certificate (has )?expired"}
```

What it gives:

- A failed run and a log line that both match, with no change record: `root_cause_found`, confidence `medium`.
- Only one of the two: a candidate at confidence `insufficient`.
- A change record that explains the error: the change is the candidate, and the class is its error domain.

## How to test it

1. Copy an incident folder, for example `incidents/unknown`, to a new folder.
2. Add an error line to one component's log: `2026-12-23T22:00:04Z ERROR certificate has expired`.
3. Run `python run.py <folder> --no-model` and look for your class under `candidates` in `out/<folder>.json`.
4. Run `python tests/test_core.py`. `check_added_class` does steps 1 to 3 automatically for this example.
5. Run `python tests/score.py --no-baseline` to see that no existing result moved.

A new `standalone` class only adds a class for errors. It does not add replay for it, and it does not add a domain
for a new change kind; that table is in `agent/severity.py`.
