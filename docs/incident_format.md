# Incident bundle format

A bundle is one folder. The folder name is the incident's name.

```
<bundle>/
  alert.json          required
  lineage.json        required
  runs.jsonl          required (may be empty)
  changes.jsonl       required (may be empty)
  history.jsonl       optional
  logs/<component>.log    optional, one file per component
  sql/<name>.sql          optional
  data/<table>.csv        optional
```

- Text is UTF-8. Times are ISO 8601, such as `2027-03-02T06:00:00Z`; a time without a zone is UTC.
- `.json` holds one JSON value. `.jsonl` holds one JSON object per line.
- Ids are strings, unique in the bundle. Components are referred to by their `id` in `lineage.json`.
- A field is required unless marked optional.

## alert.json

One object, or a list of objects when several alerts fired.

| field | type | meaning |
|---|---|---|
| `id` | string | alert id |
| `time` | time | when the alert fired |
| `component` | string | the component it fired on |
| `signal` | string | what kind of abnormality: `wrong_metric` or `job_failed` |
| `metric` | string | `rows` or `total` |
| `observed` | number | the value seen |
| `expected_range` | [number, number] | lowest and highest acceptable value |
| `message` | string | free text |

## lineage.json

| field | type | meaning |
|---|---|---|
| `components` | list of objects | every component |
| `components[].id` | string | component id |
| `components[].type` | string | `table`, `job` or `api` |
| `components[].depends_on` | list of strings | direct upstream components |
| `components[].total_column` | string, optional | the output column of a job that `total` sums |
| `components[].criticality` | string, optional | `critical`, `high`, `normal` or `non_production` |
| `components[].owner` | string, optional | team or role to escalate to after three review rounds; an email address is masked |
| `components[].sla_deadline` | time, optional | when its output is due |
| `coverage` | object | component id → source → status |

### Coverage

Coverage states how much of each source the bundle holds for a component. The sources are `logs`, `runs`,
`changes` and `lineage`.

| status | meaning |
|---|---|
| `complete` | the bundle holds every record of this source for this component over the period |
| `partial` | some records exist that the bundle does not hold |
| `missing` | the source was not available |

`complete` with no records means nothing happened. For `lineage`, `complete` means that everything that depends on
the component, and everything it depends on, is listed. State all four for every component.

## runs.jsonl

| field | type | meaning |
|---|---|---|
| `id` | string | run id |
| `time` | time, optional | when it ran; a run without a time cannot be placed in order |
| `component` | string | the job |
| `status` | string | `success` or `failed` |
| `rows` | integer or null | rows produced |
| `total` | number or null | sum of `total_column`, or the row count when there is none |
| `nulls` | object | output column → number of nulls; `{}` when none |
| `error` | object or null | `{"category": string, "column": string or null, "text": string}` |
| `inputs` | list of strings, optional | components read |
| `code_version` | string, optional | version of the code that ran |

## changes.jsonl

| field | type | meaning |
|---|---|---|
| `id` | string | change id |
| `time` | time, optional | when it took effect |
| `component` | string | what was changed |
| `kind` | string | `sql`, `code`, `schema`, `config` or `permission` |
| `summary` | string | the author's description |
| `object` | string or null | the changed column, file, setting or role |
| `old_file` | string or null | path in the bundle of the SQL before, such as `sql/x_old.sql` |
| `new_file` | string or null | path in the bundle of the SQL after |
| `event_id` | string | records of one event share it, such as a commit and its deploy |

## history.jsonl

Past incidents. All values are strings: `id`, `failure_domain`, `component_type`, `symptom`, `cause`, `resolution`.
`symptom` uses the alert's `signal` values.

## logs/&lt;component>.log

One line per message: `<time> <LEVEL> <text>`, separated by single spaces. Levels are `DEBUG`, `INFO`, `WARN`,
`ERROR`, `CRITICAL` and `FATAL`.

## sql/ and data/

- `sql/<job id>.sql` is the job's current SQL. Old and new versions of a change may have any name.
- Each file is one `SELECT` in DuckDB SQL. `$run_date` is the date of the run.
- A `table` component that lists a job in `depends_on` receives that job's output.
- `data/<table id>.csv` holds an input table, with a header row. Column types are inferred.
- Run records and data should agree: running the SQL on the data gives the logged `rows`, `total` and `nulls`.

Do not put real secrets or personal data in a bundle.

## Example: a stock count

The count job's filter was changed, and the next day's report came out low.

`alert.json`

```json
{"id": "a-1", "time": "2027-03-02T06:10:00Z", "component": "stock_report", "signal": "wrong_metric",
 "metric": "total", "observed": 20, "expected_range": [24, 30], "message": "Counted stock is low"}
```

`lineage.json`

```json
{"components": [
   {"id": "scans", "type": "table", "depends_on": []},
   {"id": "count_stock", "type": "job", "depends_on": ["scans"], "total_column": "quantity"},
   {"id": "stock_report", "type": "table", "depends_on": ["count_stock"]}],
 "coverage": {
   "scans": {"logs": "complete", "runs": "complete", "changes": "complete", "lineage": "complete"},
   "count_stock": {"logs": "complete", "runs": "complete", "changes": "complete", "lineage": "complete"},
   "stock_report": {"logs": "complete", "runs": "complete", "changes": "complete", "lineage": "complete"}}}
```

`runs.jsonl`

```json
{"id": "r-1", "time": "2027-03-01T06:00:00Z", "component": "count_stock", "status": "success", "rows": 4, "total": 27, "nulls": {}, "error": null}
{"id": "r-2", "time": "2027-03-02T06:00:00Z", "component": "count_stock", "status": "success", "rows": 2, "total": 20, "nulls": {}, "error": null}
```

`changes.jsonl`

```json
{"id": "c-1", "time": "2027-03-01T15:00:00Z", "component": "count_stock", "kind": "sql", "summary": "Skip near-empty bins", "object": "count_stock.sql", "old_file": "sql/count_stock_old.sql", "new_file": "sql/count_stock.sql", "event_id": "e-1"}
```

`logs/count_stock.log`

```
2027-03-02T06:00:00Z INFO run started
2027-03-02T06:00:04Z INFO run finished rows=2
```

`sql/count_stock_old.sql`

```sql
SELECT bin, quantity FROM scans WHERE scan_date = CAST($run_date AS DATE) AND quantity > 0
```

`sql/count_stock.sql`

```sql
SELECT bin, quantity FROM scans WHERE scan_date = CAST($run_date AS DATE) AND quantity > 5
```

`data/scans.csv`

```
scan_date,bin,quantity
2027-03-01,A,3
2027-03-01,B,8
2027-03-01,C,12
2027-03-01,D,4
2027-03-02,A,2
2027-03-02,B,9
2027-03-02,C,11
2027-03-02,D,5
```

## Scoring a folder of bundles

Write the expected answers to a file, keyed by bundle folder name:

```json
{"stock_count": {"verdict": "root_cause_found", "root_cause_change_id": "c-1",
                 "first_component": "count_stock", "forbidden_strings": []}}
```

| field | type | meaning |
|---|---|---|
| `verdict` | string | `root_cause_found`, `insufficient_evidence` or `false_alarm` |
| `root_cause_change_id` | string or null | the change that caused it, when a change did |
| `first_component` | string or null | where the fault started |
| `forbidden_strings` | list of strings | values that must not appear in any output, such as planted fake secrets |

```
python tests/score.py --incidents <folder> --expected <file> --no-baseline
```

The result is written to `out/score_<folder>.md`. Leave out `--no-baseline` to also score the model alone, which
needs Ollama.
