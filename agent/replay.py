"""Replay a job's SQL on the bundle's small data to test candidates."""
import json
import re
import threading
from collections import Counter
from datetime import date, time
from decimal import Decimal

import duckdb

from .evidence import last_good_run, record
from .load import BundleError, note, ts
from .mask import NAMES, mask
from .triage import closure, in_range, observed_run, runs_of

NOTE = ("Replay is an approximate check on sample data in DuckDB. "
        "It does not prove behaviour in production.")
TOLERANCE = 1e-5  # 0.001 percent
TIME_LIMIT = 30  # seconds for one replay; bundle SQL may never finish
CATEGORIES = ((duckdb.BinderException, "schema"), (duckdb.CatalogException, "schema"),
              (duckdb.ConversionException, "data_quality"), (duckdb.ParserException, "sql"),
              (duckdb.PermissionException, "permission"))


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def connect(folder):
    """In-memory database holding the CSVs, then sealed: no files, no network, no setting changes."""
    con = duckdb.connect(config={"threads": 1, "memory_limit": "512MB"})
    for path in sorted((folder / "data").glob("*.csv")):
        if path.resolve().is_relative_to(folder):
            source = path.as_posix().replace("'", "''")
            note("read", f"data/{path.name}")
            try:
                con.execute(f"CREATE TABLE {quote(path.stem)} AS SELECT * FROM read_csv('{source}', header=true)")
            except duckdb.Error:
                con.close()
                raise BundleError(f"cannot read data/{mask(path.name)} as CSV") from None
            # without the tzdata package (a fresh venv) DuckDB cannot hand a zoned time back to Python
            for column, kind, *_ in con.execute(f"DESCRIBE {quote(path.stem)}").fetchall():
                if kind == "TIMESTAMP WITH TIME ZONE":
                    con.execute(f"ALTER TABLE {quote(path.stem)} ALTER {quote(column)} TYPE TIMESTAMP "
                                f"USING timezone('UTC', {quote(column)})")
    con.execute("SET enable_external_access=false")
    con.execute("SET lock_configuration=true")
    return con


def query(con, sql, day, into=None):
    """Run bundle SQL, which must be exactly one SELECT."""
    statements = con.extract_statements(sql)
    if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
        raise ValueError("only a single SELECT statement is allowed")
    params = {"run_date": day} if "run_date" in statements[0].named_parameters else None
    body = sql.strip().rstrip(";")
    note("query", into or "result")
    return con.execute(f"CREATE OR REPLACE TABLE {quote(into)} AS\n{body}" if into else body, params)


def describe(error):
    category = next((name for kind, name in CATEGORIES if isinstance(error, kind)), "other")
    line = str(error).splitlines()[0]
    # messages quote data values: in single quotes, or outside a schema error in double quotes too
    for mark in ("'",) if category == "schema" else ("'", '"'):
        line = re.sub(f"{mark}(?:.*{mark}|.*)", f"{mark}[value]{mark}", line)
    text = mask(line)
    column = re.search(r'[Cc]olumn(?: named)? "([^"]+)"', text)
    return {"category": category, "column": column.group(1) if column else None, "text": text}


def execute(bundle, target, sqls, day):
    """Run the upstream jobs, then the target job. Returns rows/nulls/total, or an error.

    "output" holds (column names, rows), unmasked: the caller takes it out before the result goes anywhere.
    """
    components = bundle["components"]
    note("replay", target)
    con = connect(bundle["folder"])
    done = set()

    def build(name):
        if name in done:
            return
        done.add(name)
        for up in components.get(name, {}).get("depends_on", []):
            build(up)
        if name != target and name in sqls:
            for table, info in components.items():
                if info["type"] == "table" and name in info["depends_on"]:
                    query(con, sqls[name], day, into=table)

    finished, timed_out = threading.Event(), threading.Event()

    def watch():  # interrupt until the work ends: one that lands between two queries is lost
        wait = TIME_LIMIT
        while not finished.wait(wait):
            timed_out.set()
            con.interrupt()  # an interrupted query is a duckdb.Error below
            wait = 0.2

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        build(target)
        cursor = query(con, sqls[target], day)
        columns = [mask(d[0]) for d in cursor.description]
        rows = cursor.fetchall()
        total_column = components[target].get("total_column")
        total = sum(r[columns.index(total_column)] or 0 for r in rows) if total_column else len(rows)
        nulls = {c: sum(r[i] is None for r in rows) for i, c in enumerate(columns)}
        return {"rows": len(rows), "nulls": {c: n for c, n in nulls.items() if n}, "total": round(float(total), 9),  # drops float noise only
                "output": (columns, [tuple(map(plain, r)) for r in rows])}
    except (duckdb.Error, ValueError, TypeError) as e:
        return {"error": describe(e), **({"timed_out": True} if timed_out.is_set() else {})}
    finally:
        finished.set()
        watcher.join()  # never interrupt a closed connection
        con.close()


def plain(value):
    """A value that rows can be compared and counted by."""
    if isinstance(value, float) and value != value:
        return "NaN"
    return json.dumps(value, default=str) if isinstance(value, (list, dict)) else value


def logged(run):
    if run["status"] == "failed":
        error = run.get("error") or {}
        return {"error": {"category": error.get("category"), "column": error.get("column")}}
    return {"rows": run["rows"], "nulls": {c: n for c, n in (run.get("nulls") or {}).items() if n},
            "total": run["total"]}


def differences(want, got):
    """Rows and nulls exact, total within tolerance; failures need the same category and column."""
    if "error" in want or "error" in got:
        a, b = want.get("error") or {}, got.get("error") or {}
        same = a and b and (a["category"], a["column"]) == (b["category"], b["column"])
        return [] if same else [f"error: logged {a or 'none'}, replayed {b or 'none'}"]
    diffs = [f"{k}: logged {want[k]}, replayed {got[k]}" for k in ("rows", "nulls") if want[k] != got[k]]
    if abs(want["total"] - got["total"]) > TOLERANCE * abs(want["total"]):
        diffs.append(f"total: logged {want['total']}, replayed {got['total']}")
    return diffs


def missing_input(bundle, target, sqls):
    """An upstream table that has neither a CSV nor a job that can produce it, or None."""
    components, queue = bundle["components"], [target]
    for name in queue:
        info = components.get(name, {})
        produced = any(up in sqls for up in info.get("depends_on", []))
        if info.get("type") == "table" and not produced and not (bundle["folder"] / "data" / f"{name}.csv").is_file():
            return name
        queue += [u for u in info.get("depends_on", []) if u not in queue]
    return None


# what counts as a jump between the last good day and the failing day. Alert ranges in the bundles allow 10 to 20
# percent, and on a few hundred rows an ordinary day moves a null share by one or two points.
# ponytail: fixed thresholds; a table with a weekly cycle would need the same weekday compared
ROWS_JUMP = 0.2  # the day's row count moved by a fifth or more
NULL_JUMP = 0.1  # a column's empty share rose by ten points or more
MIN_ROWS = 20  # below this, one row moves a share too far to mean anything


def date_column(con, table, sql):
    """The column the SQL filters by $run_date, else the only date or time column; None if that is not clear."""
    columns = {row[0]: row[1] for row in con.execute(f"DESCRIBE {quote(table)}").fetchall()}
    for text in sql:
        for name in re.findall(r"(\w+)(?:\s+AS\s+\w+\s*\))?\s*[<>]?=\s*(?:CAST\s*\(\s*)?\$run_date", text, re.I):
            if name in columns:
                return name, list(columns)
    dated = [name for name, kind in columns.items() if kind.startswith(("DATE", "TIMESTAMP"))]
    return (dated[0] if len(dated) == 1 else None), list(columns)


def compare_days(bundle):
    """(evidence records of jumps, what could not be compared) for the tables upstream of the alert.

    Only counts, shares and masked column names leave the CSVs.
    """
    bad = observed_run(bundle)
    good = bad and last_good_run(bundle, bad["component"], bad)
    tables = [c for c in closure(bundle) if (bundle["folder"] / "data" / f"{c}.csv").is_file()]
    if not tables:
        return [], []
    if not good:
        return [], ["rows of upstream tables by day: there is no earlier good run to compare against"]
    days = [ts(run["time"]).date().isoformat() for run in (good, bad)]
    if days[0] == days[1]:
        return [], ["rows of upstream tables by day: the last good run and the failing run are on the same day"]
    records, unable = [], []
    con = connect(bundle["folder"])
    try:
        for table in tables:
            column, columns = date_column(con, table, bundle["sql"].values())
            if not column:
                unable.append(f"rows of {table} by day: no date column found, so they could not be compared")
                continue
            counts = ", ".join(["count(*)", *(f"count({quote(c)})" for c in columns)])
            note("query", table)
            try:
                (before, *had), (after, *has) = [con.execute(
                    f"SELECT {counts} FROM {quote(table)} WHERE CAST({quote(column)} AS DATE) = CAST(? AS DATE)",
                    [day]).fetchone() for day in days]
            except duckdb.Error as e:
                unable.append(f"rows of {table} by day could not be compared: {describe(e)}")
                continue
            jumps, emptied = [], []
            if before >= MIN_ROWS and abs(after - before) / before >= ROWS_JUMP:
                jumps.append(f"rows went from {before} to {after}")
            if before >= MIN_ROWS and after >= MIN_ROWS:
                for name, a, b in zip(columns, had, has):
                    was, now = 1 - a / before, 1 - b / after
                    if now - was >= NULL_JUMP:
                        jumps.append(f"{mask(name)} is empty in {now:.1%} of {after} rows, against {was:.1%} of {before}")
                        emptied.append(name)
            if jumps:
                safe = lambda name: re.sub(r"[^A-Za-z0-9_.-]", "_", mask(name))  # the query gets pasted
                when = f"CAST({quote(safe(column))} AS DATE)"
                empties = "".join(f", count(*) - count({quote(c)}) AS {quote('empty_' + c)}"
                                  for c in map(safe, emptied))
                records.append({**record(f"compare:{table}", "data", table, bad["time"], None, "day_comparison", None,
                                         f"{table} on {days[1]} against {days[0]}: {'; '.join(jumps)}"),
                                "query": f"SELECT {when} AS day, count(*) AS rows{empties} FROM "
                                         f"read_csv_auto('data/{safe(table)}.csv') GROUP BY 1 ORDER BY 1;"})
    finally:
        con.close()
    return records, unable


def replay(bundle, records, found, kept=None):
    """Return (report section, evidence records, {candidate id: confirmed|refuted|not_run}).

    kept, if given, receives the output rows of both baselines and of every revert, for measure().
    """
    kept = {} if kept is None else kept
    section = {"status": "not_run", "reason": None, "note": NOTE, "baselines": {}, "reverts": []}
    results = {c["id"]: "not_run" for c in found}

    def skip(reason):
        section["reason"] = reason
        return section, [], results

    admissible = {r["id"] for r in records}
    changed = [c for c in bundle["changes"] if c["id"] in admissible and "old_text" in c and "new_text" in c]
    if not found or not changed:
        return skip("no candidate changes SQL held in the bundle")
    by_component = {c["component"]: c for c in changed}
    if len(by_component) < len(changed):
        return skip("more than one SQL change on a component; they cannot be reverted one at a time")

    bad_run = observed_run(bundle)
    target = bad_run and bad_run["component"]
    good_run = last_good_run(bundle, target, bad_run) if bad_run else None
    if bad_run and not good_run:
        # the range is the alerted day's, and an earlier day can rightly fall outside it. The run before the SQL changed
        # still shows whether the replay is faithful; whether a revert mends the alerted day is judged on that day alone
        first = min(ts(c["time"]) for c in changed)
        good_run = next((r for r in reversed(runs_of(bundle, target)[:-1])
                         if r["status"] == "success" and ts(r["time"]) < first), None)
        section["earlier_run_outside_range"] = bool(good_run)
    if not good_run:
        return skip("no failing run with an earlier good run to compare against")

    current = {name: bundle["sql"][f"sql/{name}.sql"] for name in bundle["components"]
               if f"sql/{name}.sql" in bundle["sql"]}
    old = {**current, **{n: c["old_text"] for n, c in by_component.items()}}
    new = {**current, **{n: c["new_text"] for n, c in by_component.items()}}
    if target not in new:
        return skip(f"no SQL for {target} in the bundle")
    if absent := missing_input(bundle, target, new):
        return skip(f"no data for input {absent}")

    outputs = {}
    for label, run, sqls in (("good", good_run, old), ("bad", bad_run, new)):
        outputs[label] = execute(bundle, target, sqls, ts(run["time"]).date().isoformat())
        kept[label] = outputs[label].pop("output", None)
        diffs = differences(logged(run), outputs[label])
        section["baselines"][label] = {"run_id": run["id"], "logged": logged(run), "replayed": outputs[label],
                                       "match": not diffs, "differences": diffs}
    if any(not b["match"] for b in section["baselines"].values()):
        section["status"] = "replay_rejected"
        return skip("a baseline does not match its logged run, so replay is not used as evidence")

    section["status"] = "ran"
    evidence = []
    for label, base in section["baselines"].items():
        base["id"] = f"replay:{label}"
        evidence.append(record(base["id"], "replay", target, bad_run["time"], None, "baseline_match", None,
                               f"{label} baseline matches {base['run_id']}: {json.dumps(base['replayed'])}"))

    alert = bundle["alert"]
    metric, bounds = alert["metric"], alert["expected_range"]
    day = ts(bad_run["time"]).date().isoformat()
    for candidate in found:
        mine = [c for c in changed if c["id"] in candidate["evidence"]]
        entry = {"candidate": candidate["id"], "status": "not_run", "reason": None, "replayed": None}
        section["reverts"].append(entry)
        if not mine:
            entry["reason"] = "this candidate has no SQL to revert"
            continue
        got = execute(bundle, target, {**new, **{c["component"]: c["old_text"] for c in mine}}, day)
        kept[candidate["id"]] = got.pop("output", None)
        entry["replayed"] = got
        if got.get("timed_out"):  # says nothing about the change, for or against
            entry["reason"] = f"replay did not finish within {TIME_LIMIT} seconds"
            continue
        if "error" not in got and metric not in got:
            entry["reason"] = f"replay cannot measure {metric}"
            continue
        good = "error" not in got and in_range(got[metric], bounds) and got != outputs["bad"]
        entry["status"] = results[candidate["id"]] = "confirmed" if good else "refuted"
        entry["expected_range"], entry["metric"] = bounds, metric
        entry["id"] = f"replay:revert:{candidate['id']}"
        evidence.append(record(entry["id"], "replay", target, bad_run["time"], candidate["id"], entry["status"], None,
                               f"reverting only {candidate['id']} gives {json.dumps(got)}; expected {metric} in {bounds}"))
        candidate["evidence"] = candidate["evidence"] + ["replay:good", "replay:bad", entry["id"]]
    return section, evidence, results


SAMPLES = 5  # rows shown for each of added, removed and changed
# columns hidden in sample rows whatever their values look like: no pattern can tell a person's name from a word
HIDDEN = re.compile(rf"(?:{'|'.join(NAMES.values())}|(?P<personal>name|e?mail|phone|mobile|address|ssn|dob|birth_?date))$",
                    re.I)


# identity and birth columns, wherever the words sit in the name (nationalId is read as national_id)
PERSONAL = re.compile(r"birth|passport|aadha?ar|social_?security|(?<![a-z])(?:dob|bday|born|ssn|iban)(?![a-z])|"
                      r"(?:national|tax|voter|licen[cs]e)_?(?:id|no|num)|(?:account|card)_?(?:no|num)")
# what a column counts: the last word of its name (before a unit), unless a contact or id word is there too
QUANTITIES = set("count cnt total sum amount amt rows revenue sales price cost bytes size qty quantity volume balance".split())
UNITS = set("cents paise usd inr eur gbp".split())
IDENTIFIERS = set("id no num number phone mobile contact ref msisdn tel".split())
LONG = 10 ** 8  # nine digits or more can be an identity, phone or account number, unless the column counts something
# ponytail: a date of birth under another column name and under 10 years old still shows
OLD = 10  # years: a date this far before the run is more likely a birth date than part of the run


def counts(words):
    """Whether a column counts something: it opens with total, sum or count, or ends with a quantity word."""
    found = re.findall(r"[a-z]+", words)
    if not found or IDENTIFIERS.intersection(found):
        return False
    last = found[:-1] if found[-1] in UNITS else found
    return found[0] in ("total", "sum", "count") or bool(last) and last[-1] in QUANTITIES


def shown(columns, row, day=None):
    """A sample row of the run on `day`. Short numbers, recent dates and empty values show; no text does, as any of
    it could be a name."""
    def one(column, value):
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", column).lower()
        if value is not None and (found := HIDDEN.search(column)):
            return "[MASKED:personal]" if found["personal"] else "[MASKED:secret]"
        if value is not None and PERSONAL.search(words):
            return "[MASKED:personal]"
        if value is None or isinstance(value, bool) or value == "NaN":
            return value
        if isinstance(value, (int, float, Decimal)):
            if abs(value) >= LONG and not counts(words):
                return "[MASKED:number]"
            return str(value) if isinstance(value, Decimal) else value
        if isinstance(value, date):  # a timestamp is one too
            return str(value) if day and value.year >= day.year - OLD else "[MASKED:date]"
        if isinstance(value, time):
            return str(value)
        marked = mask(str(value))  # say which kind of secret it was, when the whole value is one
        return marked if re.fullmatch(r"\[MASKED:\w+\]", marked) else "[MASKED:text]"

    return [one(c, v) for c, v in zip(columns, row)]


def first_of(rows, wanted):
    """Up to SAMPLES rows of `rows`, in order, that are among the wanted counts."""
    left, found = Counter(wanted), []
    for row in rows:
        if len(found) < SAMPLES and left[row]:
            left[row] -= 1
            found.append(row)
    return found


def key_column(columns, rows, other_columns, other_rows):
    """The first column ending _id that is filled and unique in both outputs, or None."""
    for name in columns:
        if name.lower().endswith("_id") and name in other_columns:
            values = [[r[cols.index(name)] for r in got] for cols, got in ((columns, rows), (other_columns, other_rows))]
            if all(None not in v and len(set(v)) == len(v) for v in values):
                return name
    return None


def column_changes(before, after):
    """(added, removed, renamed) going from one column list to the other; renamed is the same place, a new name."""
    added = [c for c in after if c not in before]
    removed = [c for c in before if c not in after]
    renamed = [[a, b] for a, b in zip(before, after) if len(before) == len(after) and a in removed and b in added]
    return ([c for c in added if c not in [b for _, b in renamed]],
            [c for c in removed if c not in [a for a, _ in renamed]], renamed)


def not_checked(bundle, component):
    """Jobs downstream of the changed component for which the bundle holds no SQL."""
    components, queue = bundle["components"], [component]
    for up in queue:
        queue += [n for n, info in components.items() if up in info.get("depends_on", []) and n not in queue]
    have = {c["component"] for c in bundle["changes"] if "new_text" in c}
    return [n for n in queue[1:] if components[n].get("type") == "job" and f"sql/{n}.sql" not in bundle["sql"]
            and n not in have]


def measure(bundle, replayed, kept, winner):
    """What reverting the winner's SQL would change, for the reviewer. It never touches the verdict."""
    def stop(status, reason):
        return {"status": status, "reason": reason, "note": NOTE}

    if replayed["status"] == "replay_rejected":
        why = "; ".join(f"{label} baseline {b['run_id']}: {', '.join(b['differences'])}"
                        for label, b in replayed["baselines"].items() if b["differences"])
        return stop("failed", f"a baseline does not match its logged run ({why})")
    change = winner and next((c for c in bundle["changes"] if c["id"] == winner.get("change_id")), None)
    if not change or "old_text" not in change:
        return stop("not_measured", "the fix is not a SQL revert" if winner else "no fix is proposed")
    entry = next((r for r in replayed["reverts"] if r["candidate"] == winner["id"] and r["replayed"]), None)
    if replayed["status"] != "ran" or not entry:
        return stop("not_measured", f"replay did not run: {replayed['reason']}")
    if "error" in entry["replayed"]:
        return stop("failed", f"the reverted SQL raised an error: {entry['replayed']['error']['text']}")

    good, bad = replayed["baselines"]["good"], replayed["baselines"]["bad"]
    run = next((r for r in bundle["runs"] if r["id"] == bad["run_id"]), {})
    columns, rows = kept[winner["id"]]
    good_columns = kept["good"][0]
    current = bad["replayed"]
    reverted = {**entry["replayed"], "columns": columns}
    last_good = {"run_id": good["run_id"], **good["logged"], "columns": good_columns}
    if replayed.get("earlier_run_outside_range"):
        last_good["outside_range"] = True
    found = {"status": "measured", "note": NOTE, "change_id": change["id"],
             "component": run.get("component", change["component"]), "day": str(run.get("time", ""))[:10],
             "current": current, "reverted": reverted, "last_good": last_good, "samples": {}}

    if "error" in current:  # nothing to diff against, so hold the reverted output against the last good one
        before = good_columns
        found["row_diff"] = ("skipped: the failing run produced no output, so the reverted output is compared with "
                             "the last good run")
    else:
        before, had = kept["bad"]
        found["current"] = {**current, "columns": before}
        added, removed = Counter(rows) - Counter(had), Counter(had) - Counter(rows)
        key = key_column(before, had, columns, rows)
        changed = []
        if key:
            new = {r[columns.index(key)]: r for r in rows}
            changed = [(r, new[r[before.index(key)]]) for r in had
                       if r[before.index(key)] in new and new[r[before.index(key)]] != r]
        day = date.fromisoformat(found["day"]) if found["day"] else None
        found |= {"rows_added": sum(added.values()), "rows_removed": sum(removed.values()), "key": key or "",
                  "rows_changed": len(changed) if key else "not counted: no column ending _id is unique in both",
                  "samples": {"added": [shown(columns, r, day) for r in first_of(rows, added)],
                              "removed": [shown(before, r, day) for r in first_of(had, removed)],
                              "changed": [{"current": shown(before, a, day), "reverted": shown(columns, b, day),
                                           "differs": [c for c in columns if c in before  # hidden text looks alike
                                                       and a[before.index(c)] != b[columns.index(c)]]}
                                          for a, b in changed[:SAMPLES]]}}
    found["columns_added"], found["columns_removed"], found["columns_renamed"] = column_changes(before, columns)

    size, nulls = reverted["rows"], reverted["nulls"]
    warnings = [f"{c} is empty in every row of the reverted output" for c in columns
                if size and nulls.get(c) == size
                and not (last_good["rows"] and last_good["nulls"].get(c) == last_good["rows"])]
    if columns != good_columns:
        warnings.append(f"the reverted columns ({', '.join(columns)}) differ from the last good output "
                        f"({', '.join(good_columns)})")
    found["warnings"] = warnings
    found["not_checked"] = not_checked(bundle, change["component"])
    return found
