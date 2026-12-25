"""Replay a job's SQL on the bundle's small data to test candidates."""
import json
import re
import threading

import duckdb

from .evidence import last_good_run, record
from .load import BundleError, note, ts
from .mask import mask
from .triage import in_range, observed_run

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
    text = mask(str(error).splitlines()[0])  # messages can quote data values
    column = re.search(r'[Cc]olumn(?: named)? "([^"]+)"', text)
    category = next((name for kind, name in CATEGORIES if isinstance(error, kind)), "other")
    return {"category": category, "column": column.group(1) if column else None, "text": text}


def execute(bundle, target, sqls, day):
    """Run the upstream jobs, then the target job. Returns rows/nulls/total, or an error."""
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

    timer = threading.Timer(TIME_LIMIT, con.interrupt)  # an interrupted query is a duckdb.Error below
    timer.daemon = True
    timer.start()
    try:
        build(target)
        cursor = query(con, sqls[target], day)
        columns = [mask(d[0]) for d in cursor.description]
        rows = cursor.fetchall()
        total_column = components[target].get("total_column")
        total = sum(r[columns.index(total_column)] or 0 for r in rows) if total_column else len(rows)
        nulls = {c: sum(r[i] is None for r in rows) for i, c in enumerate(columns)}
        return {"rows": len(rows), "nulls": {c: n for c, n in nulls.items() if n}, "total": round(float(total), 9)}  # drops float noise only
    except (duckdb.Error, ValueError, TypeError) as e:
        return {"error": describe(e)}
    finally:
        timer.cancel()
        timer.join()  # never interrupt a closed connection
        con.close()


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


def replay(bundle, records, found):
    """Return (report section, evidence records, {candidate id: confirmed|refuted|not_run})."""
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
        entry["replayed"] = got
        if "error" not in got and metric not in got:
            entry["reason"] = f"replay cannot measure {metric}"
            continue
        good = "error" not in got and in_range(got[metric], bounds) and got != outputs["bad"]
        entry["status"] = results[candidate["id"]] = "confirmed" if good else "refuted"
        entry["expected_range"] = bounds
        entry["id"] = f"replay:revert:{candidate['id']}"
        evidence.append(record(entry["id"], "replay", target, bad_run["time"], candidate["id"], entry["status"], None,
                               f"reverting only {candidate['id']} gives {json.dumps(got)}; expected {metric} in {bounds}"))
        candidate["evidence"] = candidate["evidence"] + ["replay:good", "replay:bad", entry["id"]]
    return section, evidence, results
