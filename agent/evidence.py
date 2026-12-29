"""Gather admissible evidence records in one pass."""
import json
import re
from datetime import timedelta

from .load import SOURCES, ts
from .triage import closure, in_range, observed_run, runs_of


def hide(bundle, source):
    """Return the bundle with one source withheld and its coverage marked missing."""
    if not source:
        return bundle
    coverage = {c: {**bundle["coverage"].get(c, {}), source: "missing"} for c in bundle["components"]}
    if source == "lineage":
        components = {c: {**v, "depends_on": []} for c, v in bundle["components"].items()}
        return {**bundle, "components": components, "coverage": coverage}
    return {**bundle, source: [], "coverage": coverage}


def record(rid, source, component, time, event_id, kind, obj, text):
    return {"id": rid, "source": source, "component": component, "time": time,
            "event_id": event_id, "kind": kind, "object": obj, "text": text}


def as_record(source, item):
    if source == "logs":
        return record(item["id"], source, item["component"], item["time"], None, item["level"], None, item["text"])
    if source == "changes":
        return record(item["id"], source, item["component"], item["time"], item.get("event_id"),
                      item["kind"], item.get("object"), item["summary"])
    error = item.get("error") or {}
    text = (f"status={item['status']} rows={item.get('rows')} total={item.get('total')} "
            f"nulls={json.dumps(item.get('nulls') or {}, sort_keys=True)}")
    if error:
        text += f" error={error.get('category')}: {error.get('text')}"
    return record(item["id"], source, item["component"], item["time"], None,
                  item["status"], error.get("column"), text)


def alert_record(alert):
    text = (f"{alert['message']}: {alert['metric']} observed {alert['observed']}, "
            f"expected {alert['expected_range']}")
    return record(alert["id"], "alert", alert["component"], alert["time"], None,
                  alert["signal"], alert["metric"], text)


def last_good_run(bundle, component, observed):
    """The last successful run before the component's latest one, or None."""
    alert = bundle["alert"]
    for run in reversed(runs_of(bundle, component)[:-1]):
        # where the signal shows, a "successful" run with a wrong value is not a good run
        value = run.get(alert["metric"])
        wrong = (observed and component == observed["component"]
                 and not (isinstance(value, (int, float)) and in_range(value, alert["expected_range"])))
        if run["status"] == "success" and not wrong:
            return run
    return None


LOG_WINDOW = timedelta(minutes=10)  # how long after a run its own log lines may appear
# not followed by more digits, so "rows=5,234" and "total=1.2e5" are skipped rather than misread
NUMBER = r"=(-?\d+(?:\.\d+)?)(?![\w]|[.,]\d)"


def conflicts(records):
    """[{type, records: [run id, log id], component, text}] where a run record and its own log disagree."""
    runs = sorted((r for r in records if r["source"] == "runs"), key=lambda r: (ts(r["time"]), r["id"]))
    logs = sorted((r for r in records if r["source"] == "logs"), key=lambda r: (ts(r["time"]), r["id"]))
    found = []
    for run in runs:
        start = ts(run["time"])
        later = [ts(r["time"]) for r in runs if r["component"] == run["component"] and ts(r["time"]) > start]
        values = re.match(r"status=\S+ rows=(\S+) total=(\S+) ", run["text"])
        have = dict(zip(("rows", "total"), values.groups())) if values else {}
        for line in logs:
            t = ts(line["time"])
            if line["component"] != run["component"] or not start <= t <= start + LOG_WINDOW \
                    or (later and t >= later[0]):
                continue
            both = [run["id"], line["id"]]

            def add(kind, text):
                found.append({"type": kind, "records": both, "component": run["component"], "text": text})

            for name in ("rows", "total"):
                for said in re.findall(rf"\b{name}{NUMBER}", line["text"]):
                    if have.get(name) in (None, "None"):
                        continue
                    a, b = float(have[name]), float(said)
                    if abs(a - b) > (0 if name == "rows" else 1e-5 * abs(a)):
                        add("numbers", f"{run['id']} says {name}={have[name]}; {line['id']} says {name}={said}")
            if run["kind"] == "success" and line["kind"] in ("ERROR", "CRITICAL", "FATAL"):
                add("status", f"{run['id']} says status=success; {line['id']} is a {line['kind']} line")
    return found


def gather(bundle):
    """Records from upstream components, after each one's last good run and not after the failure."""
    components, observed = closure(bundle), observed_run(bundle)
    good = {c: ts(r["time"]) if (r := last_good_run(bundle, c, observed)) else None for c in components}
    alerted = ts(bundle["alert"]["time"])
    failed = ts(observed["time"]) if observed else alerted
    records = []
    for source in SOURCES:
        # logs report the failure, so they may run up to the alert; runs and changes may not
        end = alerted if source == "logs" else failed
        for item in bundle[source]:
            c, t = item["component"], ts(item["time"])
            if c in good and t <= end and (good[c] is None or t > good[c]):
                records.append(as_record(source, item))
    # ponytail: a log line stamped like a change on the same component is taken as its echo
    changed = {(r["component"], ts(r["time"])): r["event_id"] for r in records if r["source"] == "changes"}
    for r in records:
        if r["source"] == "logs":
            r["event_id"] = changed.get((r["component"], ts(r["time"])))
    records.sort(key=lambda r: (ts(r["time"]), r["id"]))
    return records, {c: bundle["coverage"].get(c, {}) for c in components}
