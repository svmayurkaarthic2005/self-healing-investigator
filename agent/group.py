"""Group related alerts into incidents; build the timeline and the downstream view. No model."""
from datetime import timedelta

from .causes import is_error
from .evidence import as_record
from .load import ts
from .severity import downstream
from .triage import closure, triage

WINDOW = timedelta(hours=2)  # alerts further apart than this are never linked


def _link(bundle, above, a, b):
    """(reason, certain) if two alerts belong together, else None."""
    if abs(ts(a["time"]) - ts(b["time"])) > WINDOW:
        return None
    ca, cb = a["component"], b["component"]
    if ca == cb:
        return f"{a['id']} and {b['id']} are on {ca}", True
    if ca in above[b["id"]]:
        return f"{ca} ({a['id']}) is upstream of {cb} ({b['id']})", True
    if cb in above[a["id"]]:
        return f"{cb} ({b['id']}) is upstream of {ca} ({a['id']})", True
    shared = sorted(above[a["id"]] & above[b["id"]])
    if not shared:
        return None
    sure = all(bundle["coverage"].get(c, {}).get("lineage") == "complete" for c in shared)
    note = "" if sure else "; lineage there is not declared complete"
    return f"{a['id']} and {b['id']} share upstream {', '.join(shared)}{note}", sure


def group(bundle):
    """One entry per incident, earliest first: its alerts, the one to investigate, and why they are together."""
    alerts = sorted(bundle["alerts"], key=lambda a: (ts(a["time"]), a["id"]))
    above = {a["id"]: set(closure({**bundle, "alert": a})) for a in alerts}
    groups = []
    for alert in alerts:
        found = {"alerts": [alert], "reasons": [], "certain": True}
        rest = []
        for other in groups:
            links = [x for b in other["alerts"] if (x := _link(bundle, above, b, alert))]
            if not links:
                rest.append(other)
                continue
            found["alerts"] += other["alerts"]
            found["reasons"] += other["reasons"] + [text for text, _ in links]
            found["certain"] &= other["certain"] and any(sure for _, sure in links)
        groups = rest + [found]

    out = []
    for g in groups:
        members = sorted(g["alerts"], key=lambda a: (ts(a["time"]), a["id"]))
        alerted = {a["component"] for a in members}
        # a real signal before a false alarm, then the most upstream component
        root = min(members, key=lambda a: (triage({**bundle, "alert": a})["false_alarm"],
                                           len(above[a["id"]] & alerted - {a["component"]}),
                                           ts(a["time"]), a["id"]))
        out.append({"alerts": [root] + [a for a in members if a is not root],
                    "grouping": "single" if len(members) == 1 else "certain" if g["certain"] else "uncertain",
                    "reasons": g["reasons"]})
    return sorted(out, key=lambda g: min((ts(a["time"]), a["id"]) for a in g["alerts"]))


def _line(record, alerts, runs):
    """One line per record, built from fields. Commit summaries and log text are left out."""
    if record["source"] == "alert":
        a = alerts[record["id"]]
        return f"alert: {a['metric']} observed {a['observed']}, expected {a['expected_range']}"
    if record["source"] == "runs":
        run = runs[record["id"]]
        category = (run.get("error") or {}).get("category")
        detail = f" ({category})" if category else f", rows {run.get('rows')}, total {run.get('total')}"
        return f"run {run['status']}{detail}"
    if record["source"] == "changes":
        return f"{record['kind']} change to {record['object'] or 'unnamed object'}"
    return f"{record['kind']} log line"


def timeline(bundle, alerts, admissible):
    """(timed, untimed): alerts and admissible records by time; records with no time, unordered."""
    by_alert = {a["id"]: a for a in alerts}
    runs = {r["id"]: r for r in bundle["runs"]}
    records = [r for r in admissible if r["source"] in ("alert", "logs", "runs", "changes")]
    timed = [{"time": r["time"], "component": r["component"], "source": r["source"], "id": r["id"],
              "line": _line(r, by_alert, runs)}
             for r in sorted(records, key=lambda r: (ts(r["time"]), r["id"]))]
    upstream = {c for a in alerts for c in closure({**bundle, "alert": a})}
    untimed = [{"component": x["component"], "source": source, "id": x["id"], "line": f"{source[:-1]} with no time"}
               for source, x in bundle.get("untimed", []) if x["component"] in upstream]
    return timed, untimed


def impact(bundle, alerts, start=None):
    """(entries, records): what sits below the component named as cause (the alert's if none is), and whether
    anything was seen there."""
    root = alerts[0]
    entries, records = [], []
    for name, path in downstream(start or root["component"], bundle["components"]).items():
        seen = [a["id"] for a in alerts if a["component"] == name]
        for source in ("logs", "runs"):
            for item in bundle[source]:
                if item["component"] == name and abs(ts(item["time"]) - ts(root["time"])) <= WINDOW:
                    record = as_record(source, item)
                    if is_error(record):
                        seen.append(record["id"])
                        # its own source name: these are not upstream evidence and never reach the model
                        records.append({**record, "source": f"downstream_{source}"})
        entries.append({"component": name, "path": path, "status": "observed" if seen else "possible",
                        "evidence": seen or [f"lineage:{name}"]})
    return entries, records
