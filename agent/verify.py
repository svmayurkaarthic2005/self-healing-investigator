"""Check a later export against a report: did the alerted numbers come back? Read-only, no model."""
from .load import load, ts
from .triage import in_range


def _check(later, component, since, alert=None):
    """(outcome, what was seen) for the latest run of one component after `since`."""
    if any(source == "runs" and x.get("component") == component for source, x in later["untimed"]):
        return "cannot_tell", "a run with no time cannot be placed"
    runs = [r for r in later["runs"] if r["component"] == component and ts(r["time"]) > ts(since)]
    if not runs:
        return "cannot_tell", "no run after the alert in this export"
    run = max(runs, key=lambda r: (ts(r["time"]), r["id"]))
    if run["status"] != "success":
        return "not_recovered" if run["status"] == "failed" else "cannot_tell", f"{run['id']} {run['status']}"
    if not alert:
        return "recovered", f"{run['id']} succeeded"
    value = run.get(alert["metric"])
    if value is None:
        return "cannot_tell", f"{run['id']} has no {alert['metric']}"
    seen = f"{run['id']} {alert['metric']} {value}, expected {alert['expected_range']}"
    return "recovered" if in_range(value, alert["expected_range"]) else "not_recovered", seen


def verify(package, folder):
    """{"outcome", "checks"} for every alerted component and everything the report put downstream."""
    if package["verdict"] == "false_alarm":
        raise ValueError("nothing to check: the report found no fault")
    later = load(folder)
    hashes = [{x["file"]: x["sha256"] for x in inputs}.get("alert.json") for inputs in (package["inputs"], later["inputs"])]
    if hashes[0] != hashes[1]:  # or a widened expected range would pass a broken number
        raise ValueError("this export's alert.json differs from the one the report was built on")
    alerts = [a for a in later["alerts"] if a["id"] in package["grouping"]["alerts"]]
    wanted = [(a["component"], a["time"], a) for a in alerts]
    first = min((a["time"] for a in alerts), key=ts)
    wanted += [(d["component"], first, None) for d in package["downstream_impact"]
               if d["component"] not in {a["component"] for a in alerts}]
    checks = []
    for component, since, alert in wanted:
        outcome, seen = _check(later, component, since, alert)
        checks.append({"component": component, "outcome": outcome, "seen": seen})
    found = {c["outcome"] for c in checks}
    return {"outcome": next((o for o in ("not_recovered", "cannot_tell") if o in found), "recovered"), "checks": checks}
