"""Classify the abnormal signal: is it a false alarm?"""
from .load import ts


def closure(bundle):
    """The alert component and everything it depends on, nearest first."""
    order = [bundle["alert"]["component"]]
    for component in order:  # the list grows while we walk it
        for up in bundle["components"].get(component, {}).get("depends_on", []):
            if up not in order:
                order.append(up)
    return order


def runs_of(bundle, component):
    """Runs of one component up to the alert, oldest first."""
    end = ts(bundle["alert"]["time"])
    return sorted((r for r in bundle["runs"] if r["component"] == component and ts(r["time"]) <= end),
                  key=lambda r: (ts(r["time"]), r["id"]))


def observed_run(bundle):
    """The run that produced the signal: nearest latest run that failed or shows the observed value."""
    alert = bundle["alert"]
    latest = [runs[-1] for c in closure(bundle) if (runs := runs_of(bundle, c))]
    for run in latest:
        if run["status"] == "failed" or run.get(alert["metric"]) == alert["observed"]:
            return run
    return latest[0] if latest else None


def in_range(value, bounds):
    return value is not None and bounds[0] <= value <= bounds[1]


def triage(bundle):
    alert, run = bundle["alert"], observed_run(bundle)
    ids = [alert["id"]] + ([run["id"]] if run else [])
    if run and run["status"] == "failed":
        return {"false_alarm": False, "evidence": ids, "reason": "the run failed"}
    if in_range(alert["observed"], alert["expected_range"]):
        return {"false_alarm": True, "evidence": ids, "reason": "the observed value is inside the expected range"}
    if run:
        day = ts(run["time"]).weekday()
        peers = [r for r in runs_of(bundle, run["component"])
                 if ts(r["time"]).date() < ts(run["time"]).date() and r["status"] == "success"
                 and ts(r["time"]).weekday() == day
                 and r.get(alert["metric"]) is not None]
        # ponytail: plain min..max of past same-weekday runs; needs a tolerance band on noisy data
        if len(peers) >= 2:
            values = [r[alert["metric"]] for r in peers]
            if in_range(alert["observed"], (min(values), max(values))):
                return {"false_alarm": True, "evidence": ids + [r["id"] for r in peers],
                        "reason": "the observed value is within the spread of earlier runs on the same weekday"}
    return {"false_alarm": False, "evidence": ids, "reason": "the observed value is outside the expected range"}
