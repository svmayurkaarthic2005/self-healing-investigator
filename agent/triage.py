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


def doubt(bundle, run):
    """What else about this run is far from earlier ones, so that a normal alerted number does not settle it."""
    if not run or run["status"] != "success":
        return None
    day = ts(run["time"]).date()
    past = [r for r in runs_of(bundle, run["component"]) if r["status"] == "success" and ts(r["time"]).date() < day]
    same_day = [r for r in past if ts(r["time"]).weekday() == day.weekday()]
    past = same_day if len(same_day) >= 2 else past
    ran = [ts(r["time"]) for r in runs_of(bundle, run["component"])]
    gaps = [b - a for a, b in zip(ran, ran[1:]) if a < ts(run["time"])]
    # longer than any wait between its runs so far, so weekends and weekly jobs are not stale
    if len(gaps) >= 2 and ran[-1] == ts(run["time"]) and ts(bundle["alert"]["time"]) - ran[-1] > 1.5 * max(gaps):
        return f"a current reading of {run['component']}: its last run, {run['id']}, is old next to how often it ran"
    if len(past) < 2:
        return None
    for column, count in sorted((run.get("nulls") or {}).items()):
        usual = max((r.get("nulls") or {}).get(column, 0) for r in past)
        if count > 2 * usual + 0.1 * (run.get("rows") or 0):
            return f"why {column} is empty in {count} rows of {run['id']}, at most {usual} in earlier runs"
    for key in ("rows", "total"):
        values = [r[key] for r in past if r.get(key) is not None]
        # ponytail: half the lowest to one and a half times the highest; a learned band if real history allows
        if key != bundle["alert"]["metric"] and values and run.get(key) is not None and min(values) >= 0 \
                and not in_range(run[key], (0.5 * min(values), 1.5 * max(values))):
            return f"why {run['id']} has {key}={run[key]} when earlier runs had {min(values)} to {max(values)}"
    return None


def triage(bundle):
    result = judge(bundle)
    if result["false_alarm"]:
        result["doubt"] = doubt(bundle, observed_run(bundle))
    return result


def judge(bundle):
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
