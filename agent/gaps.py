"""Name the evidence that is missing, and say whether it could change the answer."""
import re
from datetime import timedelta

from .causes import analyze, rank, verdict
from .evidence import last_good_run
from .load import ts
from .triage import observed_run

# One read-only command per source. Printed for the engineer, never executed.
QUERIES = {
    "changes": "SELECT * FROM change_history WHERE component = '{c}' "
               "AND changed_at > '{start}' AND changed_at <= '{end}' ORDER BY changed_at;",
    "runs": "SELECT * FROM job_runs WHERE component = '{c}' "
            "AND started_at > '{start}' AND started_at <= '{end}' ORDER BY started_at;",
    "logs": "gcloud logging read 'labels.component=\"{c}\" AND severity>=WARNING "
            "AND timestamp>\"{start}\" AND timestamp<=\"{end}\"'",
}


def basis(verdict, winner, ranked, coverage, doubt=None):
    """What the answer rests on: a cause that was tested or one that only the records support; or why there is none."""
    if doubt:
        return {"kind": "doubtful", "text": "The alerted number looks normal, but the rest of what is known about the "
                                            "run does not settle it, so this is not called a false alarm."}
    if verdict == "false_alarm":
        return {"kind": "value_checked", "text": "The value was compared with what is normal; no cause was looked for."}
    if verdict == "root_cause_found":
        if winner["replay"] == "confirmed":
            return {"kind": "tested", "text": "Tested on sample data: with this change undone, the number returns to "
                                              "its expected range. That is not proof for production."}
        return {"kind": "records_only", "text": "Not tested: the records support this cause, but the failure was not "
                                                "reproduced and nothing was undone to see it go away."}
    if any(status != "complete" for sources in coverage.values() for status in sources.values()):
        return {"kind": "not_seen", "text": "Some evidence could not be seen, so no cause can be named."}
    old = next((c for c in ranked if c.get("flags", {}).get("already_there")), None)
    if old:
        return {"kind": "contradicted", "text": f"The symptom was already there before {old['id']} "
                                                f"({old['flags']['already_there']}), so that change did not start it, "
                                                "and nothing else is supported."}
    unknown = next((c for c in ranked if c.get("unknown_kind")), None)
    if unknown:
        return {"kind": "located", "text": f"It failed at {unknown['component']}, but the error there is of no known "
                                           "kind. Where it failed is known; why is not."}
    if any(c["confidence"] != "insufficient" for c in ranked):
        return {"kind": "several_fit", "text": "More than one cause fits the evidence equally well."}
    if ranked:
        return {"kind": "not_linked", "text": "The evidence is complete, but no rule could tie the recorded changes or "
                                              "errors to this failure. The answer may be in records already collected."}
    return {"kind": "nothing_found", "text": "The evidence is complete, but holds no change or known error upstream."}


def gaps(coverage, ranked, why_no_replay=None):
    missing = [f"{source} for {component}: coverage is {status}"
               for component, sources in coverage.items() for source, status in sorted(sources.items())
               if status != "complete"]
    missing += [f"what caused the symptom before {c['id']}: {c['flags']['already_there']} already showed it, so that change "
                "did not start it" for c in ranked if c["flags"].get("already_there")]
    if not ranked:
        missing.append("no admissible change record or known error pattern upstream of the alert")
    else:
        top = ranked[0]
        if top.get("unknown_kind"):
            missing.append(f"why {top['component']} failed: its error is of no known kind: \"{top['error_text'].split(' error=', 1)[-1][:200]}\"")
        elif not top["flags"]["error_names_object"]:
            missing.append(f"no run error names what {top['id']} changed"
                           + ("; the link rests on shared words" if top["flags"].get("explains_error") else ""))
        if top["replay"] == "not_run" and not top.get("unknown_kind"):
            missing.append(f"replay of {top['id']} was not run: {why_no_replay or 'no SQL to revert'}")
    missing += [f"something that confirms or rules out {c['change_id']}: it shares only one word "
                f"({c['shared_words'][0]}) with the failed run's error"
                for c in ranked if c["flags"].get("one_word") and c["confidence"] == "insufficient"]
    missing += [f"something that confirms or rules out {i}: it changed configuration that bears on this "
                f"{c['failure_class']} error before it, at {c['component']} or close to it, and no wording links the two"
                for c in ranked for i in c["flags"].get("beside_limit", [])]
    missing += [f"something that confirms or rules out {i}: it is a permission change to {c['component']} or to "
                f"something it reads, before this {c['failure_class']} error, and no wording links the two"
                for c in ranked for i in c["flags"].get("beside_kind", [])]
    missing += [f"something that confirms {i} changed no behaviour: only its message says so"
                for c in ranked for i in c["flags"].get("beside_claim", [])]
    missing += [f"something that shows {c['change_id']} did cause this: it cannot be taken as the cause, because "
                f"{c['flags']['cannot']}" for c in ranked if c["flags"].get("cannot") and c["confidence"] == "insufficient"]
    if len(ranked) > 1 and ranked[0]["confidence"] == ranked[1]["confidence"] != "insufficient":
        missing.append(f"something to separate {ranked[0]['id']} from {ranked[1]['id']}")
    return missing


def cap(level):
    """An answer with an open gap is never better than medium."""
    return "medium" if level == "high" else level


def safe(name):
    """A name from bundle data lands in a command someone will paste."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def query(bundle, component, source):
    """The command for one gap, windowed from the last good run to the failure."""
    observed = observed_run(bundle)
    failed = bundle["alert"]["time"] if source == "logs" or not observed else observed["time"]
    good = last_good_run(bundle, component, observed)
    if not good and observed:
        good = last_good_run(bundle, observed["component"], observed)
    start = ts(good["time"]) if good else ts(failed) - timedelta(days=7)
    return QUERIES[source].format(c=safe(component), start=start.isoformat(), end=ts(failed).isoformat())


def outcome(bundle, coverage, result, component, source, case):
    """Verdict and confidence if the gap turned out as `case`: found, not_found or unavailable."""
    if case == "unavailable":  # still unknown: it must not count as "nothing happened"
        return {"verdict": result["verdict"], "confidence": cap(result["level"])}

    seen = {**coverage, component: {**coverage[component], source: "complete"}}
    found = [{**c, "flags": dict(c["flags"])} for c in result["ranked"]]
    replays = {c["id"]: c["replay"] for c in found}
    sim = None
    if case == "found":
        sim = {"id": f"sim:{source}:{component}", "source": source, "component": component,
               "time": bundle["alert"]["time"], "event_id": None, "kind": "simulated", "object": None,
               "text": "", "simulated": True}
        changes = [c for c in found if c["type"] == "change"]
        errors = any(c["flags"]["error_names_object"] for c in found) or \
            any(r["kind"] == "failed" for r in result["records"])
        if source == "changes":  # best case: a relevant change that replay would confirm
            sim["text"] = "a relevant change, assumed to pass replay"
            found.append({"id": sim["id"], "type": "change", "component": component, "evidence": [sim["id"]],
                          "flags": {"error_names_object": errors}})
            replays[sim["id"]] = "confirmed"
        elif changes and source == "runs":  # an error that names what the leading change touched
            sim["text"] = f"an error naming what {changes[0]['id']} changed"
            changes[0]["flags"]["error_names_object"] = True
        else:  # an error with no change to pin it on
            sim["text"] = "a relevant error that no change explains"
            found.append({"id": sim["id"], "type": "playbook", "component": component, "evidence": [sim["id"]],
                          "flags": {"error_names_object": False}})

    name, level, _ = verdict(rank(found, seen, bundle["alert"]["component"], replays))
    return {"verdict": name, "confidence": level, **({"simulated_record": sim} if sim else {})}


def could_not_see(bundle, coverage, result):
    """Gaps in upstream coverage that could lead to different answers."""
    rows = []
    for component, sources in coverage.items():
        for source in sorted(QUERIES):
            if sources.get(source, "complete") == "complete":
                continue
            outcomes = {case: outcome(bundle, coverage, result, component, source, case)
                        for case in ("found", "not_found", "unavailable")}
            if len({(o["verdict"], o["confidence"]) for o in outcomes.values()}) > 1:
                rows.append({"component": component, "source": source,
                             "query": query(bundle, component, source), "outcomes": outcomes})
    return rows


def would_change(bundle, records, coverage, result, limit):
    """Drop each event behind the top candidate, re-run the rules, keep the removals that matter."""
    if not result["ranked"]:
        return []
    top = result["ranked"][0]
    events = sorted({r["event_id"] for r in records + result["proofs"]
                     if r["id"] in top["evidence"] and r["event_id"]})
    before = (limit(result["level"]), top["id"])
    rows = []
    for event in events:
        removed = [r["id"] for r in records if r["event_id"] == event]
        again = analyze(bundle, [r for r in records if r["event_id"] != event], coverage)
        new_top = again["ranked"][0]["id"] if again["ranked"] else None
        if (limit(again["level"]), new_top) != before:
            rows.append({"removed_event": event, "records_removed": removed,
                         "new_confidence": limit(again["level"]), "new_top_candidate": new_top})
    return rows
