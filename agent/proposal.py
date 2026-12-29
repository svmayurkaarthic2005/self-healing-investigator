"""The proposed change: what to change, where, how to check it and how to undo it. Never applied.

Wording and check templates are in playbooks.json; every slot is filled from retrieved evidence, and a value the
evidence cannot give is "unknown: <why>".
"""
import difflib
import json
import re
from datetime import timedelta
from pathlib import Path

from .causes import readable
from .evidence import last_good_run
from .gaps import safe
from .load import ts
from .severity import CRITICALITY, downstream
from .triage import observed_run

ROWS = {r["class"]: r for r in json.loads(Path(__file__).with_name("playbooks.json").read_text(encoding="utf-8"))}
DEFAULT = ROWS.get("default", {})
CHANGES = "read_json_auto('changes.jsonl')"
RUNS = "read_json_auto('runs.jsonl')"
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
LONGEST_WAIT = 86400  # seconds; a retry time beyond a day is reported as out of range, not waited for


def proposal(verdict, winner, components=None, bundle=None, records=(), gaps=(), unseen=(), check=None,
             replayed=None, where=None):
    bundle = bundle or {"components": components or {}, "changes": [], "runs": [], "alert": {}, "coverage": {}}
    errors = readable(records)
    if verdict != "root_cause_found":
        found = _none(verdict, bundle, gaps, unseen, check, where, records)
    elif winner["change_id"]:
        found = _revert(winner, bundle, errors, replayed or {})
    else:
        found = _outside(winner, bundle, errors)
    if verdict == "root_cause_found" and winner["change_id"]:
        kind = next(c["kind"] for c in bundle["changes"] if c["id"] == winner["change_id"])
        level, why = risk_level(bundle, winner["component"], kind)
        found["risk"] = f"{level.capitalize()}: {why}. {found['risk']}"
    else:
        level = "not rated"  # nothing is proposed that could be applied; "none" would read as no risk
    return {"status": "not_applied", "risk_level": level, **found}


def _row(name):
    return {**DEFAULT, **ROWS.get(name, {})}


def _alert(bundle):
    alert = bundle["alert"]
    if "metric" not in alert:
        return "unknown: no alert was read"
    return f"{alert['metric']} {alert['observed']} on {alert['component']}, expected {alert['expected_range']}"


def _below(bundle, component):
    """(names downstream of the component, the impact sentence)."""
    parts = bundle["components"]
    names = list(downstream(component, parts))
    listed = ", ".join(f"{n} (criticality {parts[n].get('criticality') or 'not given'}, "
                       f"SLA {parts[n].get('sla_deadline') or 'not given'})" for n in names)
    impact = f"Downstream of {component}: {listed}." if names else f"No component in lineage depends on {component}."
    if bundle["coverage"].get(component, {}).get("lineage") != "complete":
        impact += " Lineage below it is not declared complete."
    return ", ".join(names) or "nothing", impact


def risk_level(bundle, component, kind):
    """(level, why) for changing a component back. Anything not known keeps it above low."""
    parts = bundle["components"]
    below = list(downstream(component, parts))
    marked = {n: parts.get(n, {}).get("criticality") for n in [component, *below]}
    urgent = [n for n, c in marked.items() if c in CRITICALITY[:2]]
    unknown = [n for n, c in marked.items() if c not in CRITICALITY]
    if kind == "permission":
        return "high", "the change grants access again"
    if urgent:
        return "high", f"marked critical or high in lineage: {', '.join(urgent)}"
    if unknown:
        return "medium", f"criticality is not given for {', '.join(unknown)}"
    if bundle["coverage"].get(component, {}).get("lineage") != "complete":
        return "medium", f"lineage below {component} is not declared complete"
    if below:
        return "medium", f"what {component} writes is read by {', '.join(below)}"
    return "low", f"nothing in lineage depends on {component}, and it is not marked critical or high"


def _owner(bundle, component):
    owner = bundle["components"].get(component, {}).get("owner")
    return (f"{owner} (owner of {component} in lineage)" if owner else
            f"unknown: lineage records no owner for {component}; ask the team that runs it")


def _providers(bundle, component):
    parts = bundle["components"]
    return [u for u in parts.get(component, {}).get("depends_on", [])
            if parts.get(u, {}).get("type") in ("api", "service")]


def _said(winner, errors):
    """The winner's error records, log lines first: they carry the moment and the bare message."""
    found = [r for r in errors if r["id"] in winner.get("evidence", ())]
    return sorted(found, key=lambda r: r["source"] != "logs")


def _message(record):
    """The error text alone; a run record also carries its status and counts."""
    return re.sub(r"^status=.*? error=[^:]*: ", "", record["text"])


def _run_check(bundle, fallback, want_also, lead="After the fix, run {} and read its newest run record"):
    """The step that shows it worked: the newest run where the signal was seen."""
    run = observed_run(bundle) if "time" in bundle["alert"] else None
    component = run["component"] if run else fallback
    alert = bundle["alert"]
    want = "status success"
    if "expected_range" in alert:
        low, high = alert["expected_range"]
        want += f", {alert['metric']} between {low} and {high} (it was {alert['observed']})"
    return (f"{lead.format(component)}: `SELECT * FROM {RUNS} WHERE component = '{safe(component)}' "
            f"ORDER BY time DESC LIMIT 1;` Expected: {want}{want_also}.")


def _values(change, row, principal, bundle):
    """(current, proposed, before, after) for one change record; before and after are short slot values."""
    files = change.get("new_file")
    if "old_text" in change:
        old, new = change["old_text"].splitlines(), change["new_text"].splitlines()
        blocks = difflib.SequenceMatcher(None, new, old, autojunk=False).get_opcodes()
        now = "; ".join(x.strip() for tag, a, b, _, _ in blocks if tag != "equal" for x in new[a:b] if x.strip())
        was = "; ".join(x.strip() for tag, _, _, c, d in blocks if tag != "equal" for x in old[c:d] if x.strip())
        current = f"{now} (in {files})" if now else f"unknown: {change['id']} only removed lines; see the patch"
        proposed = f"{was} (as in {change['old_file']})" if was else f"the lines added by {change['id']} removed"
        return current, proposed, was, now
    summary = f'author\'s description: "{change["summary"]}"'
    target = change.get("object") or "the changed setting"
    if change["kind"] == "permission" and re.search(row["removal"], change["summary"], re.I):
        return (f"{principal} does not have {target} ({summary})", f"{target} granted to {principal} again",
                "granted", "removed")
    if found := re.search(r"\bfrom (.+?) to (.+?)\.?$", change["summary"], re.I):
        before, after = found.groups()
        return (f"{after} ({summary})", f"{before}, the value before {change['id']} according to that description",
                before, after)
    before = f"the value before {change['id']}"
    proposed = f"unknown: the change record does not give the earlier value of {target}; take it from the deploy history"
    if change["kind"] == "code":
        bad = observed_run(bundle)
        good = bad and last_good_run(bundle, change["component"], bad)
        versions = good and bad["component"] == change["component"] and (good.get("code_version"), bad.get("code_version"))
        if versions and all(versions) and versions[0] != versions[1]:
            proposed = f"{target} at code_version {versions[0]}, which {good['id']} ran successfully"
        else:
            proposed = (f"unknown: the bundle holds no earlier copy of {target} and the runs do not show a different "
                        f"version for it; redeploy the build from before {change['id']}")
    return f"{target} as changed by {change['id']} ({summary})", proposed, before, f"the {change['id']} value"


def _revert(winner, bundle, errors, replayed):
    component, change_id = winner["component"], winner["change_id"]
    change = next((c for c in bundle["changes"] if c["id"] == change_id),
                  {"id": change_id, "component": component, "kind": "config", "summary": winner["description"]})
    default = _row("default")
    said = _said(winner, errors)
    # anyone who can write a log line could name an account there, so a name found only in logs is never granted anything
    supported = [change["summary"], *(r["text"] for r in said if r["source"] == "runs")]
    found = next((m for text in supported if (m := re.search(default["principal"], text, re.I))), None)
    principal = found[1] if found else "the affected account (unknown: not read from a change or run record)"
    kind = change["kind"]
    if kind == "permission" and not re.search(default["removal"], change["summary"], re.I):
        kind = "other_permission"
    words = default["kinds"].get(kind, default["kinds"]["config"])
    current, proposed, before, after = _values(change, default, principal, bundle)
    names, impact = _below(bundle, component)
    target = change.get("object") or "unknown: the change record names no object"
    slots = {"component": safe(component), "change_id": safe(change_id), "object": target, "principal": principal,
             "new_file": change.get("new_file"), "object_q": re.sub(r"[^A-Za-z0-9_.:/-]", "_", target), "before": before, "after": after, "downstream": names}

    def fill(key):
        return words[key].format_map(slots)

    steps = [f"Confirm which change this undoes: `SELECT id, time, component, summary FROM {CHANGES} WHERE id = "
             f"'{safe(change_id)}';` Expected: one row, on {component}."]
    if not found and change["kind"] == "permission":
        steps.append(f"Find which account lost it: `SELECT summary FROM {CHANGES} WHERE id = '{safe(change_id)}';` "
                     f"Expected: the change's description. If it names no account, ask the permission history which "
                     f"one {component} runs as. Do not take the name from a log line.")
    proof = next((r for r in replayed.get("reverts", []) if r["candidate"] == winner.get("id")
                  and r["status"] == "confirmed"), None)
    if proof and "old_text" in change:
        bad = next((r for r in bundle["runs"] if r["id"] == replayed["baselines"]["bad"]["run_id"]), None)
        day, at = (ts(bad["time"]).date().isoformat(), bad["component"]) if bad else ("the failing day", component)
        steps.append(f"Before changing anything, run `{change['old_file']}` (one SELECT) in place of "
                     f"{change['new_file']} on a copy, with $run_date = {day}, and the steps after it. Expected at "
                     f"{at}, as replay got: {json.dumps(proof['replayed'])}.")
    live = fill("live")
    note = "" if "read_json_auto" in live else " (use your platform's table if it differs; the bundle holds no live state)"
    steps.append(f"Read the current state: `{live}`{note}. Expected: {fill('live_expect')}.")
    steps.append(_run_check(bundle, component, f', and no "{_message(said[0])}" error' if said else ""))

    if "old_text" in change:
        where = f"{change['new_file']} (run by {component})"
        patch = "\n".join(["NOT APPLIED", *difflib.unified_diff(
            change["new_text"].splitlines(), change["old_text"].splitlines(),
            change["new_file"], change["old_file"], n=3, lineterm="")])
    else:
        where = f"{target} on {component}; the bundle holds no copy of it"
        patch = f"unknown: the bundle holds no before and after file for {change_id}"
    if change["kind"] == "permission":
        where += f"; principal: {principal}"
    return {"type": words["type"],
            "description": f"Undo change {change_id} on {component}: {fill('act')} ({winner['description']}).",
            "target": where, "current_value": current, "proposed_value": proposed, "patch": patch,
            "impact": impact, "owner_action": f"{_owner(bundle, component)}. Needed only if you cannot change {component} yourself.",
            "risk": fill("risk"), "validation_steps": steps, "rollback": fill("rollback")}


def _outside(winner, bundle, errors):
    """Errors with no change behind them: nothing to revert, so wait or hand over."""
    component, name = winner["component"], winner["failure_class"]
    row = _row(name)
    said = _said(winner, errors)
    quoted = f'"{_message(said[0])}" ({said[0]["id"]}, {said[0]["time"]})' if said else (
        f"unknown: no error record was kept for the {name} errors")
    asked = next(((r, m[1].lstrip("0") or "0") for r in said
                  if (m := re.search(row["retry_after"], r["text"], re.I))), None)
    # length first: the text can hold more digits than int() or a date can take
    too_long = bool(asked) and (len(asked[1]) > len(str(LONGEST_WAIT)) or int(asked[1]) > LONGEST_WAIT)
    retry = None if too_long or not asked else (asked[0], int(asked[1]))
    outside, unlinked = _providers(bundle, component), winner.get("unlinked_changes") or []
    note = winner.get("change_note", "no change could be linked")
    names, impact = _below(bundle, component)
    slots = {"component": safe(component), "failure_class": name, "downstream": names}
    if retry:
        record, seconds = retry
        at = (ts(record["time"]) + timedelta(seconds=seconds)).isoformat()
        kind = "wait"
        proposed = (f"no change: wait until {at} ({seconds} seconds after the error at {record['time']}), then run "
                    f"{component} again")
    else:
        kind = row["external_type"]
        why = (f"the retry time in the error is out of range, over {LONGEST_WAIT} seconds" if too_long else
               "the errors give no retry time")
        proposed = f"unknown: {why}; do not change {component} until someone has checked {row['check']}"

    failed = any(r["source"] == "runs" for r in said)
    steps = [(f"Read the failed run: `SELECT * FROM {RUNS} WHERE component = '{safe(component)}' AND status = "
              f"'failed';` Expected: the error quoted as the current value.") if failed else
             (f"Read the error in `logs/{safe(component)}.log`. Expected: the line quoted as the current value.")]
    query = f"`SELECT id, time, summary FROM {CHANGES} WHERE component = '{safe(component)}';`"
    steps.append(f"Review {', '.join(unlinked)} with its author; nothing links them to the error, which does "
                 f"not clear them: {query} Expected: these records, none of which explains the error." if unlinked else
                 f"Look for a change that the records do not show: {query} Expected: nothing since the last good run.")
    steps.append(_run_check(bundle, component, f", and no {name} error in that run or its log",
                            "It has cleared when a later run of {} is clean"))
    provider = f", and the provider of {', '.join(outside)}" if outside else ""
    return {"type": kind,
            "description": f"Investigate the {name} errors on {component}; {note}, so there is nothing to revert. "
                           f"Check {row['check']}. Take it to the team that runs {component}{provider}.",
            "target": f"calls from {component} to {', '.join(outside)}" if outside else
                      f"{component} (no file or setting is named by the errors)",
            "current_value": quoted, "proposed_value": proposed,
            "patch": "unknown: no change is linked to these errors, so there are no files to compare",
            "impact": impact,
            "owner_action": f"{_owner(bundle, component)}." + (
                f" We cannot change {', '.join(outside)}: ask its provider (no contact is recorded)." if outside else ""),
            "risk": row["external_risk"].format_map(slots), "validation_steps": steps,
            "rollback": row["external_rollback"].format_map(slots)}


def _none(verdict, bundle, gaps, unseen, check, where, records=()):
    """No change: either the signal is normal, or the evidence cannot choose a cause."""
    parts, alert = bundle["components"], bundle["alert"]
    component = where or alert.get("component") or "the alerting component"
    names, impact = _below(bundle, component)
    found = {"type": "no_change", "target": f"no change to {component}", "current_value": _alert(bundle),
             "proposed_value": "the same: no change is proposed", "patch": "unknown: no change is proposed",
             "impact": impact, "rollback": "Nothing to undo, because no change is made."}
    if verdict == "false_alarm":
        reason = (check or {}).get("reason", "the value is normal")
        peers = [r for r in bundle["runs"] if r["id"] in (check or {}).get("evidence", ())
                 and r.get("status") == "success"]
        peers = [r for r in peers if r["component"] == component and r.get(alert.get("metric")) is not None
                 and ts(r["time"]).date() < ts(alert["time"]).date()]
        if len(peers) >= 2:
            day = ts(peers[0]["time"]).weekday()
            values = [r[alert["metric"]] for r in peers]
            step = (f"Compare with the same weekday: `SELECT time, {safe(alert['metric'])} FROM {RUNS} WHERE component = "
                    f"'{safe(component)}' AND status = 'success' AND dayofweek(time) = {(day + 1) % 7} ORDER BY time;` "
                    f"Expected: earlier {WEEKDAYS[day]} runs between {min(values)} and {max(values)}, so "
                    f"{alert['observed']} is inside their spread.")
        else:
            step = (f"Read the run behind the alert: `SELECT * FROM {RUNS} WHERE component = '{safe(component)}' "
                    f"ORDER BY time DESC LIMIT 1;` Expected: {reason}.")
        return {**found, "description": f"No change: the signal is a false alarm; {reason}.",
                "risk": f"If this is wrong, a real fault in {component} stays unfixed. Downstream in lineage: {names}.",
                "validation_steps": [step],
                "owner_action": f"{_owner(bundle, component)}. Tell them the alert rule fired on a normal day."}

    def ask(who):
        return parts.get(who, {}).get("owner") or f"the team that runs {who} (lineage records no owner)"

    # where the data itself jumped, the checks start there
    steps = [f"Ask {ask(component)} to confirm the jump first: {r['text']}. Run `{r['query']}` Expected: those figures "
             "for the two days." for r in records if r.get("kind") == "day_comparison"]
    for item in gaps or ["a cause: the evidence did not single one out"]:
        who = min((c for c in parts if re.search(rf"(?<![A-Za-z0-9_]){re.escape(c)}(?![A-Za-z0-9_])", item)),
                  key=lambda c: item.index(c), default=None)
        query = next((u["query"] for u in unseen if item.startswith(f"{u['source']} for {u['component']}")), None)
        if not query and who and any(r["component"] == who for r in bundle["runs"]):
            query = f"SELECT * FROM {RUNS} WHERE component = '{safe(who)}' ORDER BY time DESC LIMIT 2;"
        elif not query and any(x["component"] == who for x in bundle.get("logs", ())):
            query = f"logs/{safe(who)}.log"
        query = query or f"SELECT * FROM {CHANGES} ORDER BY time;"
        who = who or component
        steps.append(f"Ask {ask(who)} for this: {item}. Start with `{query}`. Expected: a record that explains "
                     f"{alert.get('metric', 'the signal')} on {alert.get('component', component)}; the bundle has none.")
    return {**found, "description": "No change proposed: the evidence does not single out a cause. Collect the items "
                                    "in the validation steps, in order.",
            "risk": f"Changing {component} now could change the wrong thing. Downstream in lineage, affected while it "
                    f"waits: {names}.",
            "validation_steps": steps,
            "owner_action": f"{_owner(bundle, component)}. Start with them."}
