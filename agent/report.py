"""Write the package for the engineer to approve or reject."""
import json
import re
from html import escape
from pathlib import Path

from .decision import digest, serialize
from .mask import mask
from .severity import sentence

ROOT = Path(__file__).resolve().parent.parent
OUT, TRACES = ROOT / "out", ROOT / "traces"


def claim(text, ids, known):
    """A claim must cite at least one retrieved record."""
    if not ids or not set(ids) <= set(known):
        raise ValueError(f"claim without retrieved evidence: {text!r} {ids}")
    return {"claim": text, "evidence": list(ids)}


def proposal(verdict, winner):
    if verdict != "root_cause_found":
        description = ("No change: the signal is a false alarm." if verdict == "false_alarm"
                       else "No change proposed until the missing evidence is collected.")
        return {"description": description, "status": "not_applied", "risk": "none",
                "validation_steps": [], "rollback": "not applicable"}
    if not winner["change_id"]:  # errors with no change record: nothing to revert
        return {"description": f"Investigate the {winner['failure_class']} errors on {winner['component']}; "
                               "there is no change record to revert.",
                "status": "not_applied", "risk": "none",
                "validation_steps": ["Read the cited error records with the owner of the component.",
                                     "Confirm the alert metric is back inside its expected range."],
                "rollback": "not applicable"}
    target = f"{winner['change_id']} on {winner['component']}"
    return {"description": f"Revert or correct change {target} ({winner['description']}).",
            "status": "not_applied",
            "risk": "Reverting may break anything that already relies on the change.",
            "validation_steps": [f"Review the diff of {winner['change_id']} with its owner.",
                                 "Re-run the affected components on a non-production copy.",
                                 "Confirm the alert metric is back inside its expected range."],
            "rollback": f"Re-apply change {winner['change_id']} if the revert does not clear the alert."}


def similar(history, domain, signal):
    """Up to three past incidents with the same domain or symptom. Context only: nothing is decided from them."""
    def same_domain(h):
        return domain != "unknown" and h.get("failure_domain") == domain

    match = [h for h in history if same_domain(h) or str(h.get("symptom", "")).lower() == signal.lower()]
    return sorted(match, key=lambda h: (not same_domain(h), str(h.get("id"))))[:3]


DISAGREES = " Some evidence disagrees; check it before deciding."


def summarize(verdict, confidence, winner, alert, reason, disputes=()):
    """The template summary, with a warning when sources disagree."""
    return _summary(verdict, confidence, winner, alert, reason) + (DISAGREES if disputes else "")


def _summary(verdict, confidence, winner, alert, reason):
    """Template summary, used without a model. Only values that are also in the package."""
    seen = (f"Alert {alert['id']} on {alert['component']}: {alert['metric']} observed {alert['observed']}, "
            f"expected {alert['expected_range']}.")
    if verdict == "false_alarm":
        return f"{seen} This is a false alarm: {reason}. Nothing has been applied."
    if verdict != "root_cause_found":
        return f"{seen} The evidence does not support a single cause; see missing_evidence. Nothing has been applied."
    if winner["type"] == "change":
        lines = (winner.get("diff") or "").splitlines()
        file = next((x[4:] for x in lines if x.startswith("+++ ")), None)
        cause = f"change {winner['change_id']} on {winner['component']}" + (f" (diff of {file})" if file else "")
    else:
        cause = f"{winner['failure_class']} errors on {winner['component']}, with no change record"
    checks = []
    if winner.get("replay") == "confirmed":
        checks.append("undoing only this change brought the result back to normal")
    if winner["flags"].get("error_names_object"):
        checks.append("an error record names the changed object")
    if winner["flags"].get("direct_error"):
        checks.append("the failed run and a log both show the error")
    return (f"{seen} Most likely cause: {cause}. Checked: {' and '.join(checks) or 'by time and lineage only'}. "
            f"Confidence: {confidence}. Nothing has been applied.")


def explain(candidate, records, replayed):
    """The flags and replay result of one candidate as plain sentences."""
    said = []
    if candidate["flags"].get("error_names_object"):
        said.append("An error record names the changed object.")
    elif candidate["type"] == "change":
        logged = any(records.get(i, {}).get("source") == "logs" for i in candidate["evidence"])
        said.append("Only a log line names the changed object, and log text alone does not count." if logged
                    else "No error record names the changed object.")
    if candidate["flags"].get("direct_error"):
        said.append("The failed run and a log both show this error.")
    if candidate["replay"] == "confirmed":
        said.append("Undoing only this change brought the result back to normal.")
    elif candidate["replay"] == "refuted":
        said.append("Undoing this change did not fix the result.")
    else:
        why = next((r["reason"] for r in replayed["reverts"] if r["candidate"] == candidate["id"] and r["reason"]),
                   replayed["reason"] or "this candidate has no SQL to revert")
        said.append(f"Replay was not possible: {why}.")
    return " ".join(said)


def filename(incident):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", incident).strip(".") or "incident"


def _e(value):
    return escape(value if isinstance(value, str) else json.dumps(value))


def _list(items, empty="none"):
    """items are ready-made HTML."""
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>" if items else f"<p>{empty}</p>"


def render(p):
    """The package as one self-contained page: no links out, no scripts, every string escaped."""
    anchor = {r["id"]: f"ev{n}" for n, r in enumerate(p["evidence_records"])}

    def cite(ids):
        return " ".join(f'<a href="#{anchor[i]}">{_e(i)}</a>' if i in anchor else _e(i) for i in ids)

    change = p["proposed_change"]
    records = {r["id"]: r for r in p["evidence_records"]}
    winner = p["candidates"][0] if p["verdict"] == "root_cause_found" else None

    def diff(c):
        return f"<pre>{_e(c['diff'])}</pre>" if c.get("diff") else "<p>No diff available for this change</p>"

    impact, domain = p["severity"], p["failure_domain"]
    note = "False alarm; this applies only if the signal were real. " if p["verdict"] == "false_alarm" else ""
    errors = f" (ambiguous: errors point to {', '.join(domain['error_domains'])})" if domain["domain_ambiguous"] else ""
    grouping = p["grouping"]
    def table(rows):
        cells = "".join("<tr>" + "".join(f"<td>{_e(str(x))}</td>" for x in (r["time"], r["component"], r["source"]))
                        + f"<td>{cite([r['id']])}</td><td>{_e(r['line'])}</td></tr>" for r in rows)
        return f"<table><tr><th>Time</th><th>Component</th><th>Source</th><th>Record</th><th>What</th></tr>{cells}</table>"

    def reached(status):
        return _list([f"{_e(' -> '.join(x['path']))} [{cite(x['evidence'])}]"
                      for x in p["downstream_impact"] if x["status"] == status])

    sha = digest(serialize(p))
    name = filename(p["incident"])
    line = 'python run.py --decide out/{}.json {} --by "your name" --reason "your reason" --expect-sha {}'
    commands = "".join(f"<pre>{_e(line.format(name, word, sha))}</pre>" for word in ("approve", "reject"))
    refused = "" if p["verdict"] == "root_cause_found" else "<p>Approve will be refused: there is no root cause to approve.</p>"
    sections = [
        ("Alerts in this incident",
         f"<p>Incident {grouping['number']} of {grouping['of']}, grouping: <b>{_e(grouping['status'])}</b>. "
         f"Alerts: {cite(grouping['alerts'])}</p>" + _list([_e(r) for r in grouping["reasons"]], "")),
        ("Severity and failure domain",
         f"<p><b>Severity:</b> {_e(note + sentence(impact))} [{cite(impact['evidence_ids'])}]</p>"
         f"<p><b>Failure domain:</b> {_e(domain['domain'] + errors)} {cite(domain['evidence_ids'])}</p>"
         + "<details><summary>Why, and queries that would settle it</summary>"
         + _list([_e(r) for r in impact["reasons"]])
         + _list([f"{_e(m['unknown'])}: <code>{_e(m['query'])}</code>" for m in impact["missing"]]) + "</details>"),
        ("What happened", f"<p>{_e(p['summary'])}</p><p>Summary written by: {_e(p['summary_source'])}. "
                          f"Cites {cite(p['summary_evidence'])}</p>"),
        ("Evidence that disagrees", _list(
            [f"{_e(x['component'])}: {_e(x['text'])} [{cite(x['records'])}]" for x in p["conflicting_evidence"]])),
        ("Where it started", f"<p>{_e(p['first_component'] or 'no faulty component')}</p>"),
        ("Why", _list([f"{_e(c['claim'])} [{cite(c['evidence'])}]" for c in p["cause_chain"]])),
        ("How sure and why",
         f"<p><b>{_e(p['verdict'])}</b>, confidence <b>{_e(p['confidence'])}</b></p>"
         + _list([f"{_e(c['id'])} on {_e(c['component'])}: {_e(c['confidence'])}. "
                  f"{_e(explain(c, records, p['replay']))} [{cite(c['evidence'])}]"
                  + (diff(c) if c["type"] == "change" and c is not winner else "")
                  for c in p["candidates"]], "no candidates")
         + "<p>Missing evidence:</p>" + _list([_e(m) for m in p["missing_evidence"]])
         + f"<p>{_e(p['replay']['note'])}</p>"),
        ("Timeline", table(p["timeline"]) + ("<p>No time recorded:</p>" + _list(
            [f"{_e(u['component'])}: {_e(u['id'])}, {_e(u['line'])}" for u in p["timeline_untimed"]])
            if p["timeline_untimed"] else "")),
        ("Downstream impact", "<p>Observed:</p>" + reached("observed") + "<p>Possible:</p>" + reached("possible")),
        ("Ruled out", _list([f"{_e(r['id'])}: {_e(r['reason'])} [{cite(r['evidence'])}]" for r in p["ruled_out"]])),
        ("What would change the answer", _list(
            [f"without {_e(r['removed_event'])} ({_e(', '.join(r['records_removed']))}): confidence "
             f"{_e(r['new_confidence'])}, top candidate {_e(r['new_top_candidate'] or 'none')}"
             for r in p["what_would_change_the_answer"]])),
        ("What we could not see", _list(
            [f"{_e(r['component'])} {_e(r['source'])}: <code>{_e(r['query'])}</code>"
             + _list([f"{_e(case)}: {_e(o['verdict'])}, {_e(o['confidence'])}" for case, o in r["outcomes"].items()])
             for r in p["what_we_could_not_see"]])),
        ("Suspicious content", _list(
            [f"{cite([x['record_id']])}: matched {_e(x['matched_rule'])}; not followed, not sent to the model"
             for x in p["suspicious_content"]])),
        ("Similar past incidents (context, not evidence)", _list(
            [_e(", ".join(f"{k}: {h.get(k, '-')}" for k in
                          ("id", "failure_domain", "component_type", "symptom", "cause", "resolution")))
             for h in p["similar_incidents"]])),
        *([("What changed", diff(winner))] if winner and winner["type"] == "change" else []),
        ("Proposed change: NOT APPLIED",
         f"<p>{_e(change['description'])}</p><p>Risk: {_e(change['risk'])}</p><p>Validation:</p>"
         + _list([_e(v) for v in change["validation_steps"]]) + f"<p>Rollback: {_e(change['rollback'])}</p>"),
        ("Decision", '<p style="border:2px solid;padding:1em">pending: approve / reject</p>'
                     f"<p>Report SHA-256: <code>{sha}</code></p><p>Record your decision from the project folder. "
                     f"Nothing is applied either way.</p>{refused}{commands}"),
    ]
    rows = "".join(f'<tr id="{anchor[r["id"]]}"><td>{_e(r["id"])}</td><td>{_e(r["source"])}</td>'
                   f'<td>{_e(r["component"])}</td><td>{_e(r["time"])}</td><td>{_e(r["text"])}</td></tr>'
                   for r in p["evidence_records"])
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{_e(p['incident'])}</title><style>body{{font-family:sans-serif;max-width:60em;margin:auto;padding:1em}}"
            "td{border:1px solid #999;padding:4px;vertical-align:top;overflow-wrap:anywhere}"
            "code{overflow-wrap:anywhere}pre{overflow-x:auto;border:1px solid #999;padding:8px}tr:target{outline:3px solid}</style></head><body>"
            f"<h1>{_e(p['incident'])}</h1>" + "".join(f"<h2>{t}</h2>{body}" for t, body in sections)
            + f"<h2>Evidence records</h2><table>{rows}</table></body></html>\n")


def write(incident, package, out=OUT):
    """Write out/<incident>.json and .html; return the HTML path."""
    out.mkdir(parents=True, exist_ok=True)
    name = filename(incident)
    (out / f"{name}.json").write_bytes(serialize(package))
    (out / f"{name}.html").write_text(render(package), encoding="utf-8", newline="\n")
    return out / f"{name}.html"


def write_trace(incident, entries, traces=TRACES):
    """One masked JSON line per step."""
    traces.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps({k: mask(v) if isinstance(v, str) else v for k, v in e.items()}) for e in entries]
    (traces / f"{filename(incident)}.jsonl").write_text("".join(x + "\n" for x in lines),
                                                        encoding="utf-8", newline="\n")
