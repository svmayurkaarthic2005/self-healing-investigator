"""Write the package for the engineer to approve or reject."""
import json
import re
from html import escape
from pathlib import Path

from .mask import mask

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


def summarize(verdict, confidence, winner, alert, reason):
    """Template summary, used without a model."""
    head = f"Alert {alert['id']} on {alert['component']}"
    if verdict == "false_alarm":
        return f"{head} is a false alarm: {reason}."
    if verdict == "root_cause_found":
        return (f"{head}: {winner['id']} on {winner['component']} is the most likely cause "
                f"({confidence} confidence). Nothing has been applied.")
    return f"{head}: the evidence does not support a single cause. See missing_evidence."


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
    sections = [
        ("What happened", f"<p>{_e(p['summary'])}</p><p>Summary written by: {_e(p['summary_source'])}. "
                          f"Cites {cite(p['summary_evidence'])}</p>"),
        ("Where it started", f"<p>{_e(p['first_component'] or 'no faulty component')}</p>"),
        ("Why", _list([f"{_e(c['claim'])} [{cite(c['evidence'])}]" for c in p["cause_chain"]])),
        ("How sure and why",
         f"<p><b>{_e(p['verdict'])}</b>, confidence <b>{_e(p['confidence'])}</b></p>"
         + _list([f"{_e(c['id'])} on {_e(c['component'])}: {_e(c['confidence'])}; flags {_e(c['flags'])}; "
                  f"replay {_e(c['replay'])} [{cite(c['evidence'])}]" for c in p["candidates"]], "no candidates")
         + "<p>Missing evidence:</p>" + _list([_e(m) for m in p["missing_evidence"]])
         + f"<p>{_e(p['replay']['note'])}</p>"),
        ("Ruled out", _list([f"{_e(r['id'])}: {_e(r['reason'])} [{cite(r['evidence'])}]" for r in p["ruled_out"]])),
        ("What would change the answer", _list(
            [f"without {_e(r['removed_event'])} ({_e(', '.join(r['records_removed']))}): confidence "
             f"{_e(r['new_confidence'])}, top candidate {_e(r['new_top_candidate'] or 'none')}"
             for r in p["what_would_change_the_answer"]])),
        ("What we could not see", _list(
            [f"{_e(r['component'])} {_e(r['source'])}: <code>{_e(r['query'])}</code>"
             + _list([f"{_e(case)}: {_e(o['verdict'])}, {_e(o['confidence'])}" for case, o in r["outcomes"].items()])
             for r in p["what_we_could_not_see"]])),
        ("Proposed change: NOT APPLIED",
         f"<p>{_e(change['description'])}</p><p>Risk: {_e(change['risk'])}</p><p>Validation:</p>"
         + _list([_e(v) for v in change["validation_steps"]]) + f"<p>Rollback: {_e(change['rollback'])}</p>"),
        ("Decision", '<p style="border:2px solid;padding:1em">pending: approve / reject</p>'),
    ]
    rows = "".join(f'<tr id="{anchor[r["id"]]}"><td>{_e(r["id"])}</td><td>{_e(r["source"])}</td>'
                   f'<td>{_e(r["component"])}</td><td>{_e(r["time"])}</td><td>{_e(r["text"])}</td></tr>'
                   for r in p["evidence_records"])
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{_e(p['incident'])}</title><style>body{{font-family:sans-serif;max-width:60em;margin:auto;padding:1em}}"
            "td{border:1px solid #999;padding:4px;vertical-align:top;overflow-wrap:anywhere}"
            "code{overflow-wrap:anywhere}tr:target{outline:3px solid}</style></head><body>"
            f"<h1>{_e(p['incident'])}</h1>" + "".join(f"<h2>{t}</h2>{body}" for t, body in sections)
            + f"<h2>Evidence records</h2><table>{rows}</table></body></html>\n")


def write(incident, package, out=OUT):
    """Write out/<incident>.json and .html; return the HTML path."""
    out.mkdir(parents=True, exist_ok=True)
    name = filename(incident)
    for suffix, text in (("json", json.dumps(package, indent=2) + "\n"), ("html", render(package))):
        (out / f"{name}.{suffix}").write_text(text, encoding="utf-8", newline="\n")
    return out / f"{name}.html"


def write_trace(incident, entries, traces=TRACES):
    """One masked JSON line per step."""
    traces.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps({k: mask(v) if isinstance(v, str) else v for k, v in e.items()}) for e in entries]
    (traces / f"{filename(incident)}.jsonl").write_text("".join(x + "\n" for x in lines),
                                                        encoding="utf-8", newline="\n")
