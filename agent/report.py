"""Write the package for the engineer to approve or reject."""
import json
import re
from html import escape
from pathlib import Path

from .decision import ROUNDS, digest, serialize
from .mask import mask
from .proposal import proposal  # noqa: F401  (run.py calls report.proposal)
from .severity import sentence

ROOT = Path(__file__).resolve().parent.parent
OUT, TRACES = ROOT / "out", ROOT / "traces"
# one look for every page written to out/; inline, so a downloaded file needs nothing else
STYLE = ("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>"
         "body{font:15px/1.55 system-ui,sans-serif;color:#101828;max-width:60em;margin:auto;padding:1.25rem}"
         "h1{font-size:1.5rem;margin:0 0 .75rem}"
         "h2{font-size:1.1rem;margin:1.75rem 0 .5rem;padding-bottom:.3rem;border-bottom:1px solid #d5dae2}"
         "table{border-collapse:collapse;width:100%;margin:.5rem 0}"
         "td,th{border:1px solid #d5dae2;text-align:left;padding:.5rem .65rem;vertical-align:top;overflow-wrap:anywhere}"
         "th{white-space:nowrap;background:#f1f3f7;font-weight:600}a{color:#12365f}li{margin:.25rem 0}"
         "code{font-family:ui-monospace,Consolas,monospace;font-size:.9em;overflow-wrap:anywhere}"
         "pre{overflow-x:auto;background:#f1f3f7;border:1px solid #d5dae2;border-radius:6px;padding:.75rem}"
         "summary{cursor:pointer;margin:.75rem 0}tr:target{outline:3px solid #3b82f6}"
         "@media(max-width:600px){body{font-size:14px;padding:.75rem}td,th{padding:.35rem .4rem}th{white-space:normal;overflow-wrap:normal}}"
         "</style>")


def claim(text, ids, known):
    """A claim must cite at least one retrieved record."""
    if not ids or not set(ids) <= set(known):
        raise ValueError(f"claim without retrieved evidence: {text!r} {ids}")
    return {"claim": text, "evidence": list(ids)}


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
        return f"{seen} The evidence does not support a single cause; see the list of missing evidence. Nothing has been applied."
    if winner["type"] == "change":
        lines = (winner.get("diff") or "").splitlines()
        file = next((x[4:] for x in lines if x.startswith("+++ ")), None)
        cause = f"change {winner['change_id']} on {winner['component']}" + (f" (diff of {file})" if file else "")
    else:
        cause = (f"{winner['failure_class']} errors on {winner['component']}; "
                 f"{winner.get('change_note', 'no change could be linked')}")
    checks = []
    if winner.get("replay") == "confirmed":
        checks.append("undoing only this change brought the alerted number back within its expected range in the sample replay")
    if winner["flags"].get("error_names_object"):
        checks.append("an error record names the changed object")
    elif winner["flags"].get("explains_error"):
        checks.append(f"the failed run's error shares words with the change ({', '.join(winner['shared_words'])})")
    if winner["flags"].get("direct_error"):
        checks.append("the failed run and a log both show the error")
    return (f"{seen} Most likely cause: {cause}. Checked: {' and '.join(checks) or 'by time and lineage only'}. "
            f"Confidence: {confidence}. Nothing has been applied.")


def explain(candidate, records, replayed):
    """The flags and replay result of one candidate as plain sentences."""
    said = []
    if candidate["flags"].get("error_names_object"):
        said.append("An error record names the changed object.")
    elif candidate["flags"].get("one_word"):
        said.append(f"It shares only one word ({candidate['shared_words'][0]}) with the failed run's error, which is "
                    "not enough to blame it or to rule it out.")
    elif candidate["flags"].get("explains_error"):
        said.append(f"The failed run's error shares words with this change ({', '.join(candidate['shared_words'])}), "
                    "and the change came just before the failures began. This is a word match, not proof.")
    elif candidate["type"] == "change":
        logged = any(records.get(i, {}).get("source") == "logs" for i in candidate["evidence"])
        said.append("Only a log line names the changed object, and log text alone does not count." if logged
                    else "No error record names the changed object.")
    if candidate["flags"].get("direct_error"):
        said.append("The failed run and a log both show this error.")
    if candidate["replay"] == "confirmed":
        row = next((r for r in replayed["reverts"] if r["candidate"] == candidate["id"]), {})
        metric = row.get("metric")
        before = replayed.get("baselines", {}).get("bad", {}).get("replayed", {}).get(metric)
        numbers = "" if before is None else (f" ({metric} {before} with the change, {row['replayed'][metric]} without it, "
                                             f"expected {row['expected_range']})")
        said.append("Undoing only this change brought the alerted number back within its expected range in the sample "
                    f"replay{numbers}.")
    elif candidate["replay"] == "refuted":
        said.append("Undoing this change did not fix the result.")
    else:
        why = next((r["reason"] for r in replayed["reverts"] if r["candidate"] == candidate["id"] and r["reason"]),
                   replayed["reason"] or "this candidate has no SQL to revert")
        said.append(f"Replay was not possible: {why}.")
    return " ".join(said)


def hypotheses(ranked, ruled_out, winner, records, replayed):
    """For the trace: every cause that was considered, opened and then closed with the reason."""
    known = {r["id"]: r for r in records}
    opened = [{"id": c["id"], "about": f"{c['component']}: {c['description']}"} for c in ranked]
    opened += [{"id": r["id"], "about": r.get("about", "a change before the failure")} for r in ruled_out]
    closed = [{"id": c["id"],
               "outcome": "chosen" if winner and c["id"] == winner["id"] else "not_chosen" if winner else "left_open",
               "reason": f"confidence {c['confidence']}. {explain(c, known, replayed)}"} for c in ranked]
    closed += [{"id": r["id"], "outcome": "ruled_out", "reason": r["reason"]} for r in ruled_out]
    return {"opened": opened, "closed": closed}


def filename(incident):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", incident).strip(".") or "incident"


def _e(value):
    return escape(value if isinstance(value, str) else json.dumps(value))


def _list(items, empty="none"):
    """items are ready-made HTML."""
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>" if items else f"<p>{empty}</p>"


STATUS = {None: "pending", "approve": "approved", "reject": "rejected", "investigate": "sent back"}


def stem(p):
    """File name of this report version: <incident>, then <incident>.r2 and .r3."""
    return filename(p["incident"]) + (f".r{p['round']}" if p["round"] > 1 else "")


def quoted(path):
    """One argument as PowerShell and as sh spell it. Single quotes stop both reading ; $ ( ) backticks and spaces."""
    doubled = re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", path)  # PowerShell ends a string at curly quotes too
    return f"'{doubled}'", "'" + path.replace("'", "'\\''") + "'"


def again_command(p):
    """One line, or one for each shell when the folder name holds a quote, which the two escape differently."""
    out = quoted(f"out/{stem(p)}.json")[0]  # stem() leaves only safe characters, so both shells spell it alike
    ps, sh = (f"python run.py {folder} --again {out}" for folder in quoted(p["input_folder"]))
    return ps if ps == sh else f"PowerShell: {ps}\nsh: {sh}"


def _table(head, rows):
    """A table from plain values; everything is escaped here."""
    def line(cells, tag):
        return "<tr>" + "".join(f"<{tag}>{_e(c)}</{tag}>" for c in cells) + "</tr>"

    return "<table>" + line(head, "th") + "".join(line(r, "td") for r in rows) + "</table>"


def measured(m):
    """The measured impact section: what reverting the SQL would change in the output."""
    if m["status"] != "measured":
        return (f"<p><b>{_e(m['status'].replace('_', ' '))}</b>: {_e(m['reason'])}</p>"
                f"<p>{_e(m['note'])}</p>")
    sides = [m["current"], m["reverted"], m["last_good"]]

    def share(side, column):
        if column not in side.get("columns", ()) or not side.get("rows"):
            return "-"
        return f"{side['nulls'].get(column, 0) / side['rows']:.1%}"

    columns = list(dict.fromkeys(c for side in sides for c in side.get("columns", ())))
    rows = [[label, *(side.get(key, "no output") for side in sides)] for label, key in
            (("rows", "rows"), ("total", "total"))]
    rows += [[f"empty in {c}", *(share(side, c) for side in sides)] for c in columns]
    rows.append(["columns", *(", ".join(side.get("columns", ())) or "no output" for side in sides)])
    before = "earlier run, outside the alerted day's range" if m["last_good"].get("outside_range") else "last good run"
    body = (f"<p>Only the output of {_e(m['component'])} is compared, for {_e(m['day'])}, with change "
            f"{_e(m['change_id'])} reverted.</p>"
            + "".join(f"<p><b>Warning: {_e(w)}</b></p>" for w in m["warnings"])
            + _table(["", "current", "reverted", f"{before} ({m['last_good']['run_id']}, as logged)"], rows))
    renamed = [f"{a} to {b}" for a, b in m["columns_renamed"]]
    # with no output from the failing run, "renamed: none" is about the last good run, not about the change
    since = f"Compared with the {before}: " if "row_diff" in m else ""
    body += "<p>" + _e(since + "; ".join(f"columns {word}: {', '.join(x) or 'none'}" for word, x in
                                 (("added", m["columns_added"]), ("removed", m["columns_removed"]),
                                  ("renamed", renamed)))) + "</p>"
    if "row_diff" in m:
        body += f"<p>Row comparison {_e(m['row_diff'])}.</p>"
    else:
        body += (f"<p>Whole rows: {_e(m['rows_added'])} added, {_e(m['rows_removed'])} removed. Changed rows"
                 + (f" (matched by {_e(m['key'])}, assumed to be the row key because it is filled and unique in both outputs; each also counts as one removed and one added)" if m["key"] else "")
                 + f": {_e(m['rows_changed'])}.</p>")
        head = {"added": m["reverted"]["columns"], "removed": m["current"]["columns"]}
        for kind, names in head.items():
            if m["samples"][kind]:
                body += f"<p>Sample rows {kind}:</p>" + _table(names, m["samples"][kind])
        if m["samples"]["changed"]:
            body += "<p>Sample rows changed:</p>" + _table(
                ["", *m["reverted"]["columns"], "differs in"],
                [[side, *x[side], ", ".join(x["differs"]) if side == "reverted" else ""]
                 for x in m["samples"]["changed"] for side in ("current", "reverted")])
    return (body + "<p>Not checked, no SQL in the bundle: " + _e(", ".join(m["not_checked"]) or "none")
            + f".</p><p>{_e(m['note'])}</p>")


def render(p, decided=None):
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
    line = 'python run.py --decide \'out/{}.json\' {} --by "your name" --reason "your reason"{} --expect-sha {}'
    words = [("approve", ""), ("reject", "")] + ([("investigate", ' --question "what to check"')]
                                                 if p["round"] < ROUNDS else [])
    commands = "".join(f"<pre>{_e(line.format(stem(p), word, extra, sha))}</pre>" for word, extra in words)
    refused = "" if p["verdict"] == "root_cause_found" else "<p>Approve will be refused: there is no root cause to approve.</p>"
    word = decided["decision"] if decided else None
    after = f"<p>Run the next round from the project folder:</p><pre>{_e(again_command(p))}</pre>"
    banner = (f'<div style="border:3px solid;padding:0 1em"><p><b>Status: {STATUS[word]}</b> (round {p["round"]} of '
              f"{ROUNDS}). Report SHA-256: <code>{sha}</code></p>"
              + (f"<p>By {_e(decided['by'])} at {_e(decided['time'])}: {_e(decided['reason'])}</p>" if decided else "")
              + (f"<p>To check: {_e(decided['question'])}</p>{after}" if word == "investigate" else "")
              + (f"<p><b>{_e(p['escalation'])}</b></p>" if p["escalation"] else "") + "</div>")
    ask = ("<p>This version has its decision; no other can be recorded. Nothing was applied.</p>" if decided else
           f'<p style="border:2px solid;padding:1em">pending: {" / ".join(w for w, _ in words)}</p>'
           "<p>Record your decision from the project folder. Nothing is applied whichever you choose.</p>"
           f"{refused}{commands}")
    chain = p["cause_chain"]
    if winner:
        why = f"{_e(chain[1]['claim'])} [{cite(chain[1]['evidence'])}]<br>{_e(explain(winner, records, p['replay']))}"
    elif p["verdict"] == "false_alarm":
        why = f"A false alarm: the alert fired, but the value is normal. [{cite(chain[0]['evidence'])}]"
    else:  # say what is known: where the data itself jumped, and that no cause stands
        why = "No single cause is supported by the evidence." + "".join(
            f"<br>{_e(c['claim'])} [{cite(c['evidence'])}]" for c in chain[1:] if c["evidence"][0].startswith("compare:"))
    first = [("What broke", f"{_e(chain[0]['claim'])} [{cite(chain[0]['evidence'])}]"),
             ("Why", why),
             ("What to change", f"<b>NOT APPLIED.</b> {_e(change['description'])}"),
             ("Confidence", f"<b>{_e(p['confidence'])}</b> ({_e(p['verdict'])})<br>{_e(p.get('basis', {}).get('text', ''))}"),
             ("Status", f'<b>{STATUS[word]}</b>, <a href="#decision">decision</a>')]
    screen = "<table>" + "".join(f"<tr><th>{label}</th><td>{value}</td></tr>" for label, value in first) + "</table>"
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
         f"<p>{_e(change['description'])}</p><table>"
         + "".join(f"<tr><th>{label}</th><td>{_e(change[key])}</td></tr>" for label, key in
                   (("Type", "type"), ("Where", "target"), ("Now", "current_value"), ("Change to", "proposed_value"),
                    ("Affects", "impact"), ("Risk level", "risk_level"), ("Risk", "risk"), ("Who", "owner_action")))
         + f"</table><p>Patch:</p><pre>{_e(change['patch'])}</pre><p>Check it:</p>"
         + _list([_e(v) for v in change["validation_steps"]]) + f"<p>Undo it: {_e(change['rollback'])}</p>"),
        ("Measured impact of the revert", measured(p["measured_impact"])),
        ("Review rounds", _list(
            [f"Round {r['round']}, asked by {_e(r['asked_by'])}: {_e(r['question'])}<br>{_e(r['statement'])}<br>"
             f"Before: {_e(r['verdict_before'])}, {_e(r['confidence_before'])}. After: {_e(r['verdict_after'])}, "
             f"{_e(r['confidence_after'])}.<br>Records found: {cite(r['records_found']) or 'none'}<br>"
             f"Sources checked: {_e(', '.join(r['sources_checked']) or 'none listed')}" for r in p["loops"]],
            "no round has been sent back")),
    ]
    rows = "".join(f'<tr id="{anchor[r["id"]]}"><td>{_e(r["id"])}</td><td>{_e(r["source"])}</td>'
                   f'<td>{_e(r["component"])}</td><td>{_e(r["time"])}</td><td>{_e(r["text"])}</td></tr>'
                   for r in p["evidence_records"])
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{_e(p['incident'])}</title>{STYLE}</head><body>"
            f"<h1>{_e(p['incident'])}</h1>{screen}{banner}"
            + "<details><summary><b>Details</b>: severity, causes, timeline, proposed change and measured impact</summary>"
            + "".join(f"<h2>{t}</h2>{body}" for t, body in sections) + "</details>"
            # the records stay open: every claim above links into them
            + f'<h2 id="decision">Decision</h2>{ask}<h2>Evidence records</h2><table>{rows}</table></body></html>\n')


def index(rows, out=OUT):
    """out/index.html: one row per incident of a run_all.py run, each linking to its page."""
    cells = ""
    for r in rows:
        name = f'<a href="{_e(r["link"])}">{_e(r["incident"])}</a>' if r["link"] else _e(r["incident"])
        cells += "<tr>" + "".join(f"<td>{x}</td>" for x in (name, _e(r["verdict"]), _e(r["confidence"]),
                                                            _e(r["severity"]), _e(r["note"]))) + "</tr>"
    head = "".join(f"<th>{t}</th>" for t in ("incident", "verdict", "confidence", "severity", "note"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        "<title>Incidents</title>" + STYLE + "</head><body><h1>Incidents</h1>"
        f"<table><tr>{head}</tr>{cells}</table><p>Nothing has been applied.</p></body></html>\n",
        encoding="utf-8", newline="\n")
    return out / "index.html"


def write(incident, package, out=OUT):
    """Write out/<incident>.json, .sha256 and .html; return the HTML path."""
    out.mkdir(parents=True, exist_ok=True)
    name = filename(incident)
    data = serialize(package)
    (out / f"{name}.json").write_bytes(data)
    (out / f"{name}.sha256").write_text(digest(data) + "\n", encoding="utf-8", newline="\n")
    try:  # a re-run that writes the very same report keeps the status a person gave it
        decided = json.loads((out / f"{name}.decision.json").read_bytes())
        decided = decided if decided["report_sha256"] == digest(data) else None
    except (OSError, ValueError, KeyError, TypeError):
        decided = None
    (out / f"{name}.html").write_text(render(package, decided), encoding="utf-8", newline="\n")
    return out / f"{name}.html"


def write_trace(incident, entries, traces=TRACES):
    """One masked JSON line per step."""
    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return mask(value) if isinstance(value, str) else value

    traces.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(clean(e)) for e in entries]
    (traces / f"{filename(incident)}.jsonl").write_text("".join(x + "\n" for x in lines),
                                                        encoding="utf-8", newline="\n")
