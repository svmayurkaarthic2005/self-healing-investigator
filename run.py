"""Investigate one incident (read-only): python run.py incidents/<name>"""
import argparse
import json
import os
import re
import sys
from pathlib import Path
from time import perf_counter

from agent import causes, evidence, model, report, severity
from agent.decision import ROOT, ROUNDS, changed_inputs, decide, escalation, loop_entry, read_report, sent_back
from agent.gaps import basis, cap, could_not_see, gaps, would_change
from agent.group import group, impact as downstream_impact, timeline
from agent.load import CALLS, BundleError, load
from agent.mask import mask
from agent.replay import NOTE, compare_days, measure
from agent.triage import closure, triage
from agent.verify import verify


def from_project(folder):
    """The bundle folder as typed from the project folder, so a later decision can find its files again."""
    try:
        return Path(os.path.relpath(folder, ROOT)).as_posix()
    except ValueError:  # another drive
        return Path(folder).resolve().as_posix()


def leading(ranked):
    """The component of the best-supported candidates, or None when equals disagree: ids must not break the tie."""
    top = {c["component"] for c in ranked if causes.order(c)[:-1] == causes.order(ranked[0])[:-1]}
    return top.pop() if len(top) == 1 else None


def investigate(folder, hidden=None, use_model=False, trace=None, number=0):
    """Return the report package for one incident in the folder. Appends one entry per step to trace."""
    trace = [] if trace is None else trace
    clock = perf_counter()

    def step(name, inputs, outputs, **extra):
        nonlocal clock
        now = perf_counter()
        trace.append({"step": name, "seconds": round(now - clock, 4), "input_ids": inputs,
                      "output_ids": outputs, "tool_calls": list(CALLS), **extra})
        CALLS.clear()
        clock = now

    CALLS.clear()
    bundle = evidence.hide(load(folder), hidden)
    step("load", [a["id"] for a in bundle["alerts"]], [x["id"] for s in ("runs", "changes", "logs") for x in bundle[s]],
         files_hashed=len(bundle["inputs"]))
    groups = group(bundle)
    alerts = groups[number]["alerts"]
    alert = alerts[0]
    bundle = {**bundle, "alert": alert, "group": alerts}
    step("group", [a["id"] for a in bundle["alerts"]], [a["id"] for a in alerts])
    check = triage(bundle)
    real = {"id": "alert-is-real", "about": f"{alert['metric']} on {alert['component']} is a fault"}
    step("triage", [alert["id"]], check["evidence"], opened=[real], closed=[
        {"id": real["id"], "outcome": "rejected" if check["false_alarm"] else "kept", "reason": check["reason"]}])
    records, coverage = evidence.gather(bundle)
    step("evidence", [alert["id"]], [r["id"] for r in records])

    ranked, ruled_out, unseen, changers = [], [], [], []
    replayed, proofs = {"status": "not_run", "reason": "false alarm", "note": NOTE,
                        "baselines": {}, "reverts": []}, []
    compared, not_compared = [], []
    kept = {}
    if check["false_alarm"]:
        verdict, level, winner = "false_alarm", "medium", None
        coverage_gaps = []
        if not check.get("doubt") and len(check["evidence"]) > 1:  # does the run's own log tell another story?
            said = evidence.conflicts([evidence.as_record(s, x) for s in ("logs", "runs") for x in bundle[s]
                                       if s == "runs" or causes.cut(x["text"])])  # a planted order is not a report
            check["doubt"] = next((f"which is right: {x['text']}" for x in said
                                   if x["records"][0] == check["evidence"][1]), None)
        if check.get("doubt"):  # no cause is looked for; the reader is told what disagrees
            verdict, level, coverage_gaps = "insufficient_evidence", "insufficient", [check["doubt"]]
            replayed["reason"] = "no cause was looked for"
    else:
        result = causes.analyze(bundle, records, coverage)
        ranked, ruled_out, replayed, proofs = (result[k] for k in ("ranked", "ruled_out", "replayed", "proofs"))
        verdict, level, winner = result["verdict"], result["level"], result["winner"]
        kept = result["kept"]
        step("causes", [r["id"] for r in records], [c["id"] for c in ranked] + [r["id"] for r in proofs],
             **report.hypotheses(ranked, ruled_out, winner, records + proofs, replayed))
        coverage_gaps = gaps(coverage, ranked, replayed["reason"])
        if all(c["confidence"] == "insufficient" for c in ranked):  # no cause stands, so look at the data itself
            compared, not_compared = compare_days(bundle)
            step("compare", [alert["id"]], [r["id"] for r in compared])
        unseen = could_not_see(bundle, coverage, result)
        limit = cap if unseen else str
        level = limit(level)
        changers = would_change(bundle, records, coverage, result, limit)
        step("gaps", [c["id"] for c in ranked], [r["removed_event"] for r in changers]
             + [f"{r['component']}:{r['source']}" for r in unseen])

    # records cited by triage may be older than the admissible window; add them so claims resolve
    have = {r["id"] for r in records}
    records = [evidence.alert_record(a) for a in alerts] + records + [
        evidence.as_record("runs", r) for r in bundle["runs"] if r["id"] in check["evidence"] and r["id"] not in have] + proofs + compared
    events, untimed = timeline(bundle, alerts, [r for r in records if r["source"] == "alert"
                                                 or r["id"] in have])
    # a jump with no jump upstream of it is where the change entered; with several such, none is chosen
    origins = [r for r in compared if not any(o is not r and causes.depends(bundle, r["component"], o["component"])
                                              for o in compared)]
    writers = {}
    for r in compared:
        above = bundle["components"][r["component"]].get("depends_on", [])
        writers[r["component"]] = above[0] if len(above) == 1 else r["component"]
    first = None
    if verdict != "false_alarm":
        blind = [c for c in closure(bundle) if "missing" in coverage.get(c, {}).values()]
        first = (writers[origins[0]["component"]] if len(origins) == 1 else None) or \
            (winner or {}).get("component") or leading(ranked) or \
            (blind[-1] if blind else alert["component"])
    below, seen = downstream_impact(bundle, alerts, first)
    impact = severity.severity(bundle, first)
    domain = severity.failure_domain(bundle, winner, records)
    # lineage entries that severity or the downstream list cite; a record already listed is not listed again
    cited = dict.fromkeys(impact["evidence_ids"] + [i for entry in below for i in entry["evidence"]]
                          + [f"lineage:{r['component']}" for r in compared])  # shows which job writes the table
    have_ids = {r["id"] for r in records}
    records += [r for r in severity.lineage_records(bundle, list(cited)) + seen if r["id"] not in have_ids]
    flagged, hits = causes.screen(bundle)
    listed = {r["id"] for r in records}
    records += [{**r, "source": f"flagged_{r['source']}"} for r in flagged if r["id"] not in listed]
    both = [evidence.as_record(s, x) for s in ("logs", "runs") for x in bundle[s]]
    disputes = evidence.conflicts(both)
    listed = {r["id"] for r in records}
    cited = {i for x in disputes for i in x["records"]} - listed
    records += [{**r, "source": f"conflicting_{r['source']}"} for r in both if r["id"] in cited]
    known = {r["id"] for r in records}
    report.claim("severity", impact["evidence_ids"], known)

    chain = [report.claim(f"{alert['metric']} on {alert['component']} was {alert['observed']}, expected "
                          f"{alert['expected_range']}; {check['reason']}.", check["evidence"], known)]
    if winner:
        chain.append(report.claim(f"{winner['component']}: {winner['description']}",
                                  winner["evidence"] + winner.get("unlinked_changes", []), known))
    if len(alerts) > 1:
        chain.append(report.claim("Alerts grouped: " + "; ".join(groups[number]["reasons"]) + ".",
                                  [a["id"] for a in alerts], known))
    for x in disputes:
        report.claim(x["text"], x["records"], known)
    for hit in hits:
        if hit["record_id"] in {r["id"] for r in records}:  # the rest name a place, such as the folder
            report.claim("suspicious content", [hit["record_id"]], known)
    for entry in below:
        report.claim("downstream impact", entry["evidence"], known)
    for r in compared:
        chain.append(report.claim(f"The data changed there between the last good day and the failing day: {r['text']}. "
                                  f"Written by {writers[r['component']]}.",
                                  [r["id"], f"lineage:{r['component']}"], known))
    if len(origins) == 1:
        writer = writers[origins[0]["component"]]
        sources = ", ".join(bundle["components"].get(writer, {}).get("depends_on", [])) or "its source"
        coverage_gaps.append(f"what {writer} received that day: the delivery from {sources}, or a change or log of "
                             f"{writer} that explains the jump ({origins[0]['text']})")
    elif origins:
        coverage_gaps.append(f"which of {', '.join(r['component'] for r in origins)} changed first: "
                             "the jumps are on separate branches")
    coverage_gaps += not_compared
    ruled_out = [{"id": r["id"], "reason": r["reason"], "evidence": report.claim(r["reason"], r["evidence"], known)["evidence"]} for r in ruled_out]

    records = [{**r, "text": causes.authored(r["text"])} if r["source"].endswith("changes") else r for r in records]

    package = {
        "incident": mask(os.path.basename(os.path.normpath(folder))) + (f"-{number + 1}" if len(groups) > 1 else ""),
        "grouping": {"number": number + 1, "of": len(groups), "status": groups[number]["grouping"],
                     "alerts": [a["id"] for a in alerts], "reasons": groups[number]["reasons"]},
        "verdict": verdict,
        "basis": basis(verdict, winner, ranked, coverage, check.get("doubt")),
        "severity": impact,
        "failure_domain": domain,
        "timeline": events,
        "timeline_untimed": untimed,
        "downstream_impact": below,
        "suspicious_content": hits,
        "conflicting_evidence": disputes,
        "similar_incidents": report.similar(bundle["history"], domain["domain"], alert["signal"]),
        "summary": report.summarize(verdict, level, winner, alert, check["reason"], disputes),
        "summary_source": "template",
        "summary_evidence": chain[0]["evidence"],
        "first_component": first,
        "cause_chain": chain,
        "candidates": ranked,
        "ruled_out": ruled_out,
        "confidence": level,
        "missing_evidence": coverage_gaps,
        "what_would_change_the_answer": changers,
        "what_we_could_not_see": unseen,
        "coverage": coverage,
        "replay": replayed,
        "evidence_records": records,
        "proposed_change": report.proposal(verdict, winner, bundle=bundle, records=records, gaps=coverage_gaps,
                                           unseen=unseen, check=check, replayed=replayed, where=first),
        "measured_impact": measure(bundle, replayed, kept, winner),
        "masked_counts": bundle["masked_counts"],
        "inputs": bundle["inputs"],
        "input_folder": mask(from_project(folder)),
        "round": 1,
        "loops": [],
        "escalation": None,
        "decision": None,
    }
    if use_model:  # last, on a finished package: the model cannot reach verdict or confidence
        lineage = list(bundle["components"])
        entries = model.apply(package, lineage)
        for extra in entries:
            step("model", [c["id"] for c in package["candidates"]], package["summary_evidence"], **extra)
    step("report", [r["id"] for r in records], [package["incident"]], round=1, loops=0)
    return package


def again(folder, report_path, use_model):
    """The next round for a report that was sent back. Earlier rounds are only read. Returns the HTML path."""
    started = perf_counter()
    previous, asked = sent_back(report_path, report.OUT)
    number = previous["round"] + 1
    if number > ROUNDS:
        raise ValueError(f"three rounds reached: escalate instead. {previous['escalation']}")
    if Path(folder).resolve() != (ROOT / previous["input_folder"]).resolve():
        raise ValueError(f"that report was built from {previous['input_folder']}, not from this folder")
    name = re.sub(r"\.r\d+$", "", Path(report_path).stem) + f".r{number}"
    if (report.OUT / f"{name}.json").exists():
        raise ValueError(f"out/{name}.json already exists; decide on that round")
    bundle = load(folder)
    first = previous["grouping"]["alerts"][0]
    groups = [i for i, g in enumerate(group(bundle)) if first in [a["id"] for a in g["alerts"]]]
    if not groups:
        raise ValueError(f"alert {first} is no longer in the bundle")
    files, trace = changed_inputs(previous), []
    package = investigate(folder, use_model=use_model, trace=trace, number=groups[0])
    package["round"] = number
    package["loops"] = previous["loops"] + [loop_entry(previous, asked, package, files)]
    last = package["loops"][-1]  # the trace says why this round was run and what it changed
    trace.insert(-1, {"step": "loop", "seconds": 0.0, "input_ids": [previous["incident"]],
                      "output_ids": last["records_found"], "tool_calls": [], **last})
    trace[-1].update(round=number, loops=len(package["loops"]))
    if number == ROUNDS:
        where = package["first_component"] or package["grouping"]["alerts"][0]
        package["escalation"] = escalation(bundle["components"].get(where, {}).get("owner"), where)
    path = report.write(name, package)
    trace[-1]["wall_seconds"] = round(perf_counter() - started, 4)
    report.write_trace(name, trace)
    return path


def baseline(folder, hidden=None, trace=None):
    """--checks off: the model decides alone on the same masked records."""
    bundle = evidence.hide(load(folder), hidden)
    bundle = {**bundle, "alert": group(bundle)[0]["alerts"][0]}
    answer, entries = model.baseline(bundle)
    if trace is not None:
        for entry in entries:
            trace.append({**entry, "input_ids": [bundle["alert"]["id"]], "output_ids": []})
    return {"incident": mask(os.path.basename(os.path.normpath(folder))),
            "answer": json.loads(mask(json.dumps(answer))) if answer else None,
            "known_ids": [bundle["alert"]["id"]] + [x["id"] for s in ("runs", "changes", "logs") for x in bundle[s]]}


class Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse quotes what was typed, which can hold a secret
        for arg in sys.argv[1:]:
            message = message.replace(repr(arg)[1:-1], mask(arg)).replace(arg, mask(arg))
        super().error(mask(message))


def main():
    p = Parser(description="Read-only investigator for one data-platform incident.")
    p.add_argument("incident", nargs="?", help="incident folder, e.g. incidents/<name>")
    p.add_argument("--decide", nargs=2, metavar=("REPORT", "approve|reject|investigate"), help="record a human decision")
    p.add_argument("--by", help="who decides (with --decide)")
    p.add_argument("--reason", help="why (with --decide)")
    p.add_argument("--expect-sha", help="refuse if the report's SHA-256 differs (with --decide)")
    p.add_argument("--question", help="what should be checked (with --decide ... investigate)")
    p.add_argument("--again", metavar="REPORT", help="run the next round for a report that was sent back")
    p.add_argument("--verify", metavar="REPORT", help="incident is a later export: did the alerted numbers come back?")
    p.add_argument("--no-model", action="store_true", help="skip Ollama; a template writes the summary")
    p.add_argument("--hide", choices=["logs", "runs", "changes", "lineage"], help="withhold one evidence source")
    p.add_argument("--checks", choices=["on", "off"], default="on", help="off: baseline, the model decides without the rules (default: on)")
    args = p.parse_args()
    model.load_env()
    if args.decide:
        if args.incident or not (args.by or "").strip() or not (args.reason or "").strip():
            p.error("--decide takes no incident folder and needs a non-empty --by and --reason")
        target, word = args.decide
        try:
            path = decide(target, word, args.by, args.reason, report.OUT, args.expect_sha, args.question)
        except ValueError as e:
            print(f"refused: {mask(str(e))}", file=sys.stderr)
            sys.exit(2)
        print(f"recorded, nothing was applied: {word} saved in {path}")
        package = json.loads(Path(target).read_bytes())  # the page shows the status; the report itself is not touched
        page = Path(target).with_suffix(".html")
        page.write_text(report.render(package, json.loads(path.read_bytes())), encoding="utf-8", newline="\n")
        if word == "investigate":
            print("next:", report.again_command(package), sep="\n")
        return
    if not args.incident:
        p.error("give an incident folder, or --decide")
    if not os.path.isdir(args.incident):
        p.error(f"not a folder: {args.incident}")
    if args.verify:
        try:
            result = verify(read_report(Path(args.verify))[0], args.incident)
        except BundleError as e:
            sys.exit(str(e))
        except ValueError as e:
            print(f"refused: {mask(str(e))}", file=sys.stderr)
            sys.exit(2)
        except (OSError, KeyError, TypeError) as e:
            sys.exit(f"bad input or failure: {type(e).__name__}: {mask(str(e))}")
        for check in result["checks"]:
            print(f"{check['component']}: {check['outcome']} ({check['seen']})")
        print(f"{result['outcome']}. This is what the later export records; it does not show what brought it about.")
        return
    if args.again:
        try:
            path = again(args.incident, args.again, not args.no_model)
        except BundleError as e:
            sys.exit(str(e))
        except ValueError as e:
            print(f"refused: {mask(str(e))}", file=sys.stderr)
            sys.exit(2)
        package = json.loads(path.with_suffix(".json").read_bytes())
        print(f"round {package['round']}: {package['loops'][-1]['statement']} -> {path}")
        return
    trace = []
    if args.checks == "off":
        if args.no_model:
            p.error("--checks off needs the model")
        try:
            result = baseline(args.incident, args.hide, trace)
        except BundleError as e:
            sys.exit(str(e))
        except (OSError, KeyError, ValueError, TypeError) as e:
            sys.exit(f"baseline failed: {type(e).__name__}: {mask(str(e))}")
        name = report.filename(result["incident"]) + ".baseline"
        report.OUT.mkdir(parents=True, exist_ok=True)
        (report.OUT / f"{name}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        report.write_trace(name, trace)
        print(f"{result['incident']}: baseline answer {json.dumps(result['answer'])}")
        return
    number, total = 0, 1
    while number < total:  # unrelated alerts are separate incidents, each with its own package
        trace, started = [], perf_counter()
        try:
            package = investigate(args.incident, args.hide, not args.no_model, trace, number)
        except BundleError as e:
            sys.exit(str(e))
        except (OSError, KeyError, ValueError, TypeError) as e:
            sys.exit(f"bad input or failure: {type(e).__name__}: {mask(str(e))}")
        path = report.write(package["incident"], package)
        trace[-1]["wall_seconds"] = round(perf_counter() - started, 4)
        report.write_trace(package["incident"], trace)
        print(f"{package['incident']}: {package['verdict']} (confidence {package['confidence']}) -> {path}")
        number, total = number + 1, package["grouping"]["of"]


if __name__ == "__main__":
    main()
