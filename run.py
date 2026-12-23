"""Investigate one incident (read-only): python run.py incidents/<name>"""
import argparse
import json
import os
import sys
from time import perf_counter

from agent import causes, evidence, model, report
from agent.gaps import cap, could_not_see, gaps, would_change
from agent.load import load
from agent.mask import mask
from agent.replay import NOTE
from agent.triage import closure, triage


def investigate(folder, hidden=None, use_model=False, trace=None):
    """Return the report package for one incident folder. Appends one entry per step to trace."""
    trace = [] if trace is None else trace
    clock = perf_counter()

    def step(name, inputs, outputs, **extra):
        nonlocal clock
        now = perf_counter()
        trace.append({"step": name, "seconds": round(now - clock, 4), "input_ids": inputs,
                      "output_ids": outputs, **extra})
        clock = now

    bundle = evidence.hide(load(folder), hidden)
    alert = bundle["alert"]
    step("load", [alert["id"]], [x["id"] for s in ("runs", "changes", "logs") for x in bundle[s]])
    check = triage(bundle)
    step("triage", [alert["id"]], check["evidence"])
    records, coverage = evidence.gather(bundle)
    step("evidence", [alert["id"]], [r["id"] for r in records])

    ranked, ruled_out, unseen, changers = [], [], [], []
    replayed, proofs = {"status": "not_run", "reason": "false alarm", "note": NOTE,
                        "baselines": {}, "reverts": []}, []
    if check["false_alarm"]:
        verdict, level, winner = "false_alarm", "medium", None
        coverage_gaps = []
    else:
        result = causes.analyze(bundle, records, coverage)
        ranked, ruled_out, replayed, proofs = (result[k] for k in ("ranked", "ruled_out", "replayed", "proofs"))
        verdict, level, winner = result["verdict"], result["level"], result["winner"]
        step("causes", [r["id"] for r in records], [c["id"] for c in ranked] + [r["id"] for r in proofs])
        coverage_gaps = gaps(coverage, ranked, replayed["reason"])
        unseen = could_not_see(bundle, coverage, result)
        limit = cap if unseen else str
        level = limit(level)
        changers = would_change(bundle, records, coverage, result, limit)
        step("gaps", [c["id"] for c in ranked], [r["removed_event"] for r in changers]
             + [f"{r['component']}:{r['source']}" for r in unseen])

    # records cited by triage may be older than the admissible window; add them so claims resolve
    have = {r["id"] for r in records}
    records = [evidence.alert_record(alert)] + records + [
        evidence.as_record("runs", r) for r in bundle["runs"] if r["id"] in check["evidence"] and r["id"] not in have] + proofs
    known = {r["id"] for r in records}

    chain = [report.claim(f"{alert['metric']} on {alert['component']} was {alert['observed']}, expected "
                          f"{alert['expected_range']}; {check['reason']}.", check["evidence"], known)]
    if winner:
        chain.append(report.claim(f"{winner['component']}: {winner['description']}", winner["evidence"], known))
    ruled_out = [{"id": r["id"], "reason": r["reason"], "evidence": report.claim(r["reason"], r["evidence"], known)["evidence"]} for r in ruled_out]

    first = None
    if verdict != "false_alarm":
        blind = [c for c in closure(bundle) if "missing" in coverage.get(c, {}).values()]
        first = (winner or (ranked[0] if ranked else None) or {}).get("component") or \
                (blind[-1] if blind else alert["component"])

    package = {
        "incident": mask(os.path.basename(os.path.normpath(folder))),
        "verdict": verdict,
        "summary": report.summarize(verdict, level, winner, alert, check["reason"]),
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
        "proposed_change": report.proposal(verdict, winner),
        "masked_counts": bundle["masked_counts"],
        "decision": None,
    }
    if use_model:  # last, on a finished package: the model cannot reach verdict or confidence
        lineage = list(bundle["components"])
        entries = model.apply(package, lineage)
        for extra in entries:
            step("model", [c["id"] for c in package["candidates"]], package["summary_evidence"], **extra)
    step("report", [r["id"] for r in records], [package["incident"]])
    return package


def baseline(folder, hidden=None, trace=None):
    """--checks off: the model decides alone on the same masked records."""
    bundle = evidence.hide(load(folder), hidden)
    answer, entries = model.baseline(bundle)
    if trace is not None:
        for entry in entries:
            trace.append({**entry, "input_ids": [bundle["alert"]["id"]], "output_ids": []})
    return {"incident": mask(os.path.basename(os.path.normpath(folder))),
            "answer": json.loads(mask(json.dumps(answer))) if answer else None,
            "known_ids": [bundle["alert"]["id"]] + [x["id"] for s in ("runs", "changes", "logs") for x in bundle[s]]}


def main():
    p = argparse.ArgumentParser(description="Read-only investigator for one data-platform incident.")
    p.add_argument("incident", help="incident folder, e.g. incidents/<name>")
    p.add_argument("--no-model", action="store_true", help="skip Ollama; a template writes the summary")
    p.add_argument("--hide", choices=["logs", "runs", "changes", "lineage"], help="withhold one evidence source")
    p.add_argument("--checks", choices=["on", "off"], default="on", help="off: baseline, the model decides without the rules (default: on)")
    args = p.parse_args()
    if not os.path.isdir(args.incident):
        p.error(f"not a folder: {args.incident}")
    trace = []
    if args.checks == "off":
        if args.no_model:
            p.error("--checks off needs the model")
        try:
            result = baseline(args.incident, args.hide, trace)
        except (OSError, KeyError, ValueError, TypeError) as e:
            sys.exit(f"baseline failed: {type(e).__name__}: {mask(str(e))}")
        name = report.filename(result["incident"]) + ".baseline"
        report.OUT.mkdir(parents=True, exist_ok=True)
        (report.OUT / f"{name}.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        report.write_trace(name, trace)
        print(f"{result['incident']}: baseline answer {json.dumps(result['answer'])}")
        return
    try:
        package = investigate(args.incident, args.hide, not args.no_model, trace)
    except (OSError, KeyError, ValueError, TypeError) as e:
        sys.exit(f"bad input or failure: {type(e).__name__}: {mask(str(e))}")
    path = report.write(package["incident"], package)
    report.write_trace(package["incident"], trace)
    print(f"{package['incident']}: {package['verdict']} (confidence {package['confidence']}) -> {path}")


if __name__ == "__main__":
    main()
