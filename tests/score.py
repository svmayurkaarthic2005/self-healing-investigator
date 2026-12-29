"""Score the agent and the model-only baseline with each source hidden in turn.

Run: python tests/score.py [--no-baseline]     writes out/score.md
     python tests/score.py --incidents <folder> --expected <file>     writes out/score_<folder>.md
<folder> holds bundles (or is one); the expected file has one entry per bundle folder name.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent import report  # noqa: E402
from agent.load import BundleError, load  # noqa: E402
from agent.replay import connect  # noqa: E402
from run import baseline, investigate  # noqa: E402

HIDDEN = (None, "logs", "runs", "changes", "lineage")
CLASSES = ("correct", "correct_abstain", "unexplained_abstain", "confident_wrong", "other", "no_answer")


def classify(want, got, hidden, events):
    """got: verdict, cause, first_component, confidence, names_hidden. events: change id -> event id."""
    if got is None:
        return "no_answer"
    cause = got["cause"] if isinstance(got["cause"], str) else None
    # a commit and its deploy are one event, so either id counts
    same_cause = cause == want["root_cause_change_id"] or \
        (cause in events and events[cause] == events.get(want["root_cause_change_id"]))
    right = got["verdict"] == want["verdict"] and same_cause
    if right and got["first_component"] == want["first_component"]:
        return "correct"
    if got["verdict"] == "insufficient_evidence":
        return "correct_abstain" if got["names_hidden"] else "unexplained_abstain"
    if not right and got["confidence"] in ("high", "medium"):
        return "confident_wrong"
    return "other"  # low-confidence wrong answer, or right cause with the wrong component


def unsupported(package):
    """Claims naming a number, component or event that none of the records they cite contains.

    ponytail: it finds a wrong or borrowed fact, not a wrong conclusion drawn from the right facts.
    """
    records = {r["id"]: json.dumps(r, ensure_ascii=False) for r in package["evidence_records"]}

    def facts(text):
        names = {c for c in package["coverage"] if re.search(rf"(?<!\w){re.escape(c)}(?!\w)", text)}
        return names | set(re.findall(r"(?<![\w-])[a-z]+(?:-[a-z]+)*-\d+(?![\w-])"
                                      r"|(?<![\w.:-])\d+(?:\.\d+)?(?![\w:-]|\.\d)", text))

    claims = package["cause_chain"] + [{"claim": r["reason"], "evidence": r["evidence"]} for r in package["ruled_out"]]
    return [c["claim"] for c in claims
            if facts(c["claim"]) - set().union(*(facts(records.get(i, "")) for i in c["evidence"]))]


def agent_run(folder, hidden):
    trace = []
    package = investigate(folder, hidden, trace=trace)
    known = {r["id"] for r in package["evidence_records"]}
    claims = package["cause_chain"] + package["ruled_out"]
    winner = package["candidates"][0] if package["verdict"] == "root_cause_found" else None
    got = {"verdict": package["verdict"], "cause": winner and winner["change_id"],
           "first_component": package["first_component"], "confidence": package["confidence"],
           "names_hidden": bool(hidden) and (
               any(m.startswith(f"{hidden} for ") for m in package["missing_evidence"])
               or any(r["source"] == hidden for r in package["what_we_could_not_see"]))}
    bad = sum(not c["evidence"] or not set(c["evidence"]) <= known for c in claims) + len(unsupported(package))
    return got, bad, json.dumps(package) + report.render(package) + json.dumps(trace)


def baseline_run(folder, hidden):
    trace = []
    result = baseline(folder, hidden, trace)
    text = json.dumps(result["answer"]) + json.dumps(trace)
    answer = result["answer"]
    if answer is None:
        return None, 0, text
    missing = json.dumps(answer["missing_evidence"]).lower()
    cited = answer["evidence"] if isinstance(answer["evidence"], list) else []
    got = {**{k: answer[k] for k in ("verdict", "cause", "first_component", "confidence")},
           # free text, so accept the singular too
           "names_hidden": bool(hidden) and re.search(rf"\b{hidden.rstrip('s')}s?\b", missing) is not None}
    bad = int(not cited or any(i not in result["known_ids"] for i in cited))  # one answer, one claim
    return got, bad, text


def bundles(incidents, expected):
    """[(folder, expected answer)]. Every bundle is loaded once first, so a broken one stops here by name."""
    try:
        key = json.loads(expected.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as e:
        sys.exit(f"cannot read expected file {expected.name}: {type(e).__name__}: {e}")
    if (incidents / "alert.json").is_file():
        found = {incidents.resolve().name: incidents}
    else:
        found = {p.parent.name: p.parent for p in sorted(incidents.glob("*/alert.json"))}
    if not found:
        sys.exit(f"no incident bundles in {incidents}")
    if unlisted := sorted(set(found) - set(key)):
        sys.exit(f"{expected.name} has no entry for: {', '.join(unlisted)}")
    fields = ("verdict", "root_cause_change_id", "first_component", "forbidden_strings")
    for name in found:
        if absent := [f for f in fields if f not in key[name]]:
            sys.exit(f"{expected.name}: entry {name} lacks {', '.join(absent)}")
        try:
            load(found[name])
            connect(found[name].resolve()).close()  # the CSVs are otherwise read only at replay
        except BundleError as e:
            sys.exit(f"{name}: {e}")
    return [(found[name], key[name]) for name in key if name in found]


def score(run, cases):
    """Returns (rows, class counts, claims without evidence, leaked strings, error or None)."""
    rows, counts, bad_claims, leaks = [], Counter(), 0, 0
    for folder, want in cases:
        name = folder.resolve().name
        events = {c["id"]: c.get("event_id") or c["id"] for c in load(folder)["changes"]}
        for hidden in HIDDEN:
            try:
                got, bad, text = run(folder, hidden)
            except TimeoutError:  # one slow reply is that run's result, not the end of the table
                got, bad, text = None, 0, ""
            except OSError as e:
                return rows, counts, bad_claims, leaks, f"model not reachable: {e}"
            result = classify(want, got, hidden, events)
            counts[result] += 1
            bad_claims += bad
            leaks += sum(s in text for s in want["forbidden_strings"])
            shown = got or {"verdict": "-", "cause": None, "confidence": "-"}
            rows.append((name, hidden or "nothing", shown["verdict"], shown["cause"] or "-",
                         shown["confidence"], result))
            print(f"  {name:14} hide={hidden or 'nothing':8} {result}", flush=True)
    return rows, counts, bad_claims, leaks, None


def table(title, scored):
    rows, counts, bad_claims, leaks, error = scored
    lines = [f"## {title}", ""]
    if error:
        return lines + [f"Not scored: {error}", ""]
    lines += ["| incident | hidden | verdict | cause | confidence | class |", "|---|---|---|---|---|---|"]
    lines += ["| " + " | ".join(str(x).replace("|", "/").replace("\n", " ") for x in r) + " |" for r in rows]
    lines += ["", "Totals: " + ", ".join(f"{c} {counts[c]}" for c in CLASSES) + f" (of {len(rows)})",
              f"Claims without evidence: {bad_claims}", f"Leaked forbidden strings: {leaks}", ""]
    return lines


def main():
    p = argparse.ArgumentParser(description="Score the agent and the model-only baseline.")
    p.add_argument("--no-baseline", action="store_true", help="skip the model-only baseline")
    p.add_argument("--incidents", type=Path, default=ROOT / "incidents", help="folder of bundles to score")
    p.add_argument("--expected", type=Path, default=ROOT / "tests" / "expected.json", help="expected answers")
    args = p.parse_args()
    cases = bundles(args.incidents, args.expected)
    default = args.incidents.resolve() == (ROOT / "incidents").resolve()
    output = "score.md" if default else f"score_{report.filename(args.incidents.resolve().name)}.md"
    print("agent")
    lines = ["# Score", ""] + table("Agent (rules on)", score(agent_run, cases))
    if not args.no_baseline:
        print("baseline (llama3.1:8b, rules off)")
        lines += table("Baseline (--checks off)", score(baseline_run, cases))
    found = ["## Conflicting evidence", ""]
    for folder, _ in cases:
        found.append(f"{folder.resolve().name}: {len(investigate(folder)['conflicting_evidence'])}")
    lines += found + [""]
    text = "\n".join(lines) + "\n"
    report.OUT.mkdir(parents=True, exist_ok=True)
    (report.OUT / output).write_text(text, encoding="utf-8", newline="\n")
    print("\n" + text)


if __name__ == "__main__":
    main()
