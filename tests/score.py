"""Score the agent and the model-only baseline with each source hidden in turn.

Run: python tests/score.py [--no-baseline]     writes out/score.md
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent import report  # noqa: E402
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
    bad = sum(not c["evidence"] or not set(c["evidence"]) <= known for c in claims)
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


def score(run):
    """Returns (rows, class counts, claims without evidence, leaked strings, error or None)."""
    key = json.loads((ROOT / "tests" / "expected.json").read_text(encoding="utf-8"))
    rows, counts, bad_claims, leaks = [], Counter(), 0, 0
    for name, want in key.items():
        folder = ROOT / "incidents" / name
        changes = (folder / "changes.jsonl").read_text(encoding="utf-8").splitlines()
        events = {c["id"]: c["event_id"] for c in map(json.loads, filter(str.strip, changes))}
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
    print("agent")
    lines = ["# Score", ""] + table("Agent (rules on)", score(agent_run))
    if "--no-baseline" not in sys.argv:
        print("baseline (llama3.1:8b, rules off)")
        lines += table("Baseline (--checks off)", score(baseline_run))
    text = "\n".join(lines) + "\n"
    report.OUT.mkdir(parents=True, exist_ok=True)
    (report.OUT / "score.md").write_text(text, encoding="utf-8", newline="\n")
    print("\n" + text)


if __name__ == "__main__":
    main()
