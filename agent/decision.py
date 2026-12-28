"""The human gate: approve, reject or send back, each bound to what was reviewed. Nothing is applied."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .load import fingerprint
from .mask import mask

ROOT = Path(__file__).resolve().parent.parent
WORDS = ("approve", "reject", "investigate")
ROUNDS = 3


def serialize(package):
    """The exact bytes of a report file, so the page can print the hash of the file beside it."""
    return (json.dumps(package, indent=2) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_report(report):
    """(package, sha) of a report that is still the file the investigator wrote."""
    try:
        data = report.read_bytes()
        package = json.loads(data)
        for key in ("verdict", "confidence", "proposed_change", "inputs", "input_folder", "round"):
            package[key]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValueError(f"cannot read a report from {report.name}: {type(e).__name__}") from None
    sha = digest(data)
    try:
        written = report.with_suffix(".sha256").read_text(encoding="utf-8").strip()
    except OSError:
        raise ValueError(f"no recorded hash beside {report.name}; run the investigation again") from None
    if written != sha:
        raise ValueError(f"{report.name} has changed since it was written: its hash is now {sha}")
    return package, sha


def changed_inputs(package):
    """["<file> changed|added|removed"] comparing the bundle now with what the report was built from."""
    folder = ROOT / package["input_folder"]
    if not folder.is_dir():
        raise ValueError(f"cannot check the inputs: the bundle folder {package['input_folder']} is not there")
    then, now = {}, {}
    for side, entries in ((then, package["inputs"]), (now, fingerprint(folder))):
        for entry in entries:
            side.setdefault(entry["file"], []).append(entry["sha256"])
    return [f"{name} {'added' if name not in then else 'removed' if name not in now else 'changed'}"
            for name in sorted({*then, *now}) if then.get(name) != now.get(name)]


def escalation(owner, component):
    who = owner or f"the owner of {component} (the bundle names no owner, so name one before handing this over)"
    return f"Round {ROUNDS} of {ROUNDS}: there are no further rounds, so escalate to {who}."


def decide(report, decision, by, reason, out, expect_sha=None, question=None):
    """Write out/<name>.decision.json and return its path. ValueError means refused; the report is only read."""
    report, out = Path(report), Path(out)
    by, reason, asked = by.strip(), reason.strip(), (question or "").strip()
    if decision not in WORDS:
        raise ValueError(f"decision must be one of {', '.join(WORDS)}, not {mask(decision)!r}")
    if not by or not reason:
        raise ValueError("--by and --reason must not be empty")
    if decision == "investigate" and not asked:
        raise ValueError("investigate needs --question: what should be checked")
    if decision != "investigate" and question is not None:
        raise ValueError("--question goes with investigate only")
    if report.resolve().parent != out.resolve():
        raise ValueError(f"{report.name} is not in out/: decide on the report the investigator wrote there")
    package, sha = read_report(report)
    if expect_sha and expect_sha.strip().lower() != sha:
        raise ValueError(f"{report.name} has changed since it was reviewed: its hash is now {sha}")
    path = out / f"{report.stem}.decision.json"
    already = f"a decision is already recorded in {path}"
    if path.exists():
        raise ValueError(already)
    if changed := changed_inputs(package):
        raise ValueError(f"inputs have changed since the report was built: {', '.join(changed)}. "
                         "Run the investigation again and review the new report")
    if decision == "approve" and package["verdict"] != "root_cause_found":
        raise ValueError(f"nothing to approve: the verdict is {package['verdict']}; reject or investigate instead")
    if decision == "investigate" and package["round"] >= ROUNDS:
        raise ValueError(f"three rounds reached: escalate instead. {package['escalation']}")

    record = {"decision": decision, "by": mask(by), "reason": mask(reason),
              **({"question": mask(asked)} if asked else {}),
              "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "report_sha256": sha,
              "verdict": package["verdict"], "confidence": package["confidence"],
              "proposed_change": package["proposed_change"]}
    out.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("x", encoding="utf-8", newline="\n") as f:  # "x": one decision, never overwritten
            f.write(json.dumps(record, indent=2) + "\n")
    except FileExistsError:
        raise ValueError(already) from None
    return path


def sent_back(report, out):
    """(previous package, decision record) for a report a reviewer sent back; ValueError otherwise."""
    report = Path(report)
    package, sha = read_report(report)
    try:
        record = json.loads((Path(out) / f"{report.stem}.decision.json").read_text(encoding="utf-8"))
        asked = record["decision"] == "investigate" and record["report_sha256"] == sha
    except (OSError, ValueError, KeyError, TypeError):
        asked = False
    if not asked:
        raise ValueError(f"{report.name} was not sent back: record an investigate decision on it first")
    return package, record


def sources(previous):
    """What the previous round lacked or leaned on, as "component source" lines."""
    seen = {(c, s) for c, parts in previous["coverage"].items() for s, status in parts.items() if status != "complete"}
    seen |= {(r["component"], r["source"]) for r in previous["what_we_could_not_see"]}
    records = {r["id"]: r for r in previous["evidence_records"]}
    seen |= {(records[i]["component"], records[i]["source"]) for row in previous["what_would_change_the_answer"]
             for i in row["records_removed"] if i in records}
    unreplayed = previous["replay"]["status"] != "ran"
    seen |= {(c["component"], "data") for c in previous["candidates"] if unreplayed and c["type"] == "change"}
    if all(c["confidence"] == "insufficient" for c in previous["candidates"]):  # nothing stands: look everywhere
        seen |= {(c, s) for c in previous["coverage"] for s in ("logs", "runs", "changes", "data")}
    return [f"{component} {source}" for component, source in sorted(seen)]


def loop_entry(previous, asked, package, files):
    """One line of history. The reviewer's words are copied in and take no part in anything else."""
    before = {r["id"]: r for r in previous["evidence_records"]}
    found = [r["id"] for r in package["evidence_records"] if before.get(r["id"]) != r]
    was, now = ((p["verdict"], p["confidence"]) for p in (previous, package))
    if not found and was == now and not files:
        statement = "Nothing new was found."
    else:
        statement = (f"New or changed records: {', '.join(found)}." if found else "No new record was found.") + (
            f" The answer stays {was[0]} ({was[1]})." if was == now
            else f" The answer went from {was[0]} ({was[1]}) to {now[0]} ({now[1]}).") + (
            f" Input files: {', '.join(files)}." if files else "")
    return {"round": package["round"], "asked_by": asked["by"], "question": asked["question"],
            "sources_checked": sources(previous), "records_found": found,
            "verdict_before": was[0], "confidence_before": was[1],
            "verdict_after": now[0], "confidence_after": now[1], "statement": statement}
