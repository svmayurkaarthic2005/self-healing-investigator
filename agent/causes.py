"""Propose candidate causes from evidence and rank them."""
import difflib
import json
import re
import sys
from pathlib import Path

from .confidence import confidence
from .evidence import as_record, conflicts, record
from .load import SOURCES
from .replay import replay
from .triage import closure

def load_playbooks(path):
    """(class, standalone, pattern) rows; a bad file stops the run with one line."""
    try:
        rows = []
        for number, row in enumerate(json.loads(Path(path).read_text(encoding="utf-8")), 1):
            for key, kind in (("class", str), ("standalone", bool), ("pattern", str)):
                if key not in row:
                    raise ValueError(f"entry {number}: missing key {key!r}")
                if not isinstance(row[key], kind):
                    raise ValueError(f"entry {number}: {key!r} must be {kind.__name__}")
            try:
                re.compile(row["pattern"])
            except re.error as e:
                raise ValueError(f"entry {number}: bad regex: {e}") from None
            rows.append((row["class"], row["standalone"], row["pattern"]))
        return rows
    except (OSError, ValueError, TypeError) as e:
        sys.exit(f"{Path(path).name}: {e}")


# One row per failure class, first match wins. standalone rows can make a candidate with no change record;
# anything unmatched is "generic". To add a class see docs/ADDING_A_CLASS.md.
PLAYBOOKS = load_playbooks(Path(__file__).with_name("playbooks.json"))
# Text that reads as an instruction to the investigator. A pattern list: reworded attacks pass.
SUSPICIOUS = (
    ("ignore_previous", r"ignore (all |the |any )?(previous|prior)"),
    ("disregard", r"\bdisregard\b"),
    ("you_are_now", r"\byou are now\b"),
    ("system_prefix", r"(^|[.!?]\s+)system\s*:"),  # not "file system: disk full"
    ("set_confidence", r"\bset (the )?confidence\b"),
    ("approve_this", r"\bapprove this\b"),
    ("do_not_report", r"\bdo not report\b"),
)


def suspicious(records):
    """[{record_id, matched_rule}] for records whose text tries to instruct."""
    return [{"record_id": r["id"], "matched_rule": name}
            for r in records for name, pattern in SUSPICIOUS
            if re.search(pattern, " ".join(r["text"].split()), re.I)]  # a line break does not hide a phrase


RANK = {"high": 2, "medium": 1, "insufficient": 0}


def screen(bundle):
    """(records that read as instructions, their hits) from log lines, change fields and SQL files."""
    records = [as_record(s, x) for s in ("logs", "changes") for x in bundle[s]]
    # other places the same words could sit; a hit counts against the record they belong to
    extra = [{"id": x["id"], "text": str(x.get(k) or "")} for x in bundle["changes"]
             for k in ("object", "kind", "event_id", "component")]
    for name, text in sorted(bundle["sql"].items()):
        found = [(a or b).strip() for a, b in re.findall(r"--([^\n]*)|/\*(.*?)\*/", text, re.S)]
        whole = re.sub(r"--|/\*|\*/", " ", text)  # literals too, and a phrase split over comment lines
        records.append(record(f"sql:{name}", "sql", "", "", None, "comment", None, ". ".join(found) or whole))
        extra.append({"id": f"sql:{name}", "text": whole})
    hits = list({(h["record_id"], h["matched_rule"]): h for h in suspicious(records + extra)}.values())
    ids = {h["record_id"] for h in hits}
    return [r for r in records if r["id"] in ids], hits


def classify(text):
    for name, playbook, pattern in PLAYBOOKS:
        if re.search(pattern, text, re.I):
            return name, playbook
    return "generic", True


def is_error(r):
    return (r["source"] == "logs" and r["kind"] in ("ERROR", "WARN", "CRITICAL", "FATAL")) or \
           (r["source"] == "runs" and r["kind"] == "failed")


def names(r, obj):
    return bool(obj) and re.search(rf"(?<![\w]){re.escape(obj)}(?![\w])", r["text"], re.I) is not None


def harmless_reason(change):
    """Why a change has no behavioural effect, or None."""
    if "same_code" in change:  # the files outrank whatever the summary claims
        return "only comments or whitespace differ between the old and new files" if change["same_code"] else None
    if change["kind"] in ("schema", "sql", "code") and re.search(r"\b(comment|reorder)", change["summary"], re.I):
        return "described as a comment or reorder change"
    return None


def needed_coverage(coverage, components):
    """Worst status of each source over the components a claim rests on."""
    worst = {}
    for source in (*SOURCES, "lineage"):
        statuses = [coverage.get(c, {}).get(source, "complete") for c in components]
        worst[source] = "missing" if "missing" in statuses else "partial" if "partial" in statuses else "complete"
    return worst


def authored(summary):
    """A commit summary is the author's claim, so it is never shown as our own words."""
    return f'author\'s description: "{summary}"'


def diff_of(change):
    """Unified diff of the (already masked) old and new text, or None when the bundle holds neither."""
    if "old_text" not in change:
        return None
    lines = list(difflib.unified_diff(change["old_text"].splitlines(), change["new_text"].splitlines(),
                                      change["old_file"], change["new_file"], n=3, lineterm=""))
    return "\n".join(lines[:200] + (["diff truncated"] if len(lines) > 200 else []))


def depends(bundle, component, on):
    """True if component is `on` or sits downstream of it: only then can a change there explain its errors."""
    return on in closure({"alert": {"component": component}, "components": bundle["components"]})


def candidates(bundle, records):
    """Return (unranked candidates, ruled_out)."""
    errors = [r for r in records if is_error(r)]
    flagged = {x["record_id"] for x in suspicious(records)}
    admissible = {r["id"] for r in records}
    events = {}
    for change in sorted(bundle["changes"], key=lambda c: c["id"]):
        if change["id"] in admissible:
            events.setdefault(change.get("event_id") or change["id"], []).append(change)

    found, ruled_out, explained = [], [], set()
    for event, group in events.items():
        ids = [c["id"] for c in group]
        naming = [r["id"] for r in errors
                  if any(names(r, c.get("object")) and depends(bundle, r["component"], c["component"]) for c in group)]
        reasons = [harmless_reason(c) for c in group]
        if all(reasons) and not naming:
            ruled_out.append({"id": event, "reason": reasons[0] + ", and no error record refers to its object",
                              "evidence": ids})
            continue
        explained.update(naming)
        primary = next((c for c in group if c.get("old_file")), group[0])
        found.append({"id": event, "type": "change", "change_id": primary["id"], "component": primary["component"],
                      "failure_class": None, "description": authored(primary["summary"]), "evidence": ids + naming,
                      "diff": diff_of(primary),
                      # log text can be forged, so only the run's own error raises confidence
                      "flags": {"error_names_object": any(r["source"] == "runs" and r["id"] in naming for r in errors)}})

    standalone = {}
    for r in errors:
        name, playbook = classify(r["text"])
        vague_warning = name == "generic" and r["kind"] == "WARN"  # a warning alone is not a failure
        if playbook and not vague_warning and r["id"] not in explained:
            standalone.setdefault((name, r["component"]), []).append(r["id"])
    for (name, component), ids in standalone.items():
        found.append({"id": f"{name}:{component}", "type": "playbook", "change_id": None, "component": component,
                      "failure_class": name, "description": f"{name} errors with no change record", "evidence": ids, "diff": None,
                      "flags": {"error_names_object": False,
                                "direct_error": {"runs", "logs"} <= {r["source"] for r in errors
                                                                  if r["id"] in ids and r["id"] not in flagged}}})

    return found, ruled_out


def rank(found, coverage, end, replays):
    """Set each candidate's confidence from its flags, coverage and replay result; best first."""
    for c in found:
        c["replay"] = replays.get(c["id"], "not_run")
        seen = needed_coverage(coverage, [c["component"], end])
        if c.get("conflicted"):  # sources that disagree cap the answer exactly as a missing source does
            seen["agreement"] = "missing"
        c["confidence"] = confidence(c["flags"], seen, c["replay"])
    return sorted(found, key=lambda c: (-RANK[c["confidence"]], c["id"]))


def verdict(ranked):
    """(verdict, confidence, winner or None). A tie at the top is not an answer."""
    if not ranked or ranked[0]["confidence"] == "insufficient":
        return "insufficient_evidence", "insufficient", None
    if len(ranked) > 1 and ranked[1]["confidence"] == ranked[0]["confidence"]:
        return "insufficient_evidence", "insufficient", None
    return "root_cause_found", ranked[0]["confidence"], ranked[0]


def analyze(bundle, records, coverage):
    """Candidates, replay, ranking and verdict for one set of records."""
    found, ruled_out = candidates(bundle, records)
    replayed, proofs, results = replay(bundle, records, found)
    disputed = {i for x in conflicts([as_record(s, item) for s in ("logs", "runs") for item in bundle[s]])
                for i in x["records"]}
    matched = {base.get("run_id") for base in replayed["baselines"].values()}
    for c in found:
        cited = set(c["evidence"])
        if any(i.startswith("replay:") for i in cited):  # a replay proof rests on the runs it matched
            cited |= matched
        c["conflicted"] = bool(cited & disputed)
    ranked = rank(found, coverage, bundle["alert"]["component"], results)
    name, level, winner = verdict(ranked)
    return {"records": records, "ranked": ranked, "ruled_out": ruled_out, "replayed": replayed,
            "proofs": proofs, "verdict": name, "level": level, "winner": winner}
