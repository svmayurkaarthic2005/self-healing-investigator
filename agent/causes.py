"""Propose candidate causes from evidence and rank them."""
import re

from .confidence import confidence
from .load import SOURCES
from .replay import replay
from .triage import closure

# One row per failure class: (class, playbook, pattern). Rows with playbook=True can
# make a candidate with no change record; anything unmatched is "generic".
PLAYBOOKS = [
    ("connectivity_permission", True, r"permission|denied|unauthori[sz]ed|forbidden|\b40[13]\b|connection (refused|reset)"),
    ("api_rate_limit", True, r"rate.?limit|too many requests|\b429\b"),
    ("pipeline_failure", True, r"time[d ]?.?out|deadline exceeded"),
    ("cloud_degradation", True, r"service unavailable|\b50[234]\b|backend error"),
    ("infrastructure", True, r"out of memory|\boom\b|quota|disk full|no space|resources? exhausted"),
    ("data_contract", False, r"column .*not found|schema|type mismatch"),
    ("transformation_bug", False, r"syntax error|parser error|binder error"),
    ("data_quality", False, r"null value|duplicate key|constraint|invalid (value|date)"),
    ("application_code", False, r"traceback|exception"),
]
RANK = {"high": 2, "medium": 1, "insufficient": 0}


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


def depends(bundle, component, on):
    """True if component is `on` or sits downstream of it: only then can a change there explain its errors."""
    return on in closure({"alert": {"component": component}, "components": bundle["components"]})


def candidates(bundle, records):
    """Return (unranked candidates, ruled_out)."""
    errors = [r for r in records if is_error(r)]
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
                      "failure_class": None, "description": primary["summary"], "evidence": ids + naming,
                      "flags": {"error_names_object": bool(naming)}})

    standalone = {}
    for r in errors:
        name, playbook = classify(r["text"])
        vague_warning = name == "generic" and r["kind"] == "WARN"  # a warning alone is not a failure
        if playbook and not vague_warning and r["id"] not in explained:
            standalone.setdefault((name, r["component"]), []).append(r["id"])
    for (name, component), ids in standalone.items():
        found.append({"id": f"{name}:{component}", "type": "playbook", "change_id": None, "component": component,
                      "failure_class": name, "description": f"{name} errors with no change record", "evidence": ids,
                      "flags": {"error_names_object": False,
                                "direct_error": {"runs", "logs"} <= {r["source"] for r in errors if r["id"] in ids}}})

    return found, ruled_out


def rank(found, coverage, end, replays):
    """Set each candidate's confidence from its flags, coverage and replay result; best first."""
    for c in found:
        c["replay"] = replays.get(c["id"], "not_run")
        c["confidence"] = confidence(c["flags"], needed_coverage(coverage, [c["component"], end]), c["replay"])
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
    ranked = rank(found, coverage, bundle["alert"]["component"], results)
    name, level, winner = verdict(ranked)
    return {"records": records, "ranked": ranked, "ruled_out": ruled_out, "replayed": replayed,
            "proofs": proofs, "verdict": name, "level": level, "winner": winner}
