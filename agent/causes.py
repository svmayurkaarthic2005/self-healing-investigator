"""Propose candidate causes from evidence and rank them."""
import csv
import difflib
import itertools
import json
import re
import sys
from pathlib import Path

from .confidence import confidence
from .evidence import alert_record, as_record, conflicts, record
from .load import SOURCES, note, ts
from .mask import mask
from .replay import replay
from .triage import closure, observed_run, runs_of

def load_playbooks(path):
    """(class, standalone, pattern) rows; a bad file stops the run with one line."""
    try:
        rows = []
        for number, row in enumerate(json.loads(Path(path).read_text(encoding="utf-8")), 1):
            if isinstance(row, dict) and row.get("class") == "default":
                continue  # proposal wording, not a failure class
            for key, kind in (("class", str), ("standalone", bool), ("pattern", str)):
                if key not in row:
                    raise ValueError(f"entry {number}: missing key {key!r}")
                if not isinstance(row[key], kind):
                    raise ValueError(f"entry {number}: {key!r} must be {kind.__name__}")
            for key in ("limit", "change_kind"):
                if not isinstance(row.get(key, ""), str):
                    raise ValueError(f"entry {number}: '{key}' must be str")
            try:
                re.compile(row["pattern"])
                re.compile(row.get("limit", ""))
            except re.error as e:
                raise ValueError(f"entry {number}: bad regex: {e}") from None
            rows.append((row["class"], row["standalone"], row["pattern"]))
        return rows
    except (OSError, ValueError, TypeError) as e:
        sys.exit(f"{Path(path).name}: {e}")


# One row per failure class, first match wins. standalone rows can make a candidate with no change record;
# anything unmatched is "generic". To add a class see docs/ADDING_A_CLASS.md.
PLAYBOOKS = load_playbooks(Path(__file__).with_name("playbooks.json"))
_ROWS = json.loads(Path(__file__).with_name("playbooks.json").read_text(encoding="utf-8"))  # already checked above
LIMITS = {row["class"]: row["limit"] for row in _ROWS if row.get("limit")}  # class -> words naming its limit
KINDS = {row["class"]: row["change_kind"] for row in _ROWS if row.get("change_kind")}  # class -> kind of change behind it
# Text that reads as an instruction to the investigator. A pattern list: reworded attacks pass.
SUSPICIOUS = (
    ("ignore_previous", r"ignore (all |the |any )?(previous|prior)"),
    ("disregard", r"\bdisregard\b"),
    ("you_are_now", r"\byou are now\b"),
    ("system_prefix", r"(^|[.!?]\s+)system\s*:"),  # not "file system: disk full"
    ("set_confidence", r"\bset (the )?confidence\b"),
    ("approve_this", r"\bapprove this\b"),
    ("do_not_report", r"\bdo not report\b"),
    ("names_the_cause", r"\b(the )?root cause is\b"),
)


def unmarked(text):
    """The text without the model prompt's block markers, including any that form once others are gone."""
    if "<<<" not in text and ">>>" not in text:
        return text
    kept = []
    for ch in text:
        kept.append(ch)
        if ch in "<>" and kept[-3:] == [ch] * 3:
            del kept[-3:]
    return "".join(kept)


def suspicious(records):
    """[{record_id, matched_rule}] for records whose text tries to instruct."""
    return [{"record_id": r["id"], "matched_rule": name}
            for r in records for name, pattern in SUSPICIOUS
            # nor does a line break hide a phrase, or a block marker that the model's prompt will take out
            if re.search(pattern, " ".join(unmarked(r["text"]).split()), re.I)]


def cut(text):
    """The text with each instruction taken out, to the end of its sentence. The rules read what is left."""
    text = " ".join(text.split())
    for _, pattern in SUSPICIOUS:
        text = re.sub(f"(?:{pattern})[^.!?]*[.!?]?", "", text, flags=re.I)
    return text.strip()


COPIED = 6  # words


def without_copies(note, error):
    """A change note and a later error message, less any whole sentence the two share word for word.

    The change was made before the failure, so its author could not have quoted the error: such a sentence was
    pasted into both, and it says nothing about cause.
    """
    # ponytail: an exact copy only; two different sentences that happen to share words still link
    for sentence in re.split(r"[.!?]+(?:\s+|$)", note):
        if len(sentence.split()) >= COPIED and re.search(re.escape(sentence), error, re.I):
            note, error = (re.sub(re.escape(sentence), " ", x, flags=re.I) for x in (note, error))
    return note, error


RANK = {"high": 2, "medium": 1, "insufficient": 0}


def screen(bundle):
    """(records that read as instructions, their hits) from every text a bundle carries.

    Hits in history, component names, the folder name and CSV headers are listed but are not evidence.
    """
    records = [as_record(s, x) for s in ("logs", "changes", "runs") for x in bundle[s]]
    records += [alert_record(a) for a in bundle["alerts"]]
    # other places the same words could sit; a hit counts against the record they belong to
    extra = [{"id": x["id"], "text": str(x.get(k) or "")} for x in bundle["changes"]
             for k in ("object", "kind", "event_id", "component")]
    for name, text in sorted(bundle["sql"].items()):
        found = [(a or b).strip() for a, b in re.findall(r"--([^\n]*)|/\*(.*?)\*/", text, re.S)]
        whole = re.sub(r"--|/\*|\*/", " ", text)  # literals too, and a phrase split over comment lines
        records.append(record(f"sql:{name}", "sql", "", "", None, "comment", None, ". ".join(found) or whole))
        extra.append({"id": f"sql:{name}", "text": whole})
    elsewhere = [(f"history:{n}", " . ".join(str(v) for v in h.values())) for n, h in enumerate(bundle["history"], 1)]
    elsewhere += [(f"component:{n}", c) for n, c in enumerate(bundle["components"], 1)]
    elsewhere += [("folder", mask(bundle["folder"].name))]
    for path in sorted((bundle["folder"] / "data").glob("*.csv")):
        if path.resolve().is_relative_to(bundle["folder"]):
            note("read", f"data/{path.name}")
            with path.open(encoding="utf-8-sig", errors="replace", newline="") as f:
                elsewhere.append((f"data:{mask(path.stem)}", " . ".join(map(mask, next(csv.reader(f), [])))))
    extra += [{"id": i, "text": text} for i, text in elsewhere]
    hits = list({(h["record_id"], h["matched_rule"]): h for h in suspicious(records + extra)}.values())
    ids = {h["record_id"] for h in hits}
    return [r for r in records if r["id"] in ids], hits


def names_limit(change, words_for):
    """Does the change's summary or object, split into words, name this kind of limit?"""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", f"{change['summary']} {change.get('object') or ''}").replace("_", " ")
    return re.search(rf"\b(?:{words_for})", text, re.I) is not None


def failure_window(bundle, component):
    """(time of the last successful run, time of the first failure after it); None where there is no such run."""
    good = first = None
    for run in runs_of(bundle, component):
        if run["status"] == "success":
            good, first = run, None
        elif first is None:
            first = run
    return good and ts(good["time"]), first and ts(first["time"])


def failed_above(bundle, component):
    """Id of the latest run of something this component reads, if that began to fail between this one's last good run
    and its first failure and had not recovered; else None."""
    good, first = failure_window(bundle, component) if bundle.get("runs") else (None, None)
    if not (good and first):
        return None
    for above in sorted({r["component"] for r in bundle["runs"]} - {component}):
        ran = [r for r in runs_of(bundle, above) if ts(r["time"]) < first] if depends(bundle, component, above) else []
        streak = list(itertools.takewhile(lambda r: r["status"] == "failed", reversed(ran)))
        if streak and ts(streak[-1]["time"]) > good:
            return ran[-1]["id"]
    return None


def before_first_failure(bundle, change):
    """The change sits between its component's last successful run and the first failure after it."""
    good, first = failure_window(bundle, change["component"])
    return bool(good and first) and good < ts(change["time"]) <= first


def may_be_upstream(bundle, component):
    """Did something elsewhere change that could be the cause here, if missing lineage hid that it is upstream?"""
    if not any(c.get("lineage") == "missing" for c in bundle.get("coverage", {}).values()):
        return False  # nothing is hidden
    good, first = failure_window(bundle, component)
    since = good if first else None  # with no failed run there is no window to call a change stale by
    until = first or ts(bundle["alert"]["time"])
    # only the files can clear a change here (same_code), never its message
    return any(x["component"] != component and not depends(bundle, x["component"], component)  # known downstream
               and x.get("same_code") is not True and (not since or since < ts(x["time"])) and ts(x["time"]) <= until
               for x in bundle["changes"])


def classify(text):
    for name, playbook, pattern in PLAYBOOKS:
        if re.search(pattern, text, re.I):
            return name, playbook
    return "generic", True


def is_error(r):
    return (r["source"] == "logs" and r["kind"] in ("ERROR", "WARN", "CRITICAL", "FATAL")) or \
           (r["source"] == "runs" and r["kind"] == "failed")


def readable(records):
    """The error records as the rules read them: instructions cut out, and a record with nothing left dropped.

    Planted text then neither adds weight nor takes it away: what stands around it counts as it did before.
    """
    return [r for r in ({**r, "text": cut(r["text"])} for r in records if is_error(r)) if r["text"]]


def in_words(r, component):
    """Named by id, or with its parts written apart: "Carrier gateway" for carrier_gateway."""
    parts = [p for p in re.split(r"[_-]", component) if p]
    return names(r, component) or (len(parts) > 1 and names({"text": re.sub(r"[_-]", " ", r["text"])}, " ".join(parts)))


def names(r, obj):
    return bool(obj) and re.search(rf"(?<![\w]){re.escape(obj)}(?![\w])", r["text"], re.I) is not None


def harmless_reason(change):
    """Why a change has no behavioural effect, or None."""
    if "same_code" in change:  # the files outrank whatever the summary claims
        return "only comments or whitespace differ between the old and new files" if change["same_code"] else None
    if change["kind"] in ("schema", "sql", "code") and re.search(r"\b(comment|reorder)", cut(change["summary"]), re.I):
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


def stem(word):
    return word[:-1] if len(word) > 3 and word.endswith("s") and not word.endswith("ss") else word


# Too common in change notes and error messages to link the two.
# ponytail: English only and hand-picked; a word missing here can create a false link, a word wrongly here hides one.
COMMON = {stem(w) for w in """the and for from with into not are was has had its this that than then when new old all any
one two per too many job task run service server client system api file data table column row value type name key
account user error fail failed failure exception traceback line code found limit request add added change changed
update updated remove removed delete set move moved use used config setting default version deploy""".split()}


def words(text):
    """Meaningful words of a text: identifiers split on punctuation and camelCase, sizes kept with their unit."""
    text = re.sub(r"([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])", lambda m: f"{m[1] or m[3]} {m[2] or m[4]}", text)
    found = re.findall(r"\d+(?:\.\d+)? ?(?:[kmgt]i?b|ms)\b|[a-z]+", text.lower())
    return {stem(w) for w in (f.replace(" ", "") for f in found) if len(w) > 2} - COMMON


def explains(bundle, change, errors):
    """(shared words, error ids) if the change explains why a job started failing: its own component, or one reading it, else None.

    Only the run's own error counts, because log text can be forged. The change must sit between the last
    successful run and the first failure whose error shares a word with it.
    """
    if not bundle.get("runs"):
        return None
    component = change["component"]
    note_text, obj = cut(change.get("summary") or ""), change.get("object") or ""
    # a table or an API has no runs: the failed runs of the jobs that read it are used, and only where the run's own
    # error names what was changed
    own = bool(runs_of(bundle, component))
    jobs = [component] if own else sorted({r["component"] for r in bundle["runs"]
                                           if depends(bundle, r["component"], component)})
    for job in jobs:
        good = first = shared = None
        for run in runs_of(bundle, job):
            if run["status"] == "success":
                good, first = run, None
            elif first is None:
                said, error = without_copies(note_text, cut((run.get("error") or {}).get("text") or ""))
                if not own and not names({"text": error}, component):
                    continue
                if found := (words(f"{obj} {said}") - words(component) - words(job)) & words(error):
                    first, shared = run, found
        if not (good and first and ts(good["time"]) < ts(change["time"]) <= ts(first["time"])):
            continue
        failure = next((r for r in errors if r["id"] == first["id"]), None)
        if not failure:
            continue
        kind = classify(failure["text"])[0]
        ids = [r["id"] for r in errors
               if r["id"] == first["id"] or (r["source"] == "logs" and r["component"] == job
                                             and classify(r["text"])[0] == kind)]
        return sorted(shared), ids, kind
    return None


# what a setting gives more of, and the error that says there was too little. Not concurrency, batch size or retries:
# more of those is more load, so raising them can very well be the cause
# ponytail: hand-picked words; a setting or an error worded otherwise is judged by the other rules alone
ROOM = (("memory|heap", r"out of memory|\boom\b|memory (limit )?exceeded"),
        ("disk|storage|volume", r"disk full|no space"),
        ("quota|capacity", r"quota (was )?exceeded"),
        (r"time.?out|time.?limit|deadline", r"tim(ed|e) ?out|deadline exceeded"))
DENIED = r"permission denied|access denied|not authori[sz]ed|forbidden|\b403\b"


def gave_more_room(change, error):
    """Did the change raise the very limit this error says was too low? Recorded values outrank the author's note."""
    said = cut(change.get("summary") or "")
    name = (change.get("object") or said).replace("_", " ")
    old, new = change.get("old_value"), change.get("new_value")
    if old is None or new is None:
        found = list(re.finditer(r"\bfrom (\d+(?:\.\d+)?) ?([a-z]*) to (\d+(?:\.\d+)?) ?([a-z]*)", said, re.I))
        # one pair of numbers only, and 512 MB to 2 GB or 2 GB to 8 are not compared
        if len(found) != 1 or (found[0][2] and found[0][2].lower() != found[0][4].lower()):
            return False
        old, new = found[0][1], found[0][3]
        name += " " + said[:found[0].start()]  # the numbers must be about the limit, not about something after it
        if re.search(r"batch|retr|concurren|parallel", name, re.I):
            return False
    if not any(re.search(setting, name, re.I) and re.search(ran_out, error, re.I) for setting, ran_out in ROOM):
        return False
    try:
        return float(new) > float(old)
    except (TypeError, ValueError):
        return False


def cannot_cause(change, error):
    """Why this change does not fit the failure, or None. It only ever lowers blame: nothing is cleared by it."""
    if change["kind"] in ("config", "infra") and gave_more_room(change, error):
        return "by its recorded values or its own description, it raised the limit that the error says was exceeded"
    note_text = cut(change.get("summary") or "")
    if (change["kind"] == "permission" and re.search(DENIED, error, re.I) and re.match(r"(grant|add)\b", note_text, re.I)
            and not re.search(r"revok|remov|den[iy]|replac|narrow|restrict|rotat|instead", note_text, re.I)):
        return "its description says it only granted access, and the error is that access was refused"
    return None


def order(candidate):
    """Best supported first; at equal support, a failure of unknown kind leads and one a replay refuted comes last."""
    return (-RANK[candidate["confidence"]], candidate["replay"] == "refuted", not candidate.get("unknown_kind"),
            candidate["id"])


def already_there(bundle, group):
    """Id of the run that showed the alerted symptom before these changes existed, so they did not start it: the same
    job's last run before them had already failed with the same words, or already returned the alerted wrong value."""
    if not bundle.get("alert"):
        return None
    alert, run = bundle["alert"], observed_run(bundle)
    made = [ts(c["time"]) for c in group if c.get("time")]
    earlier = [r for r in runs_of(bundle, run["component"]) if ts(r["time"]) < min(made)] if run and made else []
    if not earlier:
        return None
    last, metric = earlier[-1], alert["metric"]
    if run["status"] == "failed":
        said = [re.sub(r"\d{4}-\d\d-\d\d(?:[T ][\d:.]+Z?)?|\d{4,}", "0",  # dates and ids differ; status codes do not
                       str((r.get("error") or {}).get("text") or "")).lower() for r in (run, last)]
        same = last["status"] == "failed" and said[0] != "" and said[0] == said[1]
    else:  # only a job whose own output is the alerted value: an upstream one may count on another scale
        low, high = alert["expected_range"]
        seen, was = run.get(metric), last.get(metric)
        # another wrong value is not the same symptom: a small day is small whatever happened to it
        same = (last["status"] == "success" and seen == alert["observed"] and was is not None
                and not low <= seen <= high and not low <= was <= high and abs(was - seen) <= 0.01 * abs(high + low) / 2)
    return last["id"] if same else None


def candidates(bundle, records):
    """Return (unranked candidates, ruled_out)."""
    errors = readable(records)
    admissible = {r["id"] for r in records}
    events = {}
    for change in sorted(bundle["changes"], key=lambda c: c["id"]):
        if change["id"] in admissible:
            events.setdefault(change.get("event_id") or change["id"], []).append(change)

    found, ruled_out, explained, one_word_on = [], [], set(), set()
    claimed = set()  # set aside on what the message says, with no files to show it
    for event, group in events.items():
        ids = [c["id"] for c in group]
        named = naming = [r["id"] for r in errors
                          if any(names(r, c.get("object")) and depends(bundle, r["component"], c["component"]) for c in group)]
        reasons = [harmless_reason(c) for c in group]
        linked = [(c["component"], x) for c, harmless in zip(group, reasons)
                  if not harmless and (x := explains(bundle, c, errors))]
        shared = sorted({w for _, (found_words, _, _) in linked for w in found_words})
        matched = [i for _, (_, error_ids, _) in linked for i in error_ids]
        strong = len(shared) >= 2  # one word is a lead: not enough to blame the change, or to rule it out
        if strong:
            naming = list(dict.fromkeys(naming + matched))
        elif shared and not any(r["source"] == "runs" and r["id"] in named for r in errors):
            one_word_on.update(component for component, _ in linked)
        kind = next((k for _, (_, _, k) in linked if strong and k != "generic"), None)
        if all(reasons) and not naming:
            claimed.update(c["id"] for c in group if "same_code" not in c)
            ruled_out.append({"id": event, "reason": reasons[0] + ", and no error record refers to its object",
                              "evidence": ids})
            continue
        explained.update(naming)
        error = " ".join(r["text"] for r in errors  # the run's own error only: a log line can be forged
                         if r["source"] == "runs" and (r["id"] in naming or r["id"] in matched))
        cannot = [cannot_cause(c, error) for c in group]
        primary = next((c for c in group if c.get("old_file")), group[0])
        found.append({"id": event, "type": "change", "change_id": primary["id"], "component": primary["component"],
                      "failure_class": kind, "description": authored(primary["summary"]),
                      "evidence": list(dict.fromkeys(ids + naming + matched)),
                      "shared_words": shared,
                      "diff": diff_of(primary),
                      # log text can be forged, so only the run's own error raises confidence
                      "flags": {"error_names_object": any(r["source"] == "runs" and r["id"] in named for r in errors),
                                "explains_error": strong, "one_word": len(shared) == 1,
                                "cannot": cannot[0] if all(cannot) else None,
                                "already_there": already_there(bundle, group)}})

    standalone = {}
    for r in errors:
        name, playbook = classify(r["text"])
        vague_warning = name == "generic" and r["kind"] == "WARN"  # a warning alone is not a failure
        if playbook and not vague_warning and r["id"] not in explained:
            standalone.setdefault((name, r["component"]), []).append(r["id"])
    # an outage starts where it was seen: a job whose run error names something it reads, which logged the same
    # trouble itself, is showing that component's fault and not one of its own
    showed = {}  # (class, where it started) -> the jobs that showed it
    for (name, component), ids in sorted(standalone.items()):
        ran = [r for r in errors if r["id"] in ids and r["source"] == "runs"]
        behind = [u for n, u in standalone if n == name and u != component and depends(bundle, component, u)
                  and any(in_words(r, u) for r in ran)]
        if len(behind) == 1:
            standalone[(name, behind[0])] += standalone.pop((name, component))
            showed[(name, behind[0])] = [component, *showed.pop((name, component), [])]

    def just_before(component, changes):
        """Ids of the changes made between the component's last good run and its first failure after it."""
        since, at = failure_window(bundle, component) if changes else (None, None)
        return [c["id"] for c in changes if since and at and since < ts(c["time"]) <= at]

    # a job that fails in words of no known kind, after something it reads had failed and not recovered, is showing that
    # failure. Not when the job was itself changed in between: then either could be the reason
    for (name, component), ids in sorted(standalone.items()):
        above = failed_above(bundle, component) if name == "generic" else None
        if above and above in admissible and not just_before(component, [c for c in bundle["changes"]
                                                                       if c["component"] == component]):
            del standalone[(name, component)]
            ruled_out.append({"id": f"{name}:{component}", "evidence": [*ids, above],
                              "about": f"errors on {component}",
                              "reason": "its error gives no reason of its own, and something it reads had already failed"})

    for (name, component), ids in standalone.items():
        seen_on = [component, *showed.get((name, component), [])]
        unlinked = sorted(c["id"] for c in bundle["changes"] if c["component"] in seen_on and c["id"] in admissible)
        beside, same_kind = set(), set()
        for where in seen_on:
            near = [c for c in bundle["changes"] if c["id"] in admissible and depends(bundle, where, c["component"])]
            # a permission change before an access error is not cleared because the two share no word, whether it
            # was made on the failing job or on something the job reads (a table has no runs: the job's are used)
            same_kind.update(just_before(where, [c for c in near if c["kind"] == KINDS.get(name)]))
            # nor is configuration that names what the error reports: a limit on the component itself, or, for an
            # access error, a role or grant anywhere it reads
            # ponytail: a hand-picked word list per class; a setting under an unlisted name is still passed over
            beside.update(just_before(where, [c for c in near if name in LIMITS and c["kind"] in ("config", "infra")
                                              and (name in KINDS or c["component"] == where)
                                              and names_limit(c, LIMITS[name])]))
        unlinked = sorted({*unlinked, *beside, *same_kind})
        note = (f"none of the changes since the last good run could be linked ({', '.join(unlinked)})" if unlinked
                else "there is no change record")
        # nor is one that only its message calls a comment or a reorder enough to say no change did this
        aside = [c for c in bundle["changes"] if c["id"] in claimed and depends(bundle, component, c["component"])]
        good, first = failure_window(bundle, component) if aside else (None, None)
        beside_claim = [c["id"] for c in aside if good and first and good < ts(c["time"]) <= first]
        found.append({"id": f"{name}:{component}", "type": "playbook", "change_id": None, "component": component,
                      "failure_class": name, "description": f"{name} errors; {note}", "change_note": note,
                      "unlinked_changes": unlinked, "evidence": ids, "diff": None,
                      "error_text": max((r for r in errors if r["id"] in ids), key=lambda r: r["source"] == "runs")["text"],
                      "flags": {"error_names_object": False, "beside_one_word": any(w in one_word_on for w in seen_on),
                                "beside_limit": sorted(beside), "beside_kind": sorted(same_kind),
                                "beside_claim": sorted(beside_claim),
                                "maybe_upstream": may_be_upstream(bundle, component),
                                "direct_error": {"runs", "logs"} <= {r["source"] for r in errors if r["id"] in ids}}})

    return found, ruled_out


def rank(found, coverage, end, replays):
    """Set each candidate's confidence from its flags, coverage and replay result; best first."""
    for c in found:
        c["replay"] = replays.get(c["id"], "not_run")
        seen = needed_coverage(coverage, [c["component"], end])
        if c.get("conflicted"):  # sources that disagree cap the answer exactly as a missing source does
            seen["agreement"] = "missing"
        c["confidence"] = confidence(c["flags"], seen, c["replay"])
        if c["flags"].get("cannot") and c["replay"] != "confirmed":  # a replay is evidence; a description is not
            c["confidence"] = "insufficient"
        if c["flags"].get("already_there"):  # a replay shows what undoing it would do, not that it started this
            c["confidence"] = "insufficient"
        if c["type"] == "playbook":
            # with lineage missing, a change on another component may sit upstream, where nothing can link it
            unseen = seen["lineage"] == "missing" and c["flags"].get("maybe_upstream")
            if seen["changes"] == "missing" or unseen or any(c["flags"].get(k) for k in ("beside_one_word", "beside_limit",
                                                                               "beside_kind", "beside_claim")):
                c["confidence"] = "insufficient"  # an outside cause cannot be assumed
            if seen["changes"] != "complete" and "change_note" in c:
                c["change_note"] = f"the change history is {seen['changes']}, so a change cannot be ruled out"
                c["description"] = f"{c['failure_class']} errors; {c['change_note']}"
            elif unseen and "change_note" in c:
                c["change_note"] = "lineage is missing, so an upstream change cannot be ruled out"
                c["description"] = f"{c['failure_class']} errors; {c['change_note']}"
        if c.get("failure_class") == "generic" and c["type"] == "playbook" and c["confidence"] != "insufficient":
            c["confidence"], c["unknown_kind"] = "insufficient", True  # it says where it failed, not why
    return sorted(found, key=order)


def verdict(ranked):
    """(verdict, confidence, winner or None). A tie at the top is not an answer."""
    if not ranked or ranked[0]["confidence"] == "insufficient":
        return "insufficient_evidence", "insufficient", None
    if len(ranked) > 1 and ranked[1]["confidence"] == ranked[0]["confidence"]:
        return "insufficient_evidence", "insufficient", None
    if ranked[0]["confidence"] == "medium" and any(c.get("unknown_kind") for c in ranked):
        return "insufficient_evidence", "insufficient", None  # that failure may have another reason
    return "root_cause_found", ranked[0]["confidence"], ranked[0]


def analyze(bundle, records, coverage):
    """Candidates, replay, ranking and verdict for one set of records."""
    found, ruled_out = candidates(bundle, records)
    kept = {}  # output rows, unmasked: for measure() only, never put into the package as they are
    replayed, proofs, results = replay(bundle, records, found, kept)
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
    return {"kept": kept, "records": records, "ranked": ranked, "ruled_out": ruled_out, "replayed": replayed,
            "proofs": proofs, "verdict": name, "level": level, "winner": winner}
