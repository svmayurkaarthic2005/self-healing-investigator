"""The human gate: record approve or reject next to a report. Nothing is applied."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .mask import mask


def serialize(package):
    """The exact bytes of a report file, so the page can print the hash of the file beside it."""
    return (json.dumps(package, indent=2) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decide(report, decision, by, reason, out, expect_sha=None):
    """Write out/<name>.decision.json and return its path. ValueError means refused; the report is only read."""
    report, out = Path(report), Path(out)
    by, reason = by.strip(), reason.strip()
    if decision not in ("approve", "reject"):
        raise ValueError(f"decision must be approve or reject, not {decision!r}")
    if not by or not reason:
        raise ValueError("--by and --reason must not be empty")
    try:
        data = report.read_bytes()
        package = json.loads(data)
        verdict, confidence, change = (package[k] for k in ("verdict", "confidence", "proposed_change"))
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValueError(f"cannot read a report from {report.name}: {type(e).__name__}") from None
    sha = digest(data)
    if expect_sha and expect_sha.strip().lower() != sha:
        raise ValueError(f"{report.name} has changed since it was reviewed: its hash is now {sha}")
    if decision == "approve" and verdict != "root_cause_found":
        raise ValueError(f"nothing to approve: the verdict is {verdict}; reject it instead")

    record = {"decision": decision, "by": mask(by), "reason": mask(reason),
              "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "report_sha256": sha,
              "verdict": verdict, "confidence": confidence, "proposed_change": change}
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{report.stem}.decision.json"
    try:
        with path.open("x", encoding="utf-8", newline="\n") as f:  # "x": one decision, never overwritten
            f.write(json.dumps(record, indent=2) + "\n")
    except FileExistsError:
        raise ValueError(f"a decision is already recorded in {path}") from None
    return path
