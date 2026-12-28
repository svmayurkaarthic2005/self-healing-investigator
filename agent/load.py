"""Load incident records; mask them on the way in. Nothing unmasked leaves this module."""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .mask import NAMES, SQL_COMMENT, SQL_LITERAL, mask, mask_sql, nested_comment

SOURCES = ("logs", "runs", "changes")
CALLS = []  # tool calls since the last trace step


class BundleError(ValueError):
    """A bundle file is missing or unreadable. The message names it and quotes none of its content."""


def note(tool, target):
    CALLS.append({"tool": tool, "target": mask(target)})


def ts(text):
    """Parse an ISO 8601 time; a time without a zone is taken as UTC."""
    t = datetime.fromisoformat(text)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _clean(value, counts):
    if isinstance(value, str):
        return mask(value, counts)
    if isinstance(value, list):
        return [_clean(v, counts) for v in value]
    if isinstance(value, dict):
        return {_clean(k, counts): _field(k, v, counts) for k, v in value.items()}
    return value


def _field(name, value, counts):
    # text and lists only: a number under such a name is usually a per-column count, and a dict a component
    for kind, names in NAMES.items():
        if value and isinstance(value, (str, list)) and re.search(rf"(?:{names})$", str(name), re.I):
            counts[kind] = counts.get(kind, 0) + 1
            return f"[MASKED:{kind}]"
    return _clean(value, counts)


def _read(path):
    note("read", path.name)
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")  # Windows editors add a BOM
    except FileNotFoundError:
        raise BundleError(f"missing file {mask(path.name)} in {mask(path.parent.name)}") from None
    except OSError as e:
        raise BundleError(f"cannot read {mask(path.name)}: {type(e).__name__}") from None


def _code(sql):
    """The SQL's tokens without comments; what is inside quotes is compared exactly."""
    if nested_comment(sql):
        return [sql]  # only an identical file counts as the same code
    found = re.finditer(rf"{SQL_LITERAL}|{SQL_COMMENT}|\w+|[^\w\s]", sql, flags=re.S)
    return [m.group() for m in found if not m.group().startswith(("--", "/*"))]


def fingerprint(folder):
    """[{file, sha256}] for every file of the bundle, so a decision can be bound to what was read."""
    folder = Path(folder).resolve()
    return [{"file": mask(path.relative_to(folder).as_posix()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for path in sorted(folder.rglob("*")) if path.is_file() and path.resolve().is_relative_to(folder)]


def load(folder):
    folder = Path(folder).resolve()
    counts = {}

    def as_json(text, name, line=None):
        try:
            return _clean(json.loads(text), counts)
        except json.JSONDecodeError as e:
            raise BundleError(f"bad JSON in {name} line {line or e.lineno}: {e.msg}") from None

    def jsonl(name):
        return [as_json(text, name, n)
                for n, text in enumerate(_read(folder / name).splitlines(), 1) if text.strip()]

    lineage = as_json(_read(folder / "lineage.json"), "lineage.json")
    alert = as_json(_read(folder / "alert.json"), "alert.json")
    alerts = alert if isinstance(alert, list) else [alert]
    if not alerts or len({a["id"] for a in alerts}) != len(alerts):
        raise ValueError("alert.json needs at least one alert, each with its own id")
    events = {name: jsonl(f"{name}.jsonl") for name in ("runs", "changes")}
    untimed = [(name, x) for name, items in events.items() for x in items if not x.get("time")]
    runs, changes = ([x for x in events[name] if x.get("time")] for name in ("runs", "changes"))
    sql = {}  # path relative to the bundle -> (raw, masked)
    for path in sorted((folder / "sql").glob("*.sql")):
        if path.resolve().is_relative_to(folder):  # never follow a path out of the bundle
            raw = _read(path)
            sql[path.relative_to(folder).as_posix()] = (raw, mask_sql(raw, counts))
    for change in changes:
        for derived in ("same_code", "old_text", "new_text"):
            change.pop(derived, None)  # only the SQL files may set these, never the record itself
        old, new = sql.get(change.get("old_file")), sql.get(change.get("new_file"))
        if old and new:
            # compared before masking, or two different secrets would look like the same code
            change["same_code"] = _code(old[0]) == _code(new[0])
            change["old_text"], change["new_text"] = old[1], new[1]

    logs = []
    for path in sorted((folder / "logs").glob("*.log")):
        component = mask(path.stem, counts)
        # mask the whole file first: a private key block spans lines
        for number, line in enumerate(mask(_read(path), counts).splitlines(), 1):
            if not line.strip():
                continue
            time, level, text = (line.split(" ", 2) + ["", ""])[:3]
            try:
                ts(time)
            except ValueError:
                raise BundleError(f"bad line in logs/{mask(path.name)} line {number}: "
                                  "it must start with an ISO 8601 time") from None
            logs.append({"id": f"log:{component}:{number}", "component": component,
                         "time": time, "level": level, "text": text})

    # a record with no time cannot be placed or ruled out, so its source has a gap for that component
    coverage = lineage["coverage"]
    for source, item in untimed:
        coverage[item["component"]] = {**coverage.get(item["component"], {}), source: "missing"}

    return {
        "folder": folder,
        "inputs": fingerprint(folder),
        "sql": {name: masked for name, (_, masked) in sql.items()},
        "alert": alerts[0],
        "alerts": alerts,
        "untimed": untimed,
        "history": jsonl("history.jsonl") if (folder / "history.jsonl").is_file() else [],
        "components": {c["id"]: c for c in lineage["components"]},
        "coverage": coverage,
        "runs": runs,
        "changes": changes,
        "logs": logs,
        "masked_counts": dict(sorted(counts.items())),
    }
