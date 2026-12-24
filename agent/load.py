"""Load incident records; mask them on the way in. Nothing unmasked leaves this module."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .mask import NAMES, SQL_COMMENT, SQL_LITERAL, mask, mask_sql, nested_comment

SOURCES = ("logs", "runs", "changes")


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
    return path.read_text(encoding="utf-8", errors="replace")


def _code(sql):
    """The SQL's tokens without comments; what is inside quotes is compared exactly."""
    if nested_comment(sql):
        return [sql]  # only an identical file counts as the same code
    found = re.finditer(rf"{SQL_LITERAL}|{SQL_COMMENT}|\w+|[^\w\s]", sql, flags=re.S)
    return [m.group() for m in found if not m.group().startswith(("--", "/*"))]


def load(folder):
    folder = Path(folder).resolve()
    counts = {}

    def as_json(text):
        return _clean(json.loads(text), counts)

    def jsonl(name):
        return [as_json(line) for line in _read(folder / name).splitlines() if line.strip()]

    lineage = as_json(_read(folder / "lineage.json"))
    changes = jsonl("changes.jsonl")
    sql = {}  # path relative to the bundle -> (raw, masked)
    for path in sorted((folder / "sql").glob("*.sql")):
        if path.resolve().is_relative_to(folder):  # never follow a path out of the bundle
            raw = _read(path)
            sql[path.relative_to(folder).as_posix()] = (raw, mask_sql(raw, counts))
    for change in changes:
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
            ts(time)  # bad input fails here
            logs.append({"id": f"log:{component}:{number}", "component": component,
                         "time": time, "level": level, "text": text})

    return {
        "folder": folder,
        "sql": {name: masked for name, (_, masked) in sql.items()},
        "alert": as_json(_read(folder / "alert.json")),
        "components": {c["id"]: c for c in lineage["components"]},
        "coverage": lineage["coverage"],
        "runs": jsonl("runs.jsonl"),
        "changes": changes,
        "logs": logs,
        "masked_counts": dict(sorted(counts.items())),
    }
