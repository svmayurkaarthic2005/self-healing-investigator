"""Rename and re-date every incident, investigate it again and compare the answers. A lookup table would fail this.

Run: python tests/renamed.py [folder of bundles]     default: incidents/
Every component, change, run and alert id gets a new made-up name, everywhere it is written, and all dates move by
some weeks (whole weeks, because triage compares the same weekday). The verdict, the change, the first component and
the confidence must stay the same.
"""
import json
import random
import re
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from run import investigate  # noqa: E402

NAMES = "amber birch cedar delta ember fjord grove heron iris jade kelp lotus maple nova onyx pearl quartz raven".split()


def renamer(folder, seed):
    """(function that rewrites a text, {old id: new id}) for one bundle."""
    pick = random.Random(seed)
    parts = [c["id"] for c in json.loads((folder / "lineage.json").read_text(encoding="utf-8"))["components"]]
    ids = set()
    for name in ("alert.json", "runs.jsonl", "changes.jsonl"):
        ids |= set(re.findall(r'"(?:id|event_id)": ?"([^"]+)"', (folder / name).read_text(encoding="utf-8")))
    new = {old: f"{pick.choice(NAMES)}_{pick.choice(NAMES)}_{n}" for n, old in enumerate(parts)}
    new |= {old: f"{pick.choice(NAMES)}-{100 + n}" for n, old in enumerate(sorted(ids - set(parts)))}
    known = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, sorted(new, key=len, reverse=True))) + r")(?![\w-])")
    spoken = {old.replace("_", " ").lower(): new[old].replace("_", " ") for old in parts if "_" in old}
    said = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, spoken)) + r")(?![\w-])", re.I) if spoken else None
    weeks = timedelta(weeks=pick.randint(5, 60))

    def moved(m):
        try:
            return (date.fromisoformat(m[0]) + weeks).isoformat()
        except ValueError:
            return m[0]

    def change(text):
        text = known.sub(lambda m: new[m[1]], text)
        if said:  # "Partner API" in a message is partner_api too
            text = said.sub(lambda m: spoken[m[1].lower()], text)
        return re.sub(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)", moved, text)

    return change, new


def answer(package, new=None):
    top = package["candidates"][0]["change_id"] if package["verdict"] == "root_cause_found" else None
    name = (lambda x: (new or {}).get(x, x))
    return package["verdict"], package["confidence"], name(top), name(package["first_component"])


def compare(folder, seed):
    """(answer as given, answer after renaming), both in the new names."""
    change, new = renamer(folder, seed)
    with tempfile.TemporaryDirectory() as tmp:
        for file in (f for f in folder.rglob("*") if f.is_file()):
            to = Path(tmp) / "case" / change(file.relative_to(folder).as_posix())
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(change(file.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        return answer(investigate(folder, None), new), answer(investigate(Path(tmp) / "case", None))


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "incidents"
    cases = sorted(p.parent for p in folder.glob("*/alert.json"))
    differ = 0
    for case in cases:
        for seed in range(3):
            before, after = compare(case, seed)
            if before != after:
                differ += 1
                print(f"{case.name} seed {seed}: {before} became {after}")
    print(f"{len(cases)} incidents, 3 renamings each: {len(cases) * 3 - differ} of {len(cases) * 3} answers unchanged")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
