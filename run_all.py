"""Investigate every bundle in a folder: python run_all.py [folder] [--no-model] [--copy-to DIR]

run_all.ps1 and run_all.sh set up Python and then call this. One bad bundle does not stop the others.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from time import perf_counter

from agent import model, report
from agent.mask import mask

ROOT = Path(__file__).resolve().parent
LIMIT = 900  # seconds for one bundle: the 15 minutes an incident is allowed


def model_answers():
    """(use the model, why) without sending it anything about an incident."""
    if model.groq():
        return True, f"INVESTIGATOR_MODEL=groq: masked incident records go to Groq ({model.name()})"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(model.URL.replace("/api/generate", "/api/tags"), timeout=3) as response:
            names = [m["name"] for m in json.load(response)["models"]]
    except (OSError, ValueError, KeyError, TypeError):
        return False, "Ollama does not answer"
    if model.MODEL not in names:
        return False, f"Ollama answers but does not have {model.MODEL}"
    return True, f"Ollama answers and has {model.MODEL}"


def run_one(folder, use_model):
    """(rows of the table for one bundle, its report files). A failure becomes a row, never an exception."""
    command = [sys.executable, "-B", str(ROOT / "run.py"), str(folder)] + ([] if use_model else ["--no-model"])
    started = perf_counter()
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=LIMIT)
        said, failed = done.stdout, done.returncode
        why = (done.stderr.strip().splitlines() or ["no message"])[-1]
    except subprocess.TimeoutExpired:
        said, failed, why = "", 1, f"took more than {LIMIT} seconds"
    seconds = round(perf_counter() - started, 1)
    rows, files = [], []
    for found in re.finditer(r" -> (.+\.html)$", said, re.M):  # one per incident: unrelated alerts give several
        page = Path(found[1])
        package = json.loads(page.with_suffix(".json").read_bytes())
        low, high = package["severity"]["lowest"], package["severity"]["highest"]
        rows.append({"incident": package["incident"], "verdict": package["verdict"],
                     "confidence": package["confidence"], "severity": low if low == high else f"{low} (could be {high})",
                     "link": page.name, "note": "", "seconds": seconds})
        files += [page, page.with_suffix(".json"), report.TRACES / f"{page.stem}.jsonl"]
    if failed or not rows:
        rows.append({"incident": mask(folder.name), "verdict": "failed", "confidence": "-", "severity": "-",
                     "link": None, "note": mask(why)[:200], "seconds": seconds})
    return rows, files


def main():
    p = argparse.ArgumentParser(description="Investigate every incident bundle in a folder.")
    p.add_argument("folder", nargs="?", default=ROOT / "incidents", type=Path,
                   help="a folder of bundles, or one bundle (default: incidents/)")
    p.add_argument("--no-model", action="store_true", help="do not ask Ollama, even if it answers")
    p.add_argument("--copy-to", type=Path, help="also copy the reports, traces and index there, such as examples/")
    args = p.parse_args()
    model.load_env()
    if not args.folder.is_dir():
        sys.exit(f"not a folder: {mask(str(args.folder))}")
    bundles = [args.folder] if (args.folder / "alert.json").is_file() else sorted(
        path for path in args.folder.iterdir() if path.is_dir() and not path.name.startswith("."))
    if not bundles:
        sys.exit(f"no incident bundle in {mask(str(args.folder))}")

    started = perf_counter()
    use_model, why = (False, "--no-model was given") if args.no_model else model_answers()
    print(f"Python {sys.version.split()[0]}. {len(bundles)} bundle(s).")
    print(f"{'Using the model: ' if use_model else 'No model, a template writes the summaries: '}{why}.\n", flush=True)
    rows, files = [], []
    for folder in bundles:
        found, written = run_one(folder.resolve(), use_model)
        rows, files = rows + found, files + written
        print(f"  {mask(folder.name)}: {found[0]['seconds']} s", flush=True)
    index = report.index(rows)

    head = ("incident", "verdict", "confidence", "severity", "seconds")
    width = [max(len(str(r[k])) for r in [*rows, dict(zip(head, head))]) for k in head]
    print("\n" + "  ".join(f"{k:<{w}}" for k, w in zip(head, width)).rstrip())
    for r in rows:
        print("  ".join(f"{str(r[k]):<{w}}" for k, w in zip(head, width)).rstrip()
              + (f"  {r['note']}" if r["note"] else ""))
    failed = sum(r["verdict"] == "failed" for r in rows)
    print(f"\n{len(rows) - failed} report(s), {failed} failed. Total time {perf_counter() - started:.1f} s.")
    print(f"Open {index}. Nothing has been applied.")
    python = Path(sys.executable)
    if python.is_relative_to(ROOT):  # the reports say "python", which may not have duckdb
        print(f"To approve, reject or investigate, use this Python in the report's commands: {python.relative_to(ROOT)}")
    if args.copy_to:
        args.copy_to.mkdir(parents=True, exist_ok=True)
        for path in [*files, index]:
            shutil.copy(path, args.copy_to / path.name)
        print(f"Copied {len(files) + 1} files to {args.copy_to}.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
