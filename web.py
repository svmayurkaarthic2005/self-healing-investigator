"""A local web page over the commands: python web.py [--port 8765]. Standard library only.

It investigates nothing and decides nothing itself: every action is a run.py command, so the rules and the approval
gate are the same as in the terminal. It listens on this machine only; --export writes a read-only copy of the page to
out/site for static hosting. The page is the
React app in frontend/, whose built files are committed, so Node is needed only to change it."""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent.decision import WORDS, digest
from agent.mask import mask
from agent.model import groq, load_env
from agent.report import OUT, STATUS, explain

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "frontend" / "dist"
TOKEN = secrets.token_urlsafe(32)  # only our own page can read it, so another site cannot make the browser act
ONE_AT_A_TIME = threading.Lock()  # two runs would write the same files in out/
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}
APP_POLICY = "default-src 'self'; frame-ancestors 'none'"
REPORT_POLICY = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'"
# what a report can be downloaded as, by the ending asked for: the report, the approval package, the trace
DOWNLOADS = {".html": "text/html", ".json": "application/json", ".trace.jsonl": "text/plain"}


class Refused(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def incidents():
    """{name shown: folder} of the bundles in incidents/."""
    return {mask(p.name): p for p in sorted((ROOT / "incidents").iterdir())
            if p.is_dir() and not p.name.startswith(".")}


def lineage_complete(package, nodes):
    """Is the lineage declared complete for every box in the picture? Only then is "nothing else" a fact."""
    return all(package["coverage"].get(n["name"], {}).get("lineage") == "complete" for n in nodes)


def numbers(package, winner):
    """The alerted number now, with the blamed change undone in the sample replay, and the range it should be in."""
    reverts = package["replay"].get("reverts", []) if winner else []
    undone = next((e for e in reverts if e["candidate"] == winner["id"] and e["status"] == "confirmed"), None)
    if not undone:
        return None
    metric = undone["metric"]
    return {"metric": metric, "now": package["replay"]["baselines"]["bad"]["replayed"].get(metric),
            "reverted": undone["replayed"][metric], "range": undone["expected_range"]}


def first_screen(package):
    """The diagnosis and its evidence, picked from the package the way the report's first screen picks them."""
    records = {r["id"]: r for r in package["evidence_records"]}
    chain = package["cause_chain"]
    winner = package["candidates"][0] if package["verdict"] == "root_cause_found" else None
    return {
        "alert": records[package["grouping"]["alerts"][0]],
        "what_broke": chain[0],
        "why": chain[1] if winner else None,
        "explanation": explain(winner, records, package["replay"]) if winner else None,
        "numbers": numbers(package, winner),
        "change": package["proposed_change"]["description"],
        "risk": package["proposed_change"].get("risk_level"),  # absent in a report written before there was one
        "domain": package.get("failure_domain", {}).get("domain"),
        "summary": package["summary"],
        "summary_source": package["summary_source"],
        "missing": package["missing_evidence"],
        "basis": package.get("basis", {}).get("text"),  # absent in a report written before there was one
        "anchors": {r["id"]: f"ev{n}" for n, r in enumerate(package["evidence_records"])},  # as in report.render
        "kinds": {r["id"]: r["source"] for r in package["evidence_records"]},
    }


def graph(package, alert):
    """The boxes of the page's picture, taken from the report's own list of what sits downstream."""
    if package["verdict"] == "false_alarm":
        return []
    below = sorted(package["downstream_impact"], key=lambda e: e["path"])  # keeps a parent's children together
    start = below[0]["path"][0] if below else package["first_component"] or alert
    return [{"name": start, "parent": None, "depth": 0, "state": "origin"}] + [
        {"name": e["component"], "parent": e["path"][-2], "depth": len(e["path"]) - 1, "state": e["status"]}
        for e in below]


def model_note(name):
    """Why the last model call for a report did not write its summary, from the trace; None if none was made."""
    try:
        lines = (ROOT / "traces" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
        steps = [entry for entry in map(json.loads, lines) if entry.get("step") == "model"]
        return mask(steps[-1]["fallback"]) if steps and steps[-1].get("fallback") else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def steps(name):
    """What each step of the run did, from its trace: time, files read and replays, hypotheses opened and closed."""
    try:
        lines = (ROOT / "traces" / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
        return [{"step": r["step"], "seconds": r["seconds"], "tools": Counter(t["tool"] for t in r["tool_calls"]),
                 "opened": r.get("opened", []), "closed": r.get("closed", [])}
                for r in map(json.loads, lines) if "step" in r]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def saved(name, ending):
    """The file behind a download of this report, by the ending asked for."""
    return ROOT / "traces" / f"{name}.jsonl" if ending == ".trace.jsonl" else OUT / f"{name}{ending}"


def report(name):
    """What the page shows about out/<name>.json, or None. The file was masked when it was written."""
    try:
        data = (OUT / f"{name}.json").read_bytes()
        package = json.loads(data)
        shown = {k: package[k] for k in ("incident", "verdict", "confidence", "round", "escalation", "input_folder")}
        shown["severity"] = {k: package["severity"][k] for k in ("lowest", "highest")}
        shown.update(first_screen(package))
        shown["graph"] = graph(package, shown["alert"]["component"])
        shown["lineage_complete"] = lineage_complete(package, shown["graph"])
        shown["unavailable"] = sorted({source for sources in package["coverage"].values()
                                       for source, state in sources.items() if state == "missing"})
        shown["steps"] = steps(name)
        shown["model_note"] = None if package["summary_source"] == "model" else model_note(name)
        shown["groups"], shown["written"] = package["grouping"]["of"], (OUT / f"{name}.json").stat().st_mtime_ns
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None
    try:
        decided = json.loads((OUT / f"{name}.decision.json").read_bytes())
        word = decided["decision"] if decided["report_sha256"] == digest(data) else None
    except (OSError, ValueError, KeyError, TypeError):
        word = None
    return {**shown, "name": name, "sha": digest(data), "decision": word, "status": STATUS[word]}


def current(entries):
    """Leave out what an earlier run of a bundle wrote: other alert groups, and rounds of a report written again."""
    newest = {e["input_folder"]: e["groups"] for e in sorted(entries, key=lambda e: e["written"])}
    written = {e["name"]: e["written"] for e in entries}
    return [e for e in entries if e["groups"] == newest[e["input_folder"]]
            and e["written"] >= written.get(re.sub(r"\.r\d+$", "", e["name"]), 0)]


def reports():
    names = sorted(p.stem for p in OUT.glob("*.json")) if OUT.is_dir() else []
    return current([r for n in names if not n.endswith((".decision", ".baseline")) and (r := report(n))])


def known(name):
    for entry in reports():
        if entry["name"] == name:
            return entry
    raise Refused(404, "no such report")


def command(*args):
    """Run run.py and return what it said; a refusal or failure raises with its message."""
    with ONE_AT_A_TIME:
        done = subprocess.run([sys.executable, "-B", str(ROOT / "run.py"), *args], cwd=ROOT, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=900,
                              env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if done.returncode:
        raise Refused(409, mask(done.stderr.strip())[-600:] or "the command failed")
    written = [Path(path).stem for path in re.findall(r"-> (.+\.html)\s*$", done.stdout, re.M)]
    return {"message": done.stdout.strip().replace(str(ROOT) + os.sep, ""), "reports": written}


def investigate(body):
    folder, hide = incidents().get(body.get("incident")), body.get("hide") or ""
    if not folder:
        raise Refused(404, "no such incident")
    if hide not in ("", "logs", "runs", "changes", "lineage"):
        raise Refused(400, "hide must name one evidence source")
    return command(str(folder), *([] if body.get("model") else ["--no-model"]), *(["--hide", hide] if hide else []))


def decide(body):
    name, word = known(body.get("report"))["name"], body.get("word")
    if word not in WORDS:
        raise Refused(400, f"the decision must be one of {', '.join(WORDS)}")
    text = {k: str(body.get(k, "")).replace("\0", "") for k in ("by", "reason", "question", "sha")}
    if not text["sha"]:
        raise Refused(400, "no report hash: reload the page")
    args = ["--decide", f"out/{name}.json", word, f"--by={text['by']}", f"--reason={text['reason']}",
            f"--expect-sha={text['sha']}"]  # the hash of what was on screen, so a rewritten report is refused
    return command(*args, *([f"--question={text['question']}"] if word == "investigate" else []))


def again(body):
    entry = known(body.get("report"))
    folder = incidents().get(Path(entry["input_folder"]).name)
    if not folder:
        raise Refused(404, "the incident folder is not in incidents/")
    return command(str(folder), f"--again=out/{entry['name']}.json", *([] if body.get("model") else ["--no-model"]))


ACTIONS = {"/api/run": investigate, "/api/decide": decide, "/api/again": again}


def export(site):
    """A read-only copy of the page with the reports now in out/, for static hosting: no server, no token, no action."""
    entries = reports()
    shutil.copytree(DIST, site, dirs_exist_ok=True)
    (site / "reports").mkdir(exist_ok=True)
    page = site / "index.html"  # marked, so the page reads state.json and never asks for a server
    page.write_text(page.read_text(encoding="utf-8").replace("</head>", '<meta name="static-copy"></head>'),
                    encoding="utf-8", newline="\n")
    for entry in entries:
        for ending in DOWNLOADS:
            if (file := saved(entry["name"], ending)).is_file():
                shutil.copyfile(file, site / "reports" / f"{entry['name']}{ending}")
    found = [e for e in entries if e["verdict"] == "root_cause_found"] or entries
    start = max(found, key=lambda e: len(e["graph"]), default=None)  # open on the one with most to see
    state = {"demo": True, "token": "", "groq": False, "incidents": list(incidents()), "reports": entries,
             "start": start and Path(start["input_folder"]).name,
             "commit": os.environ.get("GITHUB_SHA", "")[:7]}  # set by the workflow that publishes the copy
    (site / "state.json").write_text(json.dumps(state), encoding="utf-8", newline="\n")


class Handler(BaseHTTPRequestHandler):
    timeout = 30  # a browser's spare connection must not hold a thread for ever

    def log_message(self, *args):
        pass

    def send(self, status, data, kind="application/json", policy=APP_POLICY):
        body = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
        self.send_response(status)
        for header, value in (("Content-Type", f"{kind}; charset=utf-8"), ("Content-Length", str(len(body))),
                              ("Content-Security-Policy", policy), ("X-Content-Type-Options", "nosniff"),
                              ("Cache-Control", "no-store")):
            self.send_header(header, value)
        self.end_headers()
        self.wfile.write(body)

    def check_host(self):  # another name pointing here (DNS rebinding) would let a web site read the token
        port = self.server.server_address[1]
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            raise Refused(403, "open this page as 127.0.0.1")

    def do_GET(self):
        path = self.path.split("?")[0]
        try:
            self.check_host()
            if path == "/api/state":
                return self.send(200, {"token": TOKEN, "incidents": list(incidents()),
                                      "reports": reports(), "groq": groq()})
            if path.startswith("/api/report/"):
                return self.send(200, known(path.removeprefix("/api/report/")))
            for ending, kind in DOWNLOADS.items():
                if path.startswith("/reports/") and path.endswith(ending):
                    name = known(path.removeprefix("/reports/").removesuffix(ending))["name"]
                    return self.send(200, saved(name, ending).read_bytes(), kind, REPORT_POLICY)
            files = {"/" + f.relative_to(DIST).as_posix(): f for f in DIST.rglob("*") if f.is_file()}
            file = files.get("/index.html" if path == "/" else path)  # only a listed file: no path is built
            if not file:
                raise Refused(404, "not found")
            self.send(200, file.read_bytes(), TYPES.get(file.suffix, "application/octet-stream"))
        except Refused as e:
            self.send(e.status, {"message": e.message})
        except OSError:
            self.send(404, {"message": "not found"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 < size <= 10_000:
                raise Refused(400, "the request is empty or too large")
            raw = self.rfile.read(size)  # read before refusing, or the refusal never arrives
            self.check_host()
            if not secrets.compare_digest(self.headers.get("X-Token", "").encode(), TOKEN.encode()):
                raise Refused(403, "reload the page")
            action, body = ACTIONS.get(self.path), json.loads(raw)
            if not action or not isinstance(body, dict):
                raise Refused(404, "not found")
            self.send(200, action({k: v for k, v in body.items() if isinstance(v, (str, bool))}))
        except Refused as e:
            self.send(e.status, {"message": e.message})
        except (ValueError, subprocess.TimeoutExpired) as e:
            self.send(400, {"message": f"{type(e).__name__}: the request could not be carried out"})


class Server(ThreadingHTTPServer):
    allow_reuse_address = sys.platform != "win32"  # on Windows it lets a second server take the same port


def main():
    p = argparse.ArgumentParser(description="A local web page over run.py.")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--export", action="store_true", help="write a read-only copy of the page to out/site and stop")
    args = p.parse_args()
    load_env()
    if not (DIST / "index.html").is_file():
        sys.exit("frontend/dist is missing. In frontend/, run: npm install, then npm run build")
    if args.export:
        export(OUT / "site")
        print(f"read-only copy written to {OUT / 'site'}")
        return
    server = Server(("127.0.0.1", args.port), Handler)
    print(f"Open http://127.0.0.1:{server.server_address[1]}  (Ctrl+C stops). Nothing is ever applied.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
