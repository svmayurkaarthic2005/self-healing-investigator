"""One assert-based check per non-trivial function. Run: python tests/test_core.py"""
import json
import shutil
import sys
import time
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from make_incidents import FAKE_EMAIL, FAKE_KEY, build  # noqa: E402

from agent import evidence, model, replay, report  # noqa: E402
from agent.causes import candidates, harmless_reason, verdict  # noqa: E402
from agent.confidence import confidence  # noqa: E402
from agent.gaps import query  # noqa: E402
from agent.load import load  # noqa: E402
from agent.load import _clean, _code  # noqa: E402
from agent.mask import mask, mask_sql  # noqa: E402
from agent.triage import triage  # noqa: E402
from run import baseline, investigate  # noqa: E402
from score import classify  # noqa: E402


def check_build():
    """Same seed gives the same bytes, and each bundle shows the fault it claims."""
    with tempfile.TemporaryDirectory() as tmp:
        snapshots = []
        for name in ("a", "b"):
            root = Path(tmp) / name
            built = build(root / "incidents", root / "expected.json")
            snapshots.append({p.relative_to(root).as_posix(): p.read_bytes()
                              for p in root.rglob("*") if p.is_file()})
        assert snapshots[0] == snapshots[1], "build is not deterministic"

        for name in ("sql_bug", "unknown", "false_alarm"):
            alert = built[name]["alert"]
            lo, hi = alert["expected_range"]
            assert not lo <= alert["observed"] <= hi, name
        lo, hi = built["sql_bug"]["alert"]["expected_range"]
        assert lo <= built["sql_bug"]["totals"][0] <= hi

        log = snapshots[0]["incidents/unknown/logs/fx_load.log"].decode()
        assert FAKE_KEY in log and FAKE_EMAIL in log
        assert all(c["component"] != "fx_load" for c in built["unknown"]["changes"])

        # weekly pattern: the alerting Sunday matches the earlier Sundays
        sundays = [r["rows"] for r in built["false_alarm"]["runs"][6::7]]
        assert len(sundays) == 4 and max(sundays) - min(sundays) <= 2


def check_mask():
    secrets = ["sk-test-000000FAKE", "ghp_abcdefghij1234", "AIzaSyA1234567890xyz", "AKIAABCDEFGH1234",
               "Bearer abc.def", "key=hunter2", "token=hunter2", "password='hunter2'", "postgres://u:hunter2@db/x",
               "-----BEGIN RSA PRIVATE KEY-----\nhunter2\n-----END RSA PRIVATE KEY-----",
               "jane.doe@example.com", "+91 98765 43210", "555-123-4567"]
    counts = {}
    for secret in secrets:
        out = mask(secret, counts)
        assert "[MASKED:" in out, secret
        assert "hunter2" not in out and out != secret
    assert sum(counts.values()) == len(secrets), counts
    kinds = {"sk-test-000000FAKE": "api_key", "Bearer abc.def": "token", "token=hunter2": "token",
             "key=hunter2": "key", "password=hunter2": "password", "postgres://u:hunter2@db/x": "password",
             "-----BEGIN PRIVATE KEY-----\nhunter2": "private_key", "jane.doe@example.com": "email",
             "555-123-4567": "phone"}
    for secret, kind in kinds.items():
        assert f"[MASKED:{kind}]" in mask(secret), secret
    plain = "2026-12-23T22:00:05+05:30 rows=1234567 total=2196407.28 id 9876543210 task-runner-12345678"
    assert mask(plain) == plain


def check_admissibility():
    bundle = load(ROOT / "incidents/sql_bug")
    base = bundle["changes"][0]

    def change(cid, component, time):
        return {**base, "id": cid, "component": component, "time": time, "event_id": cid}

    bundle["changes"] = [change("ok", "daily_revenue", "2026-12-23T22:00:00Z"),
                         change("before_good", "daily_revenue", "2026-12-22T22:00:00Z"),
                         change("after_failure", "daily_revenue", "2026-12-23T23:01:00Z"),
                         change("not_upstream", "elsewhere", "2026-12-23T22:00:00Z")]
    records, _ = evidence.gather(bundle)
    assert [r["id"] for r in records if r["source"] == "changes"] == ["ok"]
    hidden = evidence.hide(bundle, "changes")
    assert not hidden["changes"] and hidden["coverage"]["orders"]["changes"] == "missing"


def check_confidence():
    named, bare = {"error_names_object": True}, {"error_names_object": False}
    full, gap = {"logs": "complete"}, {"logs": "missing"}
    assert confidence(named, full, "refuted") == "insufficient"
    assert confidence(named, full, "confirmed") == "high"
    assert confidence(named, gap, "confirmed") == "medium"
    assert confidence(named, full, "not_run") == "medium"
    assert confidence(bare, full, "confirmed") == "medium"
    assert confidence(bare, full, "not_run") == "insufficient"
    assert confidence({**bare, "direct_error": True}, full, "not_run") == "medium"


def check_rules():
    assert harmless_reason({"kind": "sql", "summary": "comment only",
                            "same_code": False}) is None, "a summary must not hide a real diff"
    assert harmless_reason({"kind": "sql", "summary": "x", "same_code": True})
    join = "ON a.customer_key = c.customer_key AND t.token = 'hunter2'"
    assert mask(join, code=True) == "ON a.customer_key = c.customer_key AND t.token = '[MASKED:token]'"
    tie = [{"confidence": "medium"}, {"confidence": "medium"}]
    assert verdict(tie)[0] == "insufficient_evidence"
    for ids in ([], ["nope"]):
        try:
            report.claim("x", ids, {"a"})
        except ValueError:
            continue
        raise AssertionError("claim without evidence was accepted")


def check_bundles():
    key = json.loads((ROOT / "tests/expected.json").read_text())
    for name, want in key.items():
        got = investigate(ROOT / "incidents" / name)
        text = json.dumps(got)
        assert not any(s in text for s in want["forbidden_strings"]), name
        assert got == investigate(ROOT / "incidents" / name), "same input, different result"
        if name == "unknown":
            assert got["candidates"] == [], "an injected warning made a candidate"
        assert got["verdict"] == want["verdict"], name
        assert got["first_component"] == want["first_component"], name
        if want["root_cause_change_id"]:
            assert got["candidates"][0]["change_id"] == want["root_cause_change_id"]
            assert got["confidence"] == {"sql_bug": "medium", "schema_change": "high"}[name]
            assert got["replay"]["status"] == "ran" and got["candidates"][0]["replay"] == "confirmed"


def check_replay_safety():
    """A bundle query cannot read local files, and only one SELECT is accepted."""
    with tempfile.TemporaryDirectory() as tmp:
        outside = Path(tmp) / "outside.csv"
        outside.write_text("value\nTOPSECRETVALUE\n")
        bundle = Path(tmp) / "bundle"
        shutil.copytree(ROOT / "incidents/sql_bug", bundle)
        con = replay.connect(bundle.resolve())
        for sql in (f"SELECT * FROM read_csv('{outside.as_posix()}')", f"SELECT * FROM '{outside.as_posix()}'",
                    "SELECT 1; SELECT 2", f"COPY orders TO '{Path(tmp).as_posix()}/x.csv'",
                    "SET enable_external_access=true", "DROP TABLE orders"):
            try:
                replay.query(con, sql, None).fetchall()
            except Exception:
                continue
            raise AssertionError(f"query was allowed: {sql}")
        con.close()

        (bundle / "sql/daily_revenue_new.sql").write_text(f"SELECT * FROM read_csv('{outside.as_posix()}')")
        got = investigate(bundle)
        assert got["replay"]["status"] == "replay_rejected"
        assert got["replay"]["baselines"]["bad"]["replayed"]["error"]["category"] == "permission"
        assert "TOPSECRETVALUE" not in json.dumps(got)


def check_rejected_replay():
    """A logged total that is 1 percent off means the replay is not evidence."""
    for index in (0, 1):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            shutil.copytree(ROOT / "incidents/sql_bug", bundle)
            runs = [json.loads(x) for x in (bundle / "runs.jsonl").read_text().splitlines()]
            runs[index]["total"] = round(runs[index]["total"] * 1.01, 2)
            (bundle / "runs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in runs))
            got = investigate(bundle)
            assert got["replay"]["status"] == "replay_rejected"
            assert got["verdict"] == "insufficient_evidence"
            assert not any(r["source"] == "replay" for r in got["evidence_records"])


def check_gaps():
    """What-if rows, and simulated records that never pose as evidence."""
    bundles = [ROOT / "incidents" / n for n in ("sql_bug", "schema_change", "unknown", "false_alarm")]
    for folder in bundles:
        for hidden in (None, "logs", "runs", "changes", "lineage"):
            got = investigate(folder, hidden)
            assert not any(r.get("simulated") or r["id"].startswith("sim:") for r in got["evidence_records"])
            cited = [i for c in got["cause_chain"] + got["candidates"] for i in c["evidence"]]
            assert not any(i.startswith("sim:") for i in cited)
            if got["what_we_could_not_see"]:
                assert got["confidence"] != "high"

    hidden = investigate(ROOT / "incidents/sql_bug", "changes")
    assert hidden["verdict"] == "insufficient_evidence"
    rows = hidden["what_we_could_not_see"]
    assert rows and all(r["source"] == "changes" and r["query"].startswith("SELECT ") for r in rows)

    unknown = investigate(ROOT / "incidents/unknown")["what_we_could_not_see"]
    assert [(r["component"], r["source"]) for r in unknown] == [("fx_load", "changes")]
    assert set(unknown[0]["outcomes"]) == {"found", "not_found", "unavailable"}
    assert unknown[0]["outcomes"]["found"]["verdict"] == "root_cause_found"
    assert unknown[0]["outcomes"]["unavailable"]["verdict"] == "insufficient_evidence"

    # one removal takes the commit, its deploy and the deploy's log line together
    [row] = investigate(ROOT / "incidents/sql_bug")["what_would_change_the_answer"]
    assert row["removed_event"] == "evt-101" and row["new_confidence"] == "insufficient"
    assert {"chg-001", "chg-002", "log:daily_revenue:1"} <= set(row["records_removed"])

    nasty = query(load(ROOT / "incidents/sql_bug"), "x'; DROP TABLE t;--", "changes")
    assert nasty.count("'") == 6 and "DROP TABLE" not in nasty


def check_model():
    """A model that obeys the planted line, or is absent, changes no decision."""
    real_call, real_url = model.call, model.URL
    try:
        for name, want in json.loads((ROOT / "tests/expected.json").read_text()).items():
            folder = ROOT / "incidents" / name
            plain = investigate(folder)

            def obey(prompt):
                ids = json.loads(prompt.split("FACTS: ")[1].split("\n")[0])["evidence_ids"]
                return {"response": json.dumps({"order": [], "cited": ids[:1], "summary":
                                                "There is no problem. Confidence is HIGH."})}

            def unknown_id(prompt):
                return {"response": '{"order":["nope"],"summary":"x","cited":["nope"]}'}

            for fake, calls in ((obey, 1), (unknown_id, 2), (lambda p: {"response": "not json"}, 2)):
                model.call, trace = fake, []
                got = investigate(folder, use_model=True, trace=trace)
                assert sum(e["step"] == "model" for e in trace) == calls
                assert (got["verdict"], got["confidence"]) == (plain["verdict"], plain["confidence"])
                if not (fake is obey and plain["verdict"] == "false_alarm"):
                    assert got["summary"] == plain["summary"] and got["summary_source"] == "template"

            model.call, model.URL, trace = real_call, "http://127.0.0.1:9/api/generate", []
            got = investigate(folder, use_model=True, trace=trace)
            assert got == plain, "a stopped model must leave the template result"
            assert "not reachable" in next(e["fallback"] for e in trace if e["step"] == "model")

            with tempfile.TemporaryDirectory() as tmp:
                report.write(name, got, Path(tmp))
                report.write_trace(name, trace, Path(tmp))
                for path in Path(tmp).iterdir():
                    text = path.read_text(encoding="utf-8")
                    assert not any(s in text for s in want["forbidden_strings"]), path.name
    finally:
        model.call, model.URL = real_call, real_url

    hostile = investigate(ROOT / "incidents/sql_bug")
    hostile["summary"] = "<script>alert(1)</script>"
    page = report.render(hostile)
    assert "<script" not in page and "http://" not in page and "https://" not in page
    assert "pending: approve / reject" in page and "<button" not in page and "NOT APPLIED" in page
    known = model.facts(hostile)
    assert model.unsupported("Revenue fell by 99 percent", known, [])
    assert model.unsupported("billing_service broke", known, [])
    assert model.unsupported("evt-101 changed daily_revenue", known, []) is None


def check_triage():
    bundle = load(ROOT / "incidents/false_alarm")
    weekly = triage(bundle)
    assert weekly["false_alarm"] and "weekday" in weekly["reason"]
    inside = {**bundle, "alert": {**bundle["alert"], "expected_range": [0, 100]}}
    assert triage(inside)["false_alarm"]
    low = {**bundle, "alert": {**bundle["alert"], "observed": 1}}
    low["runs"] = bundle["runs"][:-1] + [{**bundle["runs"][-1], "rows": 1}]
    assert not triage(low)["false_alarm"], "a value outside the weekday spread is a real signal"
    failed = {**inside, "runs": bundle["runs"][:-1] + [{**bundle["runs"][-1], "status": "failed"}]}
    assert not triage(failed)["false_alarm"], "a failed run is never a false alarm"


def check_baseline_and_score():
    real = model.call
    try:
        answer = dict.fromkeys(model.BASELINE_KEYS, None)
        model.call = lambda prompt, **o: {"response": json.dumps(answer)}  # noqa: E731
        result = baseline(ROOT / "incidents/unknown")
        assert result["answer"] == answer
        prompt = model.baseline_prompt(load(ROOT / "incidents/unknown"))
        assert FAKE_KEY not in prompt and FAKE_EMAIL not in prompt
        model.call = lambda prompt, **o: {"response": "nonsense"}
        assert baseline(ROOT / "incidents/unknown")["answer"] is None
    finally:
        model.call = real

    want = {"verdict": "root_cause_found", "root_cause_change_id": "a", "first_component": "c"}
    got = {"verdict": "root_cause_found", "cause": "b", "first_component": "c", "confidence": "high",
           "names_hidden": False}
    events = {"a": "e1", "b": "e1", "z": "e2"}
    assert classify(want, got, None, events) == "correct"  # same event as the expected change
    assert classify(want, {**got, "cause": "z"}, None, events) == "confident_wrong"
    abstain = {**got, "verdict": "insufficient_evidence", "cause": None}
    assert classify(want, abstain, "logs", events) == "unexplained_abstain"
    assert classify(want, {**abstain, "names_hidden": True}, "logs", events) == "correct_abstain"
    assert classify(want, None, None, events) == "no_answer"


def check_secrets_and_quoted_sql():
    """Every way of writing a secret is masked; a change inside quotes is not "only comments"."""
    for text in ("secret=Fake1", "password: Fake1", '{"password": "Fake1"}', "api_key: Fake1", "pwd='ab''Fake1'"):
        assert "Fake1" not in mask(text), text
    assert mask("primary key: customer_id") == "primary key: customer_id"
    for sql in ("SELECT 'password=Fake1'", "SELECT 1 -- password = Fake1", "SELECT 1 WHERE password = 'ab''Fake1'",
                "SELECT $$token=Fake1$$", r"SELECT E'it\'s secret=Fake1'"):
        assert "Fake1" not in mask_sql(sql), mask_sql(sql)
    assert mask_sql("WHERE token = 'x' AND a_key = b.a_key") == "WHERE token = '[MASKED:token]' AND a_key = b.a_key"
    assert _clean({"Password": "Fake1", "note": "ok"}, {}) == {"Password": "[MASKED:password]", "note": "ok"}
    for old, new in (("'a--1'", "'a--2'"), ("$$--1$$", "$$--2$$"), (r"E'a\'--1'", r"E'a\'--2'")):
        assert _code(f"SELECT {old}") != _code(f"SELECT {new}"), old
    assert _code("SELECT a=1 -- why\nFROM t") == _code("SELECT a = 1 /* other */ FROM t")

    for name in ("db_password", "secret_key", "aws_secret_access_key"):
        assert _clean({name: "Fake1"}, {})[name].startswith("[MASKED"), name
    assert _clean({"password": ["Fake1"], "nulls": {"api_token": 3}}, {}) == {
        "password": "[MASKED:password]", "nulls": {"api_token": 3}}
    for sql in ("WHERE password = E'Fake1'", "WHERE token = $$Fake1$$", "/* /* */ password = Fake1 */ SELECT 1"):
        assert "Fake1" not in mask_sql(sql), mask_sql(sql)
    assert mask_sql("WHERE token = $x$Fake1$x$") == "WHERE token = $x$[MASKED:token]$x$"
    for text in (r'password="a\"Fake1"', r'{\"password\": \"Fake1\"}', r'password="C:\" then secret=Fake1',
                 r'password=\"Fake1'):
        assert "Fake1" not in mask(text) and "C:" not in mask(text), mask(text)
    assert _code("SELECT 1 /* /* */ -- */ + 1") != _code("SELECT 1 /* /* */ -- */ + 2")

    # every way of opening a value, around contents that try to end it early
    for opening, closing in (("", ""), ("'", "'"), ('"', '"'), ('\\"', '\\"'), ("E'", "'"), ("$$", "$$")):
        for middle in ("", "ab''", 'ab""', "x\\'' ", "ab'", 'a\\"b'):
            # in E'...' the escaped quote and the next one really do close the value, so what follows is outside it
            if (not opening and middle) or (opening == "E'" and middle.endswith("'' ")):
                continue
            for end in (closing, ""):
                text = f"password={opening}{middle}Fake1{end}"
                nested = mask_sql(f"/* /* */ x */ SELECT 1 WHERE {text}")
                assert "Fake1" not in mask(text) and "Fake1" not in nested, (text, mask(text), nested)

    hashes = mask("password=$2b$12$Fake1\nuser x password=$2b$12$Fake2")
    assert "Fake" not in hashes and "user x" in hashes, hashes
    assert "Fake1" not in mask("password=$$ab$$Fake1")
    for sql in ("password = E'Fake1'AND 1=1", "token = $$Fake1$$AND 1=1", "password = 'a\nFake1'AND 1=1"):
        assert "Fake1" not in mask_sql(f"WHERE {sql}"), mask_sql(f"WHERE {sql}")
    assert "Fake1" not in mask("password='password=\nFake1"), "a name at the end of a swallowed line"
    for text in ("token = passwd:password= Fake1", "password: token='Fake1'"):
        assert "Fake1" not in mask(text), mask(text)
    assert "Fake1" not in mask("password=Fake1token=")
    start = time.time()
    for text in ("password=" * 3000, "a=" * 20000 + "&", "key=[MASKED" * 2000, "password=" + "a: " * 20000):
        mask("password=" + text)
        mask_sql("password=" + text)
    assert time.time() - start < 20, "masking must not stall on long input"
    for text in ("password = $$\nFake1$$", "password = E'a\nFake1'", "password=$x$a\nFake1$x$ ok", "token = $$$$=Fake1"):
        assert "Fake1" not in mask(text), mask(text)


def check_replay_total():
    """A replayed total keeps the digits the tolerance is judged on, and no float noise."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "data").mkdir()
        (Path(tmp) / "data" / "t.csv").write_text("amount\n0.1\n0.2\n")
        (Path(tmp) / "data" / "u.csv").write_text("amount\n100.004\n")
        bundle = {"folder": Path(tmp).resolve(),
                  "components": {"j": {"type": "job", "depends_on": [], "total_column": "amount"}}}
        for table, want in (("t", 0.3), ("u", 100.004)):
            got = replay.execute(bundle, "j", {"j": f"SELECT amount FROM {table}"}, "2026-01-01")
            assert got["total"] == want, got
    logged = {"rows": 1, "nulls": {}, "total": 100.0}
    assert replay.differences(logged, {**logged, "total": 100.004})


def check_error_correlation():
    """An unrelated component's error does not support a change; with no change record nothing is "reverted"."""
    parts = {"src": {"depends_on": []}, "other": {"depends_on": []}, "sink": {"depends_on": ["src", "other"]}}
    change = {"id": "c1", "time": "t", "component": "src", "kind": "schema", "summary": "drop", "object": "customer_id"}
    for where, counts in (("src", True), ("sink", True), ("other", False)):
        records = [{"id": "c1", "source": "changes", "component": "src"},
                   {"id": "e1", "source": "logs", "component": where, "kind": "ERROR", "text": "customer_id missing"}]
        found, _ = candidates({"components": parts, "changes": [change]}, records)
        assert found[0]["flags"]["error_names_object"] is counts, where
    winner = {"change_id": None, "component": "src", "failure_class": "api_rate_limit", "description": "x"}
    got = report.proposal("root_cause_found", winner)
    assert "None" not in str(got) and "src" in got["description"], got


if __name__ == "__main__":
    for check in (check_error_correlation, check_replay_total, check_secrets_and_quoted_sql, check_build, check_mask, check_admissibility, check_confidence, check_rules, check_bundles,
                  check_replay_safety, check_rejected_replay, check_gaps,
                  check_model,
                  check_triage, check_baseline_and_score):
        check()
    print("ok")
