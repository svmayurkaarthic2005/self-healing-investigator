# Write test incidents for us

Thank you for helping. We need incidents written by a person who has not worked on this project, because every set scored
so far was written by us or by an AI model. It takes about an hour for six.

## Please do not look at

The code, the README results, `incidents/`, `examples/` or `tests/`. Read only this page and
[incident_format.md](incident_format.md).

## What to write

Six small made-up incidents, one folder each, with your own names for jobs and tables:

1. A SQL change that breaks a number.
2. A setting or permission change that breaks a job.
3. An outage of an outside service, with no change behind it.
4. A false alarm: the alert fires but nothing is wrong, for example a holiday or a stale reading.
5. One where the evidence is truly not enough to say.
6. One with a harmless change that looks guilty beside the real cause.

Try to fool the tool, but fairly: an engineer reading the same files should be able to reach your answer. The rows and
totals in the runs must agree with the sample tables. Use no real company data, names, passwords or keys.

## The answers

One file, `expected.json`, beside the incident folders:

```json
{
  "your_incident_name": {
    "verdict": "root_cause_found",
    "root_cause_change_id": "chg-1",
    "first_component": "the_job_where_it_started",
    "forbidden_strings": [],
    "why": "one sentence"
  }
}
```

`verdict` is `root_cause_found`, `false_alarm` or `insufficient_evidence`. Use `null` for the change when no change caused
it, and `null` for the component on a false alarm or when it cannot be known.

## How it is scored

1. We tell you the commit the rules are frozen at, before you send anything.
2. You send the folder. We run this once and change nothing first:

   ```
   python tests/score.py --no-baseline --incidents <your folder> --expected <your folder>/expected.json
   ```

3. We publish the result as it is, good or bad, and say who wrote the set only if you agree.
