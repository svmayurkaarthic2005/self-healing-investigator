# Usage

## Models and versions

| Item | Value |
|---|---|
| Model | `llama3.1:8b` (8.0B, ID `46e0c10c039e`), quantisation Q4_K_M |
| Model settings | temperature 0, seed 42, at most 200 reply tokens, context 4096, 90 s for both attempts together |
| Baseline settings (`--checks off`) | same model, context 8192, at most 800 reply tokens, 600 s |
| Ollama | 0.40.26 |
| Python | 3.11.0 |
| duckdb | 2.0.1 |

**Prompts.** `prompt()` in [agent/model.py](agent/model.py) builds the investigation prompt and `baseline_prompt()`
the baseline one. [examples/model-traces/](examples/model-traces/) records each investigation prompt as sent, with the
reply.

**Machine:** AMD Ryzen 7 7445HS with Radeon 740M graphics, 15.3 GB RAM, Windows 11 Home (10.0.26300). `ollama ps`
reported the model as 100% on the GPU.

**External services: none by default.** During an investigation the only network call is to Ollama at `localhost`, with
proxies off, and DuckDB's external access is turned off during replay. `run_all.ps1` and `run_all.sh` download `duckdb` with
pip when they set up. If, and only if, `INVESTIGATOR_MODEL=groq` is set, the model prompts, built from masked
records, go to Groq (`openai/gpt-oss-20b`) over HTTPS instead. No reported run or score used it.

## Libraries and licences

| Component | Licence |
|---|---|
| Python 3.11 and standard library | PSF License |
| duckdb 2.0.1 | MIT |
| React and react-dom 19.3.1 (web page, built files committed) | MIT |
| Vite 8.4.6 and @vitejs/plugin-react 6.4.0 (only to build the web page) | MIT |
| Ollama (optional, run separately) | MIT |
| llama3.1:8b model weights (optional) | Llama 3.1 Community License |

## Totals per incident

All sixteen incidents were run with the model on 2026-12-28, twice, one after the other, on commit `2a3adf8`. The
security fixes made afterwards change no prompt, verdict or confidence. Counts and tokens are from run 2. Reads,
queries and replays are tool calls (file reads, replay SQL queries, replay runs). "Hashed" is the number of bundle
files read once more to fingerprint them. Seconds are `wall_seconds` from the traces. `two_faults` has two reports.

| incident | reads | hashed | queries | replays | model calls | prompt tokens | reply tokens | seconds, run 1 | seconds, run 2 | summary used |
|---|---|---|---|---|---|---|---|---|---|---|
| app_code | 8 | 8 | 0 | 0 | 2 | 816 | 173 | 64.6 | 45.9 | template |
| bucket_access | 9 | 8 | 1 | 0 | 1 | 450 | 70 | 20.8 | 20.1 | model |
| cascade | 14 | 11 | 3 | 3 | 1 | 420 | 112 | 27.4 | 28.8 | template |
| false_alarm | 7 | 7 | 0 | 0 | 2 | 524 | 95 | 24.0 | 27.4 | template |
| null_spike | 10 | 9 | 1 | 0 | 2 | 566 | 88 | 23.0 | 24.6 | template |
| out_of_memory | 8 | 8 | 0 | 0 | 1 | 394 | 67 | 18.1 | 18.0 | model |
| perm_denied | 8 | 8 | 0 | 0 | 1 | 431 | 78 | 20.7 | 20.5 | template |
| rate_limit | 8 | 8 | 0 | 0 | 1 | 405 | 87 | 24.0 | 22.3 | template |
| schema_change | 15 | 12 | 6 | 3 | 1 | 527 | 115 | 31.9 | 27.4 | template |
| sql_bug | 18 | 12 | 3 | 3 | 1 | 483 | 100 | 28.8 | 26.2 | template |
| stalled_load | 9 | 8 | 1 | 0 | 1 | 474 | 76 | 21.1 | 21.7 | model |
| storage_outage | 8 | 8 | 0 | 0 | 1 | 409 | 85 | 21.1 | 21.4 | template |
| throttled_feed | 8 | 8 | 0 | 0 | 1 | 416 | 87 | 22.1 | 21.4 | model |
| two_faults | 24 | 24 | 0 | 0 | 2 | 683 | 169 | 49.4 | 39.7 | one of each |
| unknown | 13 | 11 | 2 | 0 | 2 | 714 | 184 | 45.9 | 43.9 | template |
| worker_lost | 9 | 8 | 1 | 0 | 1 | 463 | 89 | 25.2 | 21.1 | model |
| **total** | **176** | **158** | **18** | **9** | **21** | **8175** | **1675** | **468.2** | **430.2** | |

Run 1 made 20 model calls, sending 7761 prompt tokens and getting 1590 reply tokens. A model reply that fails a check
is replaced by the template summary; in each run the model's summary was kept in 6 of the 17 reports. Since
2026-12-29 the check also accepts a component name written with a space (`daily revenue` for `daily_revenue`), so more
summaries may be kept now; the timed runs were not repeated.

**Time limit.** The slowest investigation was 65.3 s for the whole process (`app_code`, run 1, which also loaded the
model, 42.4 s), against a limit of 15 minutes (900 s).

**Without Ollama.** `null_spike`, run with nothing listening at the model address, finished in 5.2 s. The report says
"Summary written by: template" and the trace records "Ollama not reachable".

**Repeatability.** The two runs gave the same verdicts, confidences, causes and proposals. The model worded two
summaries differently (`stalled_load` and the second `two_faults` report), and its reply token counts differed for
five reports.

**Baseline.** The same sixteen incidents, one model call each with no checks: 17273 prompt tokens, 1533 reply tokens
and 704.2 s of process time, which is 1080, 96 and 44.0 s per incident. The slowest took 112.5 s.

## AI coding tools

The code, tests, synthetic incidents and documents in this repository were written by **Claude Code**
(model Claude Sonnet 5.6), working from written instructions given by the team in phases. The team chose the
architecture, the rules and the scope. Where an instruction left something open, the tool made a choice and
recorded it in [SPEC.md](SPEC.md). ChatGPT, Gemini and an automated security reviewer were also asked to review
the code, and Claude Code fixed problems they found. The web page's layout follows a mock-up from Google Stitch, made
from a text description of the screen; no Stitch code is in the repository.

By default the only model used at run time is the local `llama3.1:8b`. It does not decide the verdict or confidence.
