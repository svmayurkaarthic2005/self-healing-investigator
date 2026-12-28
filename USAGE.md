# Usage

## Models and versions

| Item | Value |
|---|---|
| Model | `llama3.1:8b` (8.0B, ID `46e0c10c039e`), quantisation Q4_K_M |
| Model settings | temperature 0, seed 42, at most 200 reply tokens, context 4096, 90 s for both attempts together |
| Ollama | 0.40.26 |
| Python | 3.11.0 |
| duckdb | 2.0.1 |

**Machine:** AMD Ryzen 7 7445HS with Radeon 740M integrated graphics, 15.3 GB RAM, Windows 11 Home
(10.0.26300), running on battery. Ollama reported the model as 100% on the GPU.

**External services: none.** The program's only network call is to Ollama at `localhost`, with proxies off, and
duckdb's external access is turned off during replay. The Ollama desktop app updates itself (0.40.25 to 0.40.26
between 25 and 27 December); that is outside this program.

## Libraries and licences

| Component | Licence |
|---|---|
| Python 3.11 and standard library | PSF License |
| duckdb 2.0.1 | MIT |
| Ollama (optional, run separately) | MIT |
| llama3.1:8b model weights (optional) | Llama 3.1 Community License |

## Totals per incident

The ten original incidents were run with the model on 2026-12-28, twice, one after the other. Token counts are from run 2; run 1
sent 4860 prompt tokens and got 970 reply tokens. The other counts are the same in both runs. Reads, queries and
replays are tool calls (file reads, replay SQL queries, replay runs). "Hashed" is the number of bundle files read once
more to fingerprint them. Seconds are `wall_seconds` from the traces.

| incident | reads | hashed | queries | replays | model calls | prompt tokens | reply tokens | seconds, run 1 | seconds, run 2 | summary used |
|---|---|---|---|---|---|---|---|---|---|---|
| app_code | 8 | 8 | 0 | 0 | 1 | 398 | 68 | 23.2 | 18.8 | template: numbers not in the facts |
| cascade | 14 | 11 | 3 | 3 | 1 | 420 | 112 | 32.2 | 29.0 | template: numbers not in the facts |
| false_alarm | 7 | 7 | 0 | 0 | 2 | 524 | 93 | 24.1 | 28.9 | template: unknown id, twice |
| null_spike | 10 | 9 | 1 | 0 | 2 | 566 | 88 | 28.2 | 28.2 | template: unknown id, then a field missing |
| out_of_memory | 8 | 8 | 0 | 0 | 1 | 394 | 67 | 20.7 | 18.5 | model |
| perm_denied | 8 | 8 | 0 | 0 | 1 | 431 | 82 | 22.6 | 22.5 | template: names neither changed object nor component |
| rate_limit | 8 | 8 | 0 | 0 | 1 | 399 | 88 | 25.2 | 23.3 | template: numbers not in the facts |
| schema_change | 15 | 12 | 6 | 3 | 1 | 527 | 115 | 34.7 | 31.8 | template: names not in the facts |
| sql_bug | 18 | 12 | 3 | 3 | 1 | 483 | 115 | 30.9 | 31.2 | template: names neither changed object nor component |
| unknown | 13 | 11 | 2 | 0 | 2 | 714 | 179 | 50.6 | 48.0 | template: unknown id, twice |
| **total** | **109** | **94** | **15** | **9** | **13** | **4856** | **1007** | **292.4** | **280.2** | |

A model reply that fails a check is replaced by the template summary. That happened for 9 of the 10 incidents.

**Time limit.** The slowest incident was `unknown`: 51.2 s for the whole process, against a limit of 15 minutes
(900 s). The model was already loaded. One earlier run that had to load it spent 33 s doing so, while another
program was also using Ollama.

**Without Ollama.** `null_spike`, run with nothing listening at the model address, finished in 5.0 s. The report says
"Summary written by: template" and the trace records "Ollama not reachable".

**Repeatability.** The two runs gave the same reports apart from timings. The model's reply wording, and so its
token counts, differed for `app_code`, `false_alarm`, `perm_denied`, `sql_bug` and `unknown`; none of that reached a
report. The number of prompt tokens Ollama had cached also differed between the runs, which is the likely reason;
this has not been proved.

The baseline (`--checks off`) was not rerun after the last changes. Its earlier averages on the first four incidents
were 1586 prompt tokens, 118 reply tokens and 61.4 seconds per call, one call per run.

## AI coding tools

The code, tests, synthetic incidents and documents in this repository were written by **Claude Code**
(model Claude Sonnet 5.6), working from written instructions given by the team in phases. The team chose the
architecture, the rules and the scope. Where an instruction left something open, the tool made a choice and
recorded it in [SPEC.md](SPEC.md). ChatGPT, Gemini and an automated security reviewer were also asked to review
the code, and Claude Code fixed problems they found.

At run time the only model used is the local `llama3.1:8b`. It does not decide the verdict or confidence.
