# Usage

## Models and versions

| Item | Version |
|---|---|
| Model | `llama3.1:8b`, quantization Q4_K_M, temperature 0, seed 42 |
| Ollama | 0.40.25 |
| Python | 3.11.0 |
| duckdb | 2.0.1 |

## Libraries and licences

| Component | Licence |
|---|---|
| Python 3.11 and standard library | PSF License |
| duckdb 2.0.1 | MIT |
| Ollama (optional, run separately) | MIT |
| llama3.1:8b model weights (optional) | Llama 3.1 Community License |

## Totals per incident

From the traces of one run of each incident with the model, on an AMD Ryzen 7 7445HS, Radeon 740M graphics,
15 GB RAM, Windows 11. Tool calls are file reads, replay SQL queries and replay runs.

| incident | reads | queries | replays | model calls | prompt tokens | reply tokens | seconds | summary |
|---|---|---|---|---|---|---|---|---|
| sql_bug | 16 | 3 | 3 | 1 | 410 | 181 | 79.3 | model |
| schema_change | 14 | 6 | 3 | 1 | 464 | 105 | 25.8 | model |
| unknown | 9 | 0 | 0 | 2 | 800 | 243 | 53.1 | template |
| false_alarm | 6 | 0 | 0 | 2 | 552 | 284 | 68.9 | template |
| cascade | 13 | 3 | 3 | 1 | 368 | 181 | 40.2 | model |
| **total** | **58** | **12** | **9** | **7** | **2594** | **994** | **267.3** | |

In `unknown` and `false_alarm` both model replies were rejected for naming an unknown id, so the template was used.
Seconds vary a lot between runs on this machine.

The baseline (`--checks off`) was not rerun after the last changes. Its earlier averages on the first four incidents
were 1586 prompt tokens, 118 reply tokens and 61.4 seconds per call, one call per run.

## AI coding tools

The code, tests, synthetic incidents and documents in this repository were written by **Claude Code**
(model Claude Sonnet 5.6), working from written instructions given by the team in phases. The team chose the
architecture, the rules and the scope. Where an instruction left something open, the tool made a choice and
recorded it in [SPEC.md](SPEC.md). ChatGPT, Gemini and an automated security reviewer were also asked to review
the code, and Claude Code fixed problems they found.

At run time the only model used is the local `llama3.1:8b`. It does not decide the verdict or confidence.
