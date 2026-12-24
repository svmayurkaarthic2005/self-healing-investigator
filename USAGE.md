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

## Tokens and seconds

Averages from the traces of one run per incident (four incidents).
Machine: AMD Ryzen 7 7445HS, Radeon 740M graphics, 15 GB RAM, Windows 11.

| | agent | baseline (`--checks off`) |
|---|---|---|
| model calls | 5 (one retry) | 4 |
| prompt tokens per call | 362 | 1586 |
| reply tokens per call | 126 | 118 |
| seconds per call | 49.0 | 61.4 |
| seconds per run | 61.6 | 61.4 |

Without the model (`--no-model`) each run took under 0.5 seconds.
In these agent runs, three of five model replies were rejected (two for unknown ids, one for numbers that were
not in the facts), so two of four incidents used the template summary.

## AI coding tools

The code, tests, synthetic incidents and documents in this repository were written by **Claude Code**
(model Claude Sonnet 5.6), working from written instructions given by the team in phases. The team chose the
architecture, the rules and the scope. Where an instruction left something open, the tool made a choice and
recorded it in [SPEC.md](SPEC.md). ChatGPT, Gemini and an automated security reviewer were also asked to review
the code, and Claude Code fixed problems they found.

At run time the only model used is the local `llama3.1:8b`. It does not decide the verdict or confidence.
