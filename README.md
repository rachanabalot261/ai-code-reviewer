# AI Code Reviewer

[![tests](https://github.com/rachanabalot261/ai-code-reviewer/actions/workflows/tests.yml/badge.svg)](https://github.com/rachanabalot261/ai-code-reviewer/actions/workflows/tests.yml)

A security reviewer for Python that tries to prove its findings: patterns and two language models look for mistakes, a sandbox attacks the function, and the Z3 solver checks claims about it.

![Output of an offline run on samples/demo.py](docs/offline_run.svg)

## What it does

- **Finds nine classes of mistakes** without any model: SQL, command and code injection, path traversal, SSRF, open redirect, unsafe deserialization, XXE, passwords in the code. The patterns follow each input through the syntax tree of the function.
- **Attacks suspicious functions** in a closed Docker container. "Confirmed" means that an effect was seen, for example a file that only the attack can have created.
- **Asks two models** (OpenAI, and Llama on Groq) about the functions that are worth it. If only one of them reports something, a third call gives its opinion.
- **Checks pure integer functions with Z3**, for all inputs and not only for tested ones.
- **Comments on pull requests** as a GitHub Action.

## Run it

Python 3.11 or 3.12. No key is needed for the offline mode.

```bash
git clone https://github.com/rachanabalot261/ai-code-reviewer
cd ai-code-reviewer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m src.main --offline samples/vulnerable/sql_injections.py
```

With Docker, the sandbox takes part. This is the run in the picture:

```bash
docker build -t ai-reviewer-sandbox docker
python -m src.main --offline --spec samples/demo.spec.json samples/demo.py
```

With the models: set `OPENAI_API_KEY` and `GROQ_API_KEY` (or write them into a file `.env`) and leave out `--offline`. The code of the reviewed functions is then sent to OpenAI and Groq. `python -m src.main --help` shows all options.

## How it works

```mermaid
flowchart LR
    F[Python file] --> T[Triage]
    T -- pattern matched --> M[Two models]
    T -- dangerous area --> Q[Short question] --> M
    M -- only one found it --> A[Third call]
    T --> S[Sandbox]
    M --> S
    A --> S
    T --> Z[Z3]
    S --> R[Report]
    Z --> R
```

The offline mode is the same without the three model steps.

| Part | Files |
|---|---|
| One function after the other | `src/pipeline.py`, `src/source.py` |
| Triage, patterns, data flow | `src/detector/` |
| Models, agreement, cache | `src/orchestrator.py`, `src/reviewers/`, `src/llm.py`, `src/prompts.py` |
| Attack inputs and sandbox | `src/adversarial/generator.py`, `src/sandbox_executor.py`, `docker/` |
| Python to Z3 | `src/formal/` |
| Command line, reports, GitHub | `src/main.py`, `src/report.py`, `src/github/` |

**How certain is a finding?** `possible`: one source. `likely`: two sources agree, or the third call says yes. `confirmed`: the sandbox saw the effect. A step can raise a finding but never remove or lower one. So a wrong "no" of a model, or a forged verdict from the sandbox, hides nothing that a pattern has found.

**The reviewed code may be hostile.** For the models it stands between random markers, with numbered lines and visible control characters, and the prompt says that it is data. The sandbox has no network, no privileges, a read-only file system and limits for time, memory, processes and output. Z3 specifications are read as syntax trees and never executed.

## Results

`samples/` contains 46 marked mistakes and 43 correct functions, among them cases that are meant to be hard. `python -m scripts.benchmark` measures the patterns alone and lists every miss:

| class | mistakes | found | false alarms | precision | recall |
|---|--:|--:|--:|--:|--:|
| SQL_INJECTION | 6 | 5 | 0 | 1.00 | 0.83 |
| PATH_TRAVERSAL | 6 | 5 | 2 | 0.71 | 0.83 |
| COMMAND_INJECTION | 6 | 4 | 0 | 1.00 | 0.67 |
| CODE_INJECTION | 3 | 3 | 0 | 1.00 | 1.00 |
| SSRF | 5 | 5 | 0 | 1.00 | 1.00 |
| HARDCODED_SECRET | 6 | 4 | 0 | 1.00 | 0.67 |
| INSECURE_DESERIALIZATION | 5 | 4 | 2 | 0.67 | 0.80 |
| XXE | 4 | 3 | 0 | 1.00 | 0.75 |
| OPEN_REDIRECT | 5 | 4 | 0 | 1.00 | 0.80 |
| total | 46 | 37 | 4 | 0.90 | 0.80 |

- **With the sandbox** (`--sandbox`): 42 of 46 found, 37 confirmed. None of the 4 false alarms was confirmed.
- **On foreign code** (`python -m scripts.benchmark_external`): 20 of the 36 examples of [SecurityEval](https://github.com/s2e-lab/SecurityEval) that belong to these classes. Typical misses: a password that is compared with `==`, a redirect through a `Location` header, tar archives.
- **The models were not measured**, because this needs keys: `python -m scripts.benchmark --models`.

The foreign code gives the more honest number, because the samples were written for this project. They were finished before the patterns. After the first run a mistake in the analysis was repaired, which added one hit. The attack inputs of the sandbox were written with these samples in mind, so its result is optimistic.

## Tests

```bash
pip install -r requirements-dev.txt
pytest                       # the sandbox tests are skipped without Docker
pytest -m "not docker"       # only the fast ones
```

No test needs a key or the internet. The model providers and GitHub are replaced by small fake servers. One test translates 150 random functions to Z3 and compares the result with real Python. The sandbox tests check that the network is closed and that an endless loop, a fork bomb and a flood of output are stopped.

## Use it in another repository

Copy [`.github/workflows/ai-reviewer.yml`](.github/workflows/ai-reviewer.yml). It reviews the functions with changed lines and comments on the pull request. The check fails if a critical finding is likely or confirmed, or if a file could not be reviewed. Without the two keys as secrets it uses the offline mode. Pull requests from forks never get secrets, so they are always reviewed offline, and their findings appear as annotations.

## Limits

- The analysis sees one function at a time. It does not know who calls it, so every parameter counts as hostile. It believes type annotations. In a pull request, a change outside of a function can make it unsafe without being noticed, for example a new entry in a list of allowed hosts.
- "Confirmed" means: with this input, the function does it. Whether an attacker can reach the function is a question for a person. "Not confirmed" does not mean safe. The sandbox tests one class of mistakes in a function, not a single line.
- The sandbox can only run files that need nothing but the standard library, Flask, requests, lxml, defusedxml and PyYAML. Containers share the kernel of the host, so it is not a place for real malware.
- Hidden instructions in the code can still mislead a model. This is why no answer of a model removes a finding. Only passwords that the pattern knows are replaced before the code is sent.
- The third call goes to the same OpenAI model that did one of the two reviews, so it is not a fully independent opinion.
- Z3 handles integers and truth values, without loops and without calls of other functions. Everything else is reported as unsupported.

## How it was made

I wrote the first version in June 2026: the two models with a third call, the first patterns, the sandbox and the Z3 step. In December 2026 I rebuilt most of it with an AI assistant (Claude) as pair programmer: the data flow, the translation to Z3, the isolation of the sandbox, the samples and the tests.

## Licence

[MIT](LICENSE)
