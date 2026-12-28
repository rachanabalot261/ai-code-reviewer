"""Review of one function by two models, and how their answers are combined."""
from __future__ import annotations
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from src import llm, prompts
from src.models import SEVERITY_ORDER, Finding, OrchestratorResult, ReviewResult
from src.reviewers import groq_reviewer, openai_reviewer, prefilter
from src.reviewers.adjudicator import adjudicate
from src.source import FunctionUnit

# In the folder of the reviewer. A cache inside the reviewed project could be written by its author.
CACHE_DIR = Path(__file__).resolve().parent.parent / "findings_cache"
CACHE_VERSION = 2

# Two models often name different lines of the same mistake: the one that builds the query
# and the one that executes it.
LINE_TOLERANCE = 3


def _cache_key(snippet: str, ask_first: bool) -> str:
    """The answer depends on the code, but also on the models and on the prompts."""
    parts = [CACHE_VERSION, snippet, ask_first, llm.OPENAI_MODEL, llm.GROQ_MODEL, prompts.fingerprint()]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:32]


def _load_cache(key: str) -> OrchestratorResult | None:
    try:
        return OrchestratorResult.model_validate_json((CACHE_DIR / f"{key}.json").read_text())
    except (OSError, ValueError):
        return None


def _save_cache(key: str, result: OrchestratorResult) -> None:
    CACHE_DIR.mkdir(exist_ok=True)
    (CACHE_DIR / f"{key}.json").write_text(result.model_dump_json())


def is_close(a: Finding, b: Finding) -> bool:
    return (a.vuln_type == b.vuln_type
            and a.line_start - b.line_end <= LINE_TOLERANCE
            and b.line_start - a.line_end <= LINE_TOLERANCE)


def group(findings: list[Finding]) -> list[Finding]:
    """Puts findings together that mean the same mistake. `found_by` then names all who saw it."""
    groups: list[Finding] = []
    for f in sorted(findings, key=lambda f: (f.vuln_type, f.line_start)):
        if groups and is_close(groups[-1], f):
            groups[-1] = _join(groups[-1], f)
        else:
            groups.append(f)
    return groups


def _join(a: Finding, b: Finding) -> Finding:
    """One finding out of two. The text comes from the first one, the severity is the higher one."""
    return a.model_copy(update={
        "line_start": min(a.line_start, b.line_start),
        "line_end": max(a.line_end, b.line_end),
        "severity": max(a.severity, b.severity, key=SEVERITY_ORDER.get),
        "found_by": list(dict.fromkeys(a.found_by + b.found_by)),
        "adjudicated": a.adjudicated if b.adjudicated is None else b.adjudicated,
    })


def analyze(snippet: str, ask_first: bool = False, use_cache: bool = True) -> OrchestratorResult:
    """
    1. Cache: the same code with the same models and prompts is not reviewed twice.
    2. Pre-filter, only with ask_first=True: is there an attack surface at all?
    3. Both models review the function in parallel.
    4. Both found it: agreed.
       One found it: a third call decides between adjudicated and sole. Sole findings are kept too.
    An answer with an error is never cached, otherwise a short outage would make code look clean.
    """
    key = _cache_key(snippet, ask_first)
    if use_cache and (cached := _load_cache(key)):
        return cached

    if ask_first and not prefilter.has_attack_surface(snippet):
        skipped = ReviewResult(summary="Skipped, no attack surface")
        result = OrchestratorResult(openai_raw=skipped, groq_raw=skipped)
        _save_cache(key, result)
        return result

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(openai_reviewer.review, snippet)
        second = executor.submit(groq_reviewer.review, snippet)
        result = OrchestratorResult(openai_raw=first.result(), groq_raw=second.result())

    for finding in group(result.openai_raw.findings + result.groq_raw.findings):
        if len(finding.found_by) > 1:
            result.agreed_findings.append(finding)
            continue
        answer = adjudicate(snippet, finding)
        result.adjudication_errors += answer.errored
        finding.adjudicated = None if answer.errored else answer.is_real
        (result.adjudicated_findings if answer.is_real else result.sole_findings).append(finding)

    if not result.has_error:
        _save_cache(key, result)
    return result


def merge(static: list[Finding], result: OrchestratorResult, unit: FunctionUnit) -> list[Finding]:
    """Adds the findings of the models to those of the patterns.

    A pattern hit always stays, with its own text and at least its own severity. If models saw
    the same mistake, they are added to `found_by`.
    """
    merged = list(static)
    for f in result.findings:
        f = f.model_copy(update={
            "function": unit.name,
            "line_start": unit.file_line(f.line_start),
            "line_end": unit.file_line(max(f.line_start, f.line_end)),
        })
        same = [i for i, s in enumerate(merged) if "pattern" in s.found_by and is_close(s, f)]
        for i in same:
            merged[i] = _join(merged[i], f).model_copy(update={
                "line_start": merged[i].line_start, "line_end": merged[i].line_end})
        if not same:
            merged.append(f)
    return sorted(merged, key=lambda f: f.line_start)
