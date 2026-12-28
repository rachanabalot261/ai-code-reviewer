"""What both reviewers have in common: the question, and reading the answer."""
from __future__ import annotations
from typing import Callable

from pydantic import ValidationError

from src.llm import ModelError
from src.models import Finding, ReviewResult
from src.prompts import VULNERABILITY_REVIEW_SYSTEM, VULNERABILITY_REVIEW_USER, wrap_untrusted

# Only these fields come from a model. It must not be able to claim that a finding was proved.
MODEL_FIELDS = ("vuln_type", "severity", "line_start", "line_end", "description",
                "triggering_input", "fix", "confidence")


def review_with(ask: Callable[[str, str], dict], name: str, snippet: str) -> ReviewResult:
    """One review by one model. Never raises: a missing answer is not the same as "no findings"."""
    try:
        answer = ask(VULNERABILITY_REVIEW_SYSTEM, VULNERABILITY_REVIEW_USER.format(code=wrap_untrusted(snippet)))
    except ModelError as e:
        return ReviewResult(has_error=True, error_message=f"{name} did not answer: {e}")
    items = answer.get("findings")
    if not isinstance(items, list):
        return ReviewResult(has_error=True, error_message=f"the answer of {name} has no list of findings")

    findings, broken = [], 0
    for item in items:
        try:
            fields = {k: item[k] for k in MODEL_FIELDS if k in item}
            findings.append(Finding(**fields, found_by=[name]))
        except (ValidationError, TypeError):
            broken += 1  # one bad entry must not cost the others
    return ReviewResult(
        findings=findings,
        summary=str(answer.get("summary", "")),
        has_error=broken > 0,
        error_message=f"{broken} finding(s) of {name} could not be read" if broken else None,
    )
