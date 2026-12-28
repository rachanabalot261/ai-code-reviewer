from __future__ import annotations
from src import llm
from src.models import AdjudicationResult, Finding
from src.prompts import ADJUDICATOR_SYSTEM, ADJUDICATOR_USER, wrap_untrusted


def adjudicate(snippet: str, finding: Finding) -> AdjudicationResult:
    """
    One model reported the finding, the other did not. Is it real?
    The answer only decides how certain the finding is. It is reported in any case.
    """
    claim = f"Description: {finding.description}\nTriggering input: {finding.triggering_input}"
    try:
        answer = llm.ask_openai(ADJUDICATOR_SYSTEM, ADJUDICATOR_USER.format(
            code=wrap_untrusted(snippet),
            vuln_type=finding.vuln_type.value,
            line_start=finding.line_start,
            claim=wrap_untrusted(claim),  # written by a model that has read the untrusted code
        ))
    except llm.ModelError as e:
        return AdjudicationResult(is_real=False, reasoning=f"no answer: {e}", errored=True)
    if not isinstance(answer.get("is_real"), bool):
        return AdjudicationResult(is_real=False, reasoning="no clear answer", errored=True)
    return AdjudicationResult(is_real=answer["is_real"], reasoning=str(answer.get("reasoning", "")))
