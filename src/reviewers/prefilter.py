"""
Pre-filter: one cheap question before the expensive review by two models.
It is only asked for functions in which the static patterns found nothing.
"""
from __future__ import annotations
from src import llm
from src.prompts import PREFILTER_SYSTEM, PREFILTER_USER, wrap_untrusted


def has_attack_surface(snippet: str) -> bool:
    """
    FAILS OPEN on any error - a function is never skipped because of an API failure.
    Cost of missing a vulnerability >> cost of one unnecessary call.
    """
    try:
        answer = llm.ask_openai(PREFILTER_SYSTEM, PREFILTER_USER.format(code=wrap_untrusted(snippet)))
    except llm.ModelError:
        return True
    return answer.get("has_attack_surface") is not False
