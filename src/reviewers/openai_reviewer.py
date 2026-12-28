from __future__ import annotations
from src import llm
from src.models import ReviewResult
from src.reviewers.common import review_with


def review(snippet: str) -> ReviewResult:
    """Review by the OpenAI model."""
    return review_with(llm.ask_openai, "openai", snippet)
