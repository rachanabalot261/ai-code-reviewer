"""The only place that talks to the model providers.

The clients are created when the first question is asked. Importing the package therefore needs
no key, and the offline mode never gets here.
"""
from __future__ import annotations
import json
import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

OPENAI_MODEL = "gpt-5.4-mini"
GROQ_MODEL   = "llama-3.3-70b-versatile"
ATTEMPTS = 3
CLIENT_OPTIONS = {"timeout": 60, "max_retries": 4}   # both SDKs wait and repeat after a rate limit

# The .env file of the reviewer, never one that comes with the code under review
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class ModelError(Exception):
    """A model gave no usable answer."""


def missing_keys() -> list[str]:
    return [name for name in ("OPENAI_API_KEY", "GROQ_API_KEY") if not os.environ.get(name)]


@lru_cache
def _openai():
    from openai import OpenAI
    return OpenAI(api_key=os.environ["OPENAI_API_KEY"], **CLIENT_OPTIONS)


@lru_cache
def _groq():
    from groq import Groq
    return Groq(api_key=os.environ["GROQ_API_KEY"], **CLIENT_OPTIONS)


def ask_openai(system: str, user: str) -> dict:
    return _ask(_openai, model=OPENAI_MODEL, messages=_messages(system, user))


def ask_groq(system: str, user: str) -> dict:
    return _ask(_groq, model=GROQ_MODEL, messages=_messages(system, user), max_tokens=2048, temperature=0,
                response_format={"type": "json_object"})  # Groq enforces valid JSON


def _messages(system: str, user: str) -> list[dict]:
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def _ask(client, **request) -> dict:
    """The JSON object in the answer of a chat model."""
    for _ in range(ATTEMPTS):
        try:
            response = client().chat.completions.create(**request)
        except Exception as e:
            # Not the full message: for a wrong key it contains a part of the key.
            raise ModelError(f"{type(e).__name__} {getattr(e, 'status_code', '')}".strip()) from e
        try:
            return parse_json(response.choices[0].message.content)
        except ValueError:
            continue
    raise ModelError(f"no valid JSON in {ATTEMPTS} attempts")


def parse_json(text: str | None) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = "\n".join(text.split("\n")[1:-1])
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("the answer is not a JSON object")
    return data
