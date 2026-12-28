"""Reading the answers of the models."""
from types import SimpleNamespace

import pytest

from src import llm


class FakeClient:
    """Like the clients of openai and groq. Gives one prepared answer after the other."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **request):
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=answer))])


def use(monkeypatch, *answers) -> FakeClient:
    client = FakeClient(*answers)
    monkeypatch.setattr(llm, "_openai", lambda: client)
    return client


def test_json_with_and_without_a_code_block(monkeypatch):
    use(monkeypatch, '{"a": 1}', '```json\n{"a": 2}\n```')
    assert llm.ask_openai("system", "user") == {"a": 1}
    assert llm.ask_openai("system", "user") == {"a": 2}


def test_invalid_answers_are_asked_again(monkeypatch):
    client = use(monkeypatch, "Sure! Here it is:", "[1, 2]", '{"a": 1}')
    assert llm.ask_openai("system", "user") == {"a": 1}
    assert client.answers == []


def test_gives_up_after_three_invalid_answers(monkeypatch):
    use(monkeypatch, "no", None, "")
    with pytest.raises(llm.ModelError, match="no valid JSON in 3 attempts"):
        llm.ask_openai("system", "user")


def test_error_text_does_not_repeat_the_message_of_the_provider(monkeypatch):
    """For a wrong key, the message of the provider contains a part of the key."""
    use(monkeypatch, RuntimeError("Incorrect API key provided: test-ke***1234"))
    with pytest.raises(llm.ModelError) as error:
        llm.ask_openai("system", "user")
    assert str(error.value) == "RuntimeError"


def test_missing_keys(monkeypatch):
    assert llm.missing_keys() == ["OPENAI_API_KEY", "GROQ_API_KEY"]
    monkeypatch.setenv("OPENAI_API_KEY", "")     # this is what a pull request from a fork gets
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    assert llm.missing_keys() == ["OPENAI_API_KEY"]
