"""The full pipeline with the real packages of OpenAI and Groq, against a fake server on this computer."""
import json

import pytest

from helpers import FakeServer, finding
from scripts import benchmark
from src.models import Certainty, ExploitProof, ProofStatus, VulnerabilityType
from src.pipeline import analyze_file

CODE = '''\
import requests

API_KEY = "Tr0ub4dor-and-3"


def show(db, name):
    return db.execute("SELECT * FROM users WHERE name = '" + name + "'")


def fetch(address):
    if "internal" in address:
        raise ValueError
    return requests.get(address, headers={"key": API_KEY})


def add(a, b):
    return a + b


def half(total: int, parts: int) -> int:
    return total // parts


def read(path):
    return open(path).read()
'''


class FakeProviders(FakeServer):
    """Answers like both providers, by looking at the question."""

    def __init__(self):
        super().__init__(self.answer)
        self.answers = {
            "is_real": {"is_real": True, "reasoning": "yes"},
            "has_attack_surface": {"has_attack_surface": True},
            "payloads": {"payloads": ["{word}@{evil}"]},
            "Write a specification": {"property_name": "limit", "assertion": "result <= total", "variables": [],
                                      "constraints": ["parts > 0", "total >= 0"]},
            "red team": {"chains": [{"chain": ["F1", "F2"], "links": [], "narrative": "first F1, then F2"},
                                    {"chain": ["F1", "F99"], "links": [], "narrative": "invented"}]},
            "gpt": {"findings": [], "summary": ""},
            "llama": {"findings": [], "summary": ""},
        }

    def answer(self, method, path, body):
        question = body["messages"][0]["content"]
        key = next((k for k in list(self.answers)[:-2] if k in question), "")
        key = key or next(k for k in ("gpt", "llama") if body["model"].startswith(k))
        value = self.answers[key]
        if isinstance(value, int):
            return value, {"error": {"message": "no access for test-key-1234"}}
        return 200, {"id": "1", "object": "chat.completion", "created": 1, "model": body["model"], "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(value)}}]}

    def questions(self) -> str:
        return json.dumps([body for _, body in self.sent("POST")])


@pytest.fixture
def providers(monkeypatch, no_docker):
    server = FakeProviders()
    for name, value in {"OPENAI_API_KEY": "test-key-1234", "GROQ_API_KEY": "test-key-1234",
                        "OPENAI_BASE_URL": f"{server.url}/v1", "GROQ_BASE_URL": server.url}.items():
        monkeypatch.setenv(name, value)
    yield server
    server.close()


@pytest.fixture
def file(tmp_path):
    path = tmp_path / "shop.py"
    path.write_text(CODE)
    return str(path)


def by_function(report):
    return {f.name: f for f in report.functions}


def test_silent_models_do_not_hide_what_the_patterns_found(providers, file):
    show = by_function(analyze_file(file, offline=False))["show"]
    assert [(f.vuln_type.value, f.found_by, f.certainty) for f in show.findings] == [
        ("SQL_INJECTION", ["pattern"], Certainty.POSSIBLE)]


def test_a_model_that_agrees_with_a_pattern_makes_it_likely(providers, file):
    providers.answers["llama"] = {"findings": [finding(line=7)]}
    show = by_function(analyze_file(file, offline=False))["show"]
    assert [(f.found_by, f.certainty) for f in show.findings if f.vuln_type == "SQL_INJECTION"] == [
        (["pattern", "groq"], Certainty.LIKELY)]


def test_functions_without_anything_to_attack_are_not_sent(providers, file):
    report = analyze_file(file, offline=False, run_z3=False)
    assert by_function(report)["add"].routing == "SKIP"
    reviews = [body["messages"][1]["content"] for _, body in providers.sent("POST")
               if "9 classes" in body["messages"][0]["content"]]
    assert reviews and not any("return a + b" in text for text in reviews)


def test_the_short_question_cannot_stop_the_review_of_a_risky_function(providers, file):
    """show() has a pattern hit, so both models see it whatever the short question says. read() has none."""
    providers.answers["has_attack_surface"] = {"has_attack_surface": False}
    analyze_file(file, offline=False, run_z3=False)
    reviewed = [body["messages"][1]["content"] for _, body in providers.sent("POST")
                if "9 classes" in body["messages"][0]["content"]]
    assert sum("def show" in text for text in reviewed) == 2
    assert not any("def read" in text for text in reviewed)


def test_no_password_leaves_the_computer(providers, file, monkeypatch):
    """In all questions together: review, third call, inputs for the sandbox, Z3 and attack chains."""
    providers.answers["gpt"] = {"findings": [finding(line=3)]}
    failed = ExploitProof(status=ProofStatus.NOT_CONFIRMED, detail="no effect")
    monkeypatch.setattr("src.pipeline.run_exploit_proof", lambda s, f, classes, p=None: {c: failed for c in classes})
    analyze_file(file, offline=False)
    questions = providers.questions()
    for part in ("9 classes", "is_real", "payloads", "Write a specification", "red team"):
        assert part in questions             # every kind of question was asked
    assert "Tr0ub4dor" not in questions


def test_a_better_input_of_a_model_is_tried_in_the_sandbox(providers, file, monkeypatch):
    runs = []

    def sandbox(source, function, classes, payloads=None):
        runs.append((function, payloads))
        status = ProofStatus.CONFIRMED if payloads else ProofStatus.NOT_CONFIRMED
        return {c: ExploitProof(status=status) for c in classes}

    monkeypatch.setattr("src.pipeline.run_exploit_proof", sandbox)
    show = by_function(analyze_file(file, offline=False))["show"]
    assert ("show", {VulnerabilityType.SQL_INJECTION: ["{word}@{evil}"]}) in runs
    assert show.findings[0].certainty == Certainty.CONFIRMED


def test_z3_checks_the_specification_of_a_model(providers, file):
    results = by_function(analyze_file(file, offline=False))["half"].z3
    assert [(r.property_name, r.status) for r in results] == [
        ("no failing division or assert", "COUNTEREXAMPLE"), ("limit", "PROVED")]


def test_attack_chains_contain_only_real_findings(providers, file):
    chain, = analyze_file(file, offline=False).attack_chains
    assert [node.id for node in chain.chain] == ["F1", "F2"]


def test_providers_that_refuse_are_reported(providers, file):
    """401 is a wrong key. The static part goes on, the report says that no model has answered."""
    providers.answers["gpt"] = providers.answers["llama"] = 401
    show = by_function(analyze_file(file, offline=False))["show"]
    assert len(show.findings) == 1
    assert show.errors == ["openai did not answer: AuthenticationError 401", "groq did not answer: AuthenticationError 401"]


def test_benchmark_does_not_show_the_expected_answers(providers):
    """`python -m scripts.benchmark --models`, with models that never find anything."""
    expected, found, false_alarms, _ = benchmark.measure(sandbox=False, models=True)
    assert (len(expected), len(found), len(false_alarms)) == (46, 37, 4)     # the same as without models
    questions = providers.questions()
    assert "def get_user" in questions and "expect:" not in questions


def test_offline_mode_asks_nobody(providers, file):
    analyze_file(file, offline=True)
    assert providers.requests == []
