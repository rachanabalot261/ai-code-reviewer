"""How the answers of the two models are combined. The models are fakes."""
import pytest

from helpers import FakeModels, finding, unit
from src import llm, orchestrator, prompts
from src.detector.patterns import find
from src.models import Certainty, Severity
from src.orchestrator import analyze, merge

CODE = "def f(db, name):\n    q = 'SELECT ' + name\n    return db.execute(q)"


# -- agreement ----------------------------------------------------------------------------------

def test_same_finding_from_both_models_is_agreed(monkeypatch):
    models = FakeModels(monkeypatch, openai=[finding(line=3)], groq=[finding(line=3)])
    result = analyze(CODE)
    assert [f.found_by for f in result.agreed_findings] == [["openai", "groq"]]
    assert models.asked["adjudicator"] == 0


def test_lines_next_to_each_other_mean_the_same_mistake(monkeypatch):
    """One model names the line that builds the query, the other one the line that runs it."""
    models = FakeModels(monkeypatch, openai=[finding(line=2, severity="HIGH")],
                        groq=[finding(line=3, severity="CRITICAL")])
    f, = analyze(CODE).agreed_findings
    assert (f.line_start, f.line_end, f.severity) == (2, 3, Severity.CRITICAL)
    assert models.asked["adjudicator"] == 0


def test_far_away_lines_and_other_classes_are_different_mistakes(monkeypatch):
    models = FakeModels(monkeypatch, openai=[finding(line=2)], groq=[finding(line=20), finding("SSRF", line=2)])
    result = analyze(CODE)
    assert result.agreed_findings == [] and len(result.adjudicated_findings) == 3
    assert models.asked["adjudicator"] == 3


# -- adjudication -------------------------------------------------------------------------------

@pytest.mark.parametrize("who", ["openai", "groq"])
def test_yes_of_the_third_call_makes_a_finding_likely(monkeypatch, who):
    FakeModels(monkeypatch, **{who: [finding()]}, is_real=True)
    f, = analyze(CODE).adjudicated_findings
    assert f.found_by == [who] and f.certainty == Certainty.LIKELY


@pytest.mark.parametrize("who", ["openai", "groq"])
def test_no_of_the_third_call_removes_nothing(monkeypatch, who):
    """It does not matter which of the two models has found it."""
    FakeModels(monkeypatch, **{who: [finding()]}, is_real=False)
    f, = analyze(CODE).sole_findings
    assert f.found_by == [who] and f.certainty == Certainty.POSSIBLE


@pytest.mark.parametrize("is_real", [llm.ModelError("timeout"), "maybe"])
def test_without_a_third_opinion_the_finding_stays(monkeypatch, is_real):
    FakeModels(monkeypatch, openai=[finding()], is_real=is_real)
    result = analyze(CODE)
    assert len(result.sole_findings) == 1 and result.adjudication_errors == 1


# -- answers that are wrong ---------------------------------------------------------------------

def test_one_unreadable_entry_does_not_cost_the_others(monkeypatch):
    answer = [finding(line=3), finding("NOT_A_CLASS"), {"vuln_type": "SSRF"}, "text", finding(line=30)]
    FakeModels(monkeypatch, openai=answer)
    result = analyze(CODE).openai_raw
    assert [f.line_start for f in result.findings] == [3, 30]
    assert result.error_message == "3 finding(s) of openai could not be read"


def test_a_model_cannot_claim_a_proof_or_a_second_source(monkeypatch):
    lie = finding(found_by=["openai", "groq", "sandbox"], adjudicated=True,
                  proof={"status": "CONFIRMED", "evidence": "trust me"})
    FakeModels(monkeypatch, groq=[lie], is_real=False)
    f, = analyze(CODE).findings
    assert f.found_by == ["groq"] and f.proof is None and f.certainty == Certainty.POSSIBLE


# -- pre-filter ---------------------------------------------------------------------------------

def test_prefilter_is_only_asked_when_the_patterns_found_nothing(monkeypatch):
    models = FakeModels(monkeypatch, openai=[finding()], groq=[finding()], surface=False)
    assert len(analyze(CODE, ask_first=False).findings) == 1
    assert models.asked["prefilter"] == 0
    assert analyze(CODE, ask_first=True).findings == []
    assert models.asked == {"openai": 1, "groq": 1, "prefilter": 1}


def test_an_error_of_the_prefilter_skips_nothing(monkeypatch):
    FakeModels(monkeypatch, openai=[finding()], groq=[finding()], surface=llm.ModelError("timeout"))
    assert len(analyze(CODE, ask_first=True).findings) == 1


# -- cache --------------------------------------------------------------------------------------

def test_the_same_code_is_not_reviewed_twice(monkeypatch):
    models = FakeModels(monkeypatch, openai=[finding()], groq=[finding()])
    assert analyze(CODE) == analyze(CODE)
    assert models.asked["openai"] == 1


@pytest.mark.parametrize("change", [
    lambda m: m.setattr(llm, "OPENAI_MODEL", "another-model"),
    lambda m: m.setattr(llm, "GROQ_MODEL", "another-model"),
    lambda m: m.setattr(prompts, "VULNERABILITY_REVIEW_SYSTEM", "another prompt"),
], ids=["openai model", "groq model", "prompt"])
def test_another_model_or_prompt_means_a_new_review(monkeypatch, change):
    models = FakeModels(monkeypatch)
    analyze(CODE)
    change(monkeypatch)
    analyze(CODE)
    assert models.asked["openai"] == 2


def test_an_answer_with_an_error_is_not_cached(monkeypatch):
    """Otherwise a short outage would make the code look clean for ever."""
    FakeModels(monkeypatch, openai=llm.ModelError("timeout"), groq=[])
    result = analyze(CODE)
    assert result.has_error and result.findings == []
    FakeModels(monkeypatch, openai=[finding()], groq=[finding()])
    assert len(analyze(CODE).agreed_findings) == 1


def test_a_damaged_cache_file_is_ignored(monkeypatch):
    models = FakeModels(monkeypatch, openai=[finding()], groq=[finding()])
    analyze(CODE)
    file, = orchestrator.CACHE_DIR.iterdir()
    file.write_text('{"agreed_findings": "oops"')
    assert len(analyze(CODE).findings) == 1 and models.asked["openai"] == 2


# -- models and patterns together ---------------------------------------------------------------

FILE = "import os\n\n\n\n" + CODE + "\n"      # the function starts in line 5 of the file


def test_models_cannot_remove_or_lower_a_pattern_finding(monkeypatch):
    u = unit(FILE, "f")
    static = find(u)
    FakeModels(monkeypatch, openai=[], groq=[])
    assert merge(static, analyze(u.snippet), u) == static

    FakeModels(monkeypatch, openai=[finding(line=4, severity="LOW")], groq=[], is_real=False)
    f, = merge(static, analyze(u.snippet, use_cache=False), u)
    assert f.severity == Severity.CRITICAL and f.description == static[0].description
    assert f.found_by == ["pattern", "openai"] and f.line_start == 7


def test_lines_of_a_model_become_lines_of_the_file(monkeypatch):
    u = unit(FILE, "f")
    last = len(u.snippet.split("\n"))
    FakeModels(monkeypatch, openai=[finding("SSRF", line=last)], groq=[])
    added = [f for f in merge(find(u), analyze(u.snippet), u) if f.vuln_type == "SSRF"]
    assert [(f.line_start, f.function) for f in added] == [(7, "f")]
