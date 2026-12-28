"""Translation of Python functions to Z3, and the answers of Z3."""
import json
import random

import pytest
import z3

from helpers import FakeModels, unit
from src import llm
from src.formal import verifier
from src.formal.compiler import Unsupported, translate
from src.formal.verifier import load_specs, verify
from src.models import Z3PropertyJSON

CLAMP = "def clamp(x: int, low: int, high: int) -> int:\n    return max(low, min(x, high))"


def check(code: str, assertion: str, *constraints: str, variables=()):
    """The answer to one specification."""
    u = unit(code)
    spec = Z3PropertyJSON(property_name="test", function=u.name, assertion=assertion,
                          constraints=list(constraints), variables=list(variables))
    return verify(u, [spec])[-1]


# -- the four answers ---------------------------------------------------------------------------

def test_proved():
    result = check(CLAMP, "low <= result <= high", "low <= high")
    assert result.status == "PROVED"


def test_counterexample_is_a_real_one():
    result = check(CLAMP, "low <= result <= high")     # forgot to say that low <= high
    assert result.status == "COUNTEREXAMPLE"
    x, low, high = (result.counterexample[n] for n in ("x", "low", "high"))
    assert not low <= max(low, min(x, high)) <= high


def test_contradicting_assumptions_prove_nothing():
    assert check(CLAMP, "result == 77", "x > 5", "x < 3").status == "VACUOUS"


def test_a_function_that_never_returns_under_the_assumptions_proves_nothing():
    code = "def f(x: int) -> int:\n    if x < 10:\n        raise ValueError\n    return x"
    assert check(code, "result == 77", "x < 5").status == "VACUOUS"


def test_hard_question_ends_with_a_timeout(monkeypatch):
    monkeypatch.setattr(verifier, "TIMEOUT_MS", 200)
    cubes = "def f(x: int, y: int, z: int) -> bool:\n    return x*x*x + y*y*y + z*z*z == 42"
    assert check(cubes, "not result").status == "TIMEOUT"


@pytest.mark.parametrize("code, reason", [
    ("def f(x: int) -> int:\n    while x > 0:\n        x -= 1\n    return x", "`while x > 0:` is not supported"),
    ("def f(x: float) -> float:\n    return x", "type float"),
    ("def f(x):\n    return x", "type unknown"),
    ("def f(x: int) -> float:\n    return x / 2", "floats are rounded"),
    ("def f(x: int) -> int:\n    return helper(x)", "not pure: line 2: calls helper"),
    ("def f(x: int, y: int) -> int:\n    return x or y", "returns one of its numbers"),
    ("def f(x: int, y: int) -> int:\n    return abs(x, y)", "the call `abs(x, y)`"),      # TypeError in Python
    ("def f(x: int) -> int:\n    return max(x)", "the call `max(x)`"),
    ("@twice\ndef f(x: int) -> int:\n    return x", "the decorator @twice"),
    ("def min(a, b):\n    return a\n\ndef f(x: int) -> int:\n    return min(x, 0)", "the call `min(x, 0)`"),
])
def test_unsupported_code_is_said_openly(code, reason):
    result = check(code, "result > 0")
    assert result.status == "UNSUPPORTED" and reason in result.human_readable


# -- the specification is data, not code --------------------------------------------------------

@pytest.mark.parametrize("field", ["assertion", "constraint", "variable"])
def test_code_in_a_specification_is_never_executed(tmp_path, field):
    file = tmp_path / "executed"
    attack = f"__import__('pathlib').Path({str(file)!r}).touch() is None"
    result = {
        "assertion": lambda: check(CLAMP, attack),
        "constraint": lambda: check(CLAMP, "result == result", attack),
        "variable": lambda: check(CLAMP, "result == result", variables=[{"name": attack, "type": "int", "min": 0}]),
    }[field]()
    assert result.status == "UNSUPPORTED"
    assert not file.exists()


def test_a_claim_about_an_unknown_name_is_not_a_proof():
    assert check(CLAMP, "result <= hihg").status == "UNSUPPORTED"


def test_c_operators_of_a_model_are_understood():
    assert check(CLAMP, "low <= result && !(result > high)", "low <= high").status == "PROVED"


def test_limits_of_variables_and_types_without_annotation():
    variables = [{"name": "a", "type": "int", "min": 0, "max": 9}, {"name": "b", "type": "bool"}]
    result = check("def f(a, b):\n    return a + 1 if b else a", "0 <= result <= 10", variables=variables)
    assert result.status == "PROVED"


# -- without a specification: divisions and asserts ----------------------------------------------

@pytest.mark.parametrize("code, status", [
    ("def f(a: int, b: int) -> int:\n    return a // b", "COUNTEREXAMPLE"),
    ("def f(a: int, b: int) -> int:\n    return a % (b * b + 1)", "PROVED"),
    ("def f(a: int, b: int) -> int:\n    if b == 0:\n        return 0\n    return a // b", "PROVED"),
    ("def f(a: int, b: int) -> bool:\n    return b != 0 and a // b > 5", "PROVED"),
    ("def f(a: int, b: int) -> bool:\n    return b != 1 and a // b > 5", "COUNTEREXAMPLE"),
    ("def f(a: int, b: int) -> int:\n    return a // b if b else 0", "PROVED"),
    ("def f(a: int) -> int:\n    assert a * a >= 0\n    return a", "PROVED"),
    ("def f(a: int) -> int:\n    assert a > 0\n    return a", "COUNTEREXAMPLE"),
])
def test_failing_divisions_and_asserts(code, status):
    result, = verify(unit(code))
    assert result.status == status
    if status == "COUNTEREXAMPLE":
        names: dict = {}
        exec(code, names)
        with pytest.raises((ZeroDivisionError, AssertionError)):
            names["f"](**result.counterexample)


def test_nothing_to_say():
    assert verify(unit("def f(a: int) -> int:\n    return a + 1")) == []
    assert verify(unit("def f(a: int) -> int:\n    print(a)\n    return a // 0")) == []


# -- the translation means the same as Python ---------------------------------------------------

def random_expression(r: random.Random, depth: int) -> str:
    """Numbers and conditions made of a, b and small constants."""
    if depth == 0:
        return r.choice(["a", "b", str(r.randint(-4, 4)), f"({r.randint(-4, 4)})"])
    x, y, z = (random_expression(r, depth - 1) for _ in range(3))
    return r.choice([
        f"({x} + {y})", f"({x} - {y})", f"({x} * {y})", f"({x} // {y})", f"({x} % {y})", f"-{x}",
        f"abs({x})", f"min({x}, {y})", f"max({x}, {y}, {z})", f"int({x} <= {y})",
        f"({x} if {y} < {z} else {y})", f"({x} if {x} and not {z} else {y})",
        f"({y} if {x} == {y} or {y} > {z} else {x})", f"({x} if {x} < {y} <= {z} else {z})",
    ])


def random_function(r: random.Random) -> str:
    e = [random_expression(r, 2) for _ in range(5)]
    return (f"def f(a: int, b: int) -> int:\n    x = {e[0]}\n    if x > {e[1]}:\n        x += {e[2]}\n"
            f"    elif b:\n        return {e[3]}\n    return x - {e[4]}\n")


def result_of_translation(model, a: int, b: int):
    """Puts numbers into the terms. Exactly one path must fit."""
    def value(term):
        return z3.simplify(z3.substitute(term, (z3.Int("a"), z3.IntVal(a)), (z3.Int("b"), z3.IntVal(b))))

    if any(z3.is_true(value(z3.And(o.conditions))) and z3.is_false(value(o.claim)) for o in model.obligations):
        return "ZeroDivisionError"
    path, = [p for p in model.paths if z3.is_true(value(z3.And(p.conditions)))]
    return value(path.result).as_long()


def test_translation_agrees_with_python_on_random_functions():
    r = random.Random(1)
    failures = 0
    for _ in range(150):
        code = random_function(r)
        names: dict = {}
        exec(code, names)
        model = translate(unit(code))
        for a, b in [(0, 0), (7, -2), (-7, 2), (r.randint(-9, 9), r.randint(-9, 9))]:
            try:
                expected = names["f"](a, b)
            except ZeroDivisionError:
                expected, failures = "ZeroDivisionError", failures + 1
            assert result_of_translation(model, a, b) == expected, f"f({a}, {b}) of\n{code}"
    assert 50 < failures < 550    # both cases were tested


# -- specifications from a file and from a model ------------------------------------------------

def test_file_with_specifications(tmp_path):
    spec = {"property_name": "p", "function": "clamp", "assertion": "result <= high"}
    file = tmp_path / "spec.json"
    file.write_text(json.dumps(spec))
    assert [s.function for s in load_specs(str(file))] == ["clamp"]
    file.write_text(json.dumps([spec, spec]))
    assert len(load_specs(str(file))) == 2


def test_specification_of_a_model(monkeypatch):
    FakeModels(monkeypatch)
    monkeypatch.setattr(llm, "ask_openai", lambda system, user: {
        "property_name": "limits", "variables": [], "constraints": ["low <= high"], "assertion": "result >= low"})
    assert [r.status for r in verify(unit(CLAMP), ask_model=True)] == ["PROVED"]

    monkeypatch.setattr(llm, "ask_openai", lambda system, user: {"claim": "it works"})
    assert [r.status for r in verify(unit(CLAMP), ask_model=True)] == ["ERROR"]


def test_too_many_paths():
    code = "def f(a: int) -> int:\n" + "".join(f"    if a > {i}:\n        a += 1\n" for i in range(12)) + "    return a"
    with pytest.raises(Unsupported, match="more than 200 paths"):
        translate(unit(code))
