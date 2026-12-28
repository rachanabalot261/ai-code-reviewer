"""Files that are written to crash or to block the reviewer. A pull request can contain anything."""
import time

import pytest

from src import pipeline
from src.pipeline import analyze_file


def nested_conditions(depth: int) -> str:
    text = "x"
    for _ in range(depth):
        text = f"(x if {text} == 1 else x)"
    return f"def f(x):\n    return eval({text})\n"


TOO_COMPLEX = "not completely reviewed: NotReadable: the code is too complex for the analysis"
CASES = {
    "nested loops": ("def f(x):\n" + "".join("    " * (i + 1) + f"for a{i} in x:\n" for i in range(18))
                     + "    " * 19 + "eval(a0)\n", TOO_COMPLEX),
    "nested conditions": (nested_conditions(24), TOO_COMPLEX),
    "text that doubles 40 times": ("def f(x):\n    a = 'x'\n" + "    a = a + a\n" * 40 + "    eval(a + x)\n", ""),
    "number that is squared 40 times": ("def f(a: int) -> int:\n    x = 10\n" + "    x = x * x\n" * 40
                                        + "    return a // x\n", ""),
    "break without a loop": ("def f(x):\n    break\n", "syntax error in line 2"),
    "calls without arguments": ("def f(p):\n    if isinstance():\n        p.setFeature()\n    eval()\n    p.execute()\n", ""),
}


@pytest.mark.parametrize("code, error", CASES.values(), ids=CASES)
def test_the_reviewer_survives(tmp_path, code, error):
    file = tmp_path / "a.py"
    file.write_text(code)
    start = time.process_time()
    report = analyze_file(str(file), offline=True, run_sandbox=False)
    assert time.process_time() - start < 30
    assert error in report.error and bool(error) == bool(report.error)


def test_an_error_does_not_lose_what_was_found_before(tmp_path, monkeypatch):
    """Whatever goes wrong after the patterns: their findings stay, and the file does not look clean."""
    def broken(*args, **kwargs):
        raise IndexError("list index out of range")

    monkeypatch.setattr(pipeline.orchestrator, "analyze", broken)
    file = tmp_path / "a.py"
    file.write_text("def f(x):\n    return eval(x)\n")
    report = analyze_file(str(file), offline=False, run_sandbox=False)
    assert report.error == "not completely reviewed: IndexError: list index out of range"
    assert [(f.vuln_type.value, f.code) for f in report.findings] == [("CODE_INJECTION", "return eval(x)")]
