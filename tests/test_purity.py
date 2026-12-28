"""Only pure functions are translated to Z3."""
import ast
import re

import pytest

from src.formal.purity import check_purity


def purity(code: str):
    return check_purity(ast.parse(code).body[0])


@pytest.mark.parametrize("code", [
    "def f(a, b):\n    return max(a, b) + abs(a)",
    "def f(a):\n    x = a * 2\n    x += 1\n    return x if x > 3 else 0",
    "def f(a):\n    if a < 0:\n        raise ValueError(f'bad value {a}')\n    return a",
    "def f(name):\n    return name.strip().lower()",
])
def test_pure(code):
    assert purity(code).is_pure


@pytest.mark.parametrize("code, reason", [
    ("def f(a):\n    global total\n    total = a", "changes a global name"),
    ("def f(a):\n    print(a)", r"calls print\(\)"),
    ("def f(a):\n    return a + random.randint(1, 6)", r"calls random.randint\(\)"),
    ("def f(a):\n    return a + helper(a)", r"calls helper\(\)"),
    ("def f(a):\n    a.count = 1", "changes an object: a.count"),
    ("def f(a):\n    a[0] = 1", r"changes an object: a\[0\]"),
    ("def f(a):\n    a.append(1)", r"calls a.append\(\)"),
    ("def f(a):\n    yield a", "is a generator"),
    ("def f(a):\n    import os\n    return a", "imports a module"),
    ("def f(a):\n    with a:\n        return 1", "opens a resource"),
    ("async def f(a):\n    return await a", "waits for something outside"),
])
def test_not_pure(code, reason):
    result = purity(code)
    assert not result.is_pure
    assert re.search(reason, result.reasons[0])
