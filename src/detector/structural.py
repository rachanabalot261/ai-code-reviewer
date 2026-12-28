"""Style score: does the code look like the output of a code generator?

This is a guess from three habits (general names, a docstring on a tiny function, complete
annotations). It was never validated and it is not a probability. For this reason it can only
send a function to the reviewers. It never takes one away from them.
"""
from __future__ import annotations
import ast

from src.source import FUNCTIONS

GENERIC: frozenset[str] = frozenset({
    "data", "result", "response", "output", "value", "temp", "tmp",
    "item", "element", "obj", "info", "content", "payload", "params",
    "config", "settings", "options", "args", "kwargs", "context",
})


def score(tree: ast.AST) -> float:
    signals: list[float] = []
    names = [n.id if isinstance(n, ast.Name) else n.arg
             for n in ast.walk(tree) if isinstance(n, (ast.Name, ast.arg))]
    if names:
        signals.append(min(sum(1 for n in names if n in GENERIC) / len(names) * 2, 1.0))

    functions = [n for n in ast.walk(tree) if isinstance(n, FUNCTIONS)]
    for f in functions:
        if len(ast.get_docstring(f) or "") > 20 and len(f.body) <= 5:
            signals.append(0.7)
    if functions:
        annotated = sum(1 for f in functions if f.returns and all(a.annotation for a in f.args.args))
        if annotated / len(functions) > 0.85:
            signals.append(0.65)
    return sum(signals) / len(signals) if signals else 0.0
