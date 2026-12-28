"""Is a function pure: does its result depend on nothing but its parameters?

This is a list of what is allowed. A list of what is forbidden is never complete, and a wrong
"pure" would be worse here than a wrong "impure".
"""
from __future__ import annotations
import ast
from dataclasses import dataclass, field

PURE_FUNCTIONS: frozenset[str] = frozenset({
    "abs", "min", "max", "sum", "len", "int", "bool", "float", "str", "round", "divmod", "pow",
    "range", "sorted", "reversed", "enumerate", "zip", "any", "all", "isinstance",
    "tuple", "list", "set", "dict", "frozenset", "ord", "chr", "repr",
})
PURE_METHODS: frozenset[str] = frozenset({
    "lower", "upper", "strip", "split", "join", "startswith", "endswith", "replace", "format",
    "count", "index", "find", "isdigit", "isalpha", "items", "keys", "values", "copy", "bit_length",
})
NOT_ALLOWED: dict[type, str] = {
    ast.Global: "changes a global name",
    ast.Nonlocal: "changes a name of the outer function",
    ast.Yield: "is a generator",
    ast.YieldFrom: "is a generator",
    ast.Await: "waits for something outside",
    ast.Import: "imports a module",
    ast.ImportFrom: "imports a module",
    ast.Delete: "deletes something",
    ast.With: "opens a resource",
}


@dataclass
class PurityResult:
    is_pure: bool
    reasons: list[str] = field(default_factory=list)


def check_purity(function: ast.AST) -> PurityResult:
    reasons: list[str] = []
    exceptions = {id(n.exc) for n in ast.walk(function) if isinstance(n, ast.Raise)}  # raise ValueError("...")
    for n in ast.walk(function):
        if id(n) in exceptions:
            continue
        if type(n) in NOT_ALLOWED:
            reasons.append(f"line {n.lineno}: {NOT_ALLOWED[type(n)]}")
        elif isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, ast.Store):
            reasons.append(f"line {n.lineno}: changes an object: {ast.unparse(n)}")
        elif isinstance(n, ast.Call):
            is_method = isinstance(n.func, ast.Attribute)
            name = n.func.attr if is_method else getattr(n.func, "id", "")
            if name not in (PURE_METHODS if is_method else PURE_FUNCTIONS):
                reasons.append(f"line {n.lineno}: calls {ast.unparse(n.func)}()")
    return PurityResult(not reasons, reasons)
