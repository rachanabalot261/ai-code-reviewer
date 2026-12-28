"""Translates a small part of Python into Z3 terms.

Nothing is executed. The function and the specification are read as syntax trees, and only what
is listed here is translated. Everything else raises Unsupported, so no result rests on a guess.

    values       int (without limits, as in Python) and bool
    expressions  + - * // %   2 ** 31   abs min max   a < b <= c   and or not   x if c else y
    statements   assignment, if/elif/else, return, raise, assert, pass
    missing      loops, calls of other functions, text, lists, float

Every way through the function becomes a Path: the conditions under which it is taken, and the
value that it returns. A specification is then a claim about all paths.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass, field
from functools import lru_cache

import z3

from src.source import FunctionUnit

MAX_PATHS = 200
MAX_PRODUCTS = 10    # x = x * x in 40 lines is a number with more digits than there is memory
HARMLESS_DECORATORS = {"staticmethod", "classmethod", "cache", "lru_cache", "functools.cache", "functools.lru_cache"}


class Unsupported(Exception):
    """The code or the specification uses something that the compiler does not know."""


@dataclass
class Path:
    conditions: list[z3.BoolRef]
    ending: str                          # "return", "raise" or "none" (returns None)
    result: z3.ExprRef | None = None


@dataclass
class Obligation:
    """Something that must hold whenever the program gets to this place."""
    conditions: list[z3.BoolRef]
    claim: z3.BoolRef
    holds: str                           # "line 3: `count` is not 0"
    fails: str                           # "line 3: division by zero, because `count` is 0"


@dataclass
class FunctionModel:
    parameters: dict[str, z3.ExprRef]
    paths: list[Path] = field(default_factory=list)
    obligations: list[Obligation] = field(default_factory=list)


def translate(unit: FunctionUnit, declared: dict[str, str] | None = None) -> FunctionModel:
    """Model of a function. `declared` gives types for parameters without an annotation."""
    node = unit.node
    if not isinstance(node, ast.FunctionDef):
        raise Unsupported("only normal functions are supported")
    for d in node.decorator_list:
        name = ast.unparse(d.func if isinstance(d, ast.Call) else d)
        if name not in HARMLESS_DECORATORS:
            raise Unsupported(f"the decorator @{name} can change what the function does")
    if node.args.vararg or node.args.kwarg:
        raise Unsupported("*args and **kwargs are not supported")
    products = [n for n in ast.walk(node) if isinstance(getattr(n, "op", None), ast.Mult)
                and not any(isinstance(part, ast.Constant) for part in ast.iter_child_nodes(n))]
    if len(products) > MAX_PRODUCTS:
        raise Unsupported(f"more than {MAX_PRODUCTS} products of variables")

    parameters = {}
    for p in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
        if p.arg in ("self", "cls"):
            continue
        kind = ast.unparse(p.annotation) if p.annotation else (declared or {}).get(p.arg, "")
        if kind not in ("int", "bool"):
            raise Unsupported(f"the parameter `{p.arg}` has the type {kind or 'unknown'}, only int and bool are supported")
        parameters[p.arg] = z3.Int(p.arg) if kind == "int" else z3.Bool(p.arg)

    model = FunctionModel(parameters)
    translator = _Translator(model, set(_assigned_names(unit.source)))
    try:
        translator.run(node.body, _module_numbers(unit) | parameters, [])
    except RecursionError:
        raise Unsupported("the function is too long") from None
    return model


def compile_expression(text: str, names: dict[str, z3.ExprRef]) -> z3.BoolRef:
    """A condition of a specification. If it divides, "the divisor is not 0" becomes a part of it."""
    try:
        node = ast.parse(_normalize_ops(text).strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError) as e:
        raise Unsupported(f"`{text}` is not a Python expression") from e
    translator = _Translator(FunctionModel(names), set())
    truth = translator.truth(node, names, [])
    return z3.And([z3.Implies(z3.And(guard), claim) for guard, claim, _ in translator.partial] + [truth])


def _normalize_ops(expr: str) -> str:
    """LLMs sometimes emit C-style operators (&&, ||, !) instead of Python's and/or/not."""
    return (
        expr.replace("&&", " and ").replace("||", " or ")
        .replace("!=", "<<NEQ>>").replace("!", " not ").replace("<<NEQ>>", "!=")
    )


class _Translator:
    def __init__(self, model: FunctionModel, redefined: set[str]):
        self.model = model
        self.redefined = redefined
        # Divisions in the current expression: (conditions inside the expression, divisor != 0, divisor)
        self.partial: list[tuple[list[z3.BoolRef], z3.BoolRef, str]] = []

    # -- statements: follow every way through the function --------------------------------------

    def run(self, statements: list[ast.stmt], names: dict[str, z3.ExprRef], path: list[z3.BoolRef]) -> None:
        if len(self.model.paths) >= MAX_PATHS:
            raise Unsupported(f"the function has more than {MAX_PATHS} paths")
        if not statements:
            self.model.paths.append(Path(path, "none"))
            return
        node, rest = statements[0], statements[1:]

        if isinstance(node, ast.Return):
            if node.value is None or isinstance(node.value, ast.Constant) and node.value.value is None:
                self.model.paths.append(Path(path, "none"))
                return
            result, path = self.evaluate(self.term, node.value, names, path)
            self.model.paths.append(Path(path, "return", result))
        elif isinstance(node, ast.Raise):
            self.model.paths.append(Path(path, "raise"))
        elif isinstance(node, ast.If):
            test, path = self.evaluate(self.truth, node.test, names, path)
            self.run(node.body + rest, names, path + [test])
            self.run(node.orelse + rest, names, path + [z3.Not(test)])
        elif isinstance(node, ast.Assert):
            test, path = self.evaluate(self.truth, node.test, names, path)
            text = f"line {node.lineno}: `{ast.unparse(node)}`"
            self.model.obligations.append(Obligation(path, test, f"{text} holds", f"{text} fails"))
            self.run(rest, names, path + [test])
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if not isinstance(target, ast.Name) or node.value is None or len(getattr(node, "targets", [0])) > 1:
                raise Unsupported(f"line {node.lineno}: only assignments to one name are supported")
            value = node.value
            if isinstance(node, ast.AugAssign):
                value = ast.copy_location(ast.BinOp(ast.Name(target.id, ast.Load()), node.op, node.value), node)
            result, path = self.evaluate(self.term, value, names, path)
            self.run(rest, names | {target.id: result}, path)
        elif isinstance(node, ast.Pass) or isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            self.run(rest, names, path)
        else:
            raise Unsupported(f"line {node.lineno}: `{ast.unparse(node).splitlines()[0]}` is not supported")

    def evaluate(self, how, node: ast.expr, names: dict, path: list) -> tuple[z3.ExprRef, list[z3.BoolRef]]:
        """Translates one expression. After a division, the path goes on only if the divisor was not 0."""
        self.partial = []
        result = how(node, names, [])
        for guard, claim, divisor in self.partial:
            self.model.obligations.append(Obligation(
                path + guard, claim, f"line {node.lineno}: `{divisor}` is not 0",
                f"line {node.lineno}: division by zero, because `{divisor}` is 0"))
            path = path + [z3.Implies(z3.And(guard), claim)]
        return result, path

    # -- expressions ----------------------------------------------------------------------------
    # `guard` are the conditions under which Python evaluates this part at all: in
    # `n != 0 and total // n > 5` the division happens only if n is not 0.

    def term(self, node: ast.expr, names: dict, guard: list) -> z3.ExprRef:
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return z3.IntVal(node.value)
        if isinstance(node, ast.Constant) and type(node.value) is bool:
            return z3.BoolVal(node.value)
        if isinstance(node, ast.Name):
            if node.id not in names:
                raise Unsupported(f"the name `{node.id}` is not a parameter or a local variable")
            return names[node.id]
        if isinstance(node, ast.BinOp):
            return self.arithmetic(node, names, guard)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            operand = _number(self.term(node.operand, names, guard))
            return -operand if isinstance(node.op, ast.USub) else operand
        if isinstance(node, ast.BoolOp) and not self.is_condition(node, names):
            raise Unsupported(f"`{ast.unparse(node)}` returns one of its numbers")  # `0 or 5` is 5
        if self.is_condition(node, names):
            return self.truth(node, names, guard)
        if isinstance(node, ast.IfExp):
            test = self.truth(node.test, names, guard)
            yes = self.term(node.body, names, guard + [test])
            no = self.term(node.orelse, names, guard + [z3.Not(test)])
            if yes.sort() != no.sort():
                raise Unsupported(f"`{ast.unparse(node)}` mixes numbers and truth values")
            return z3.If(test, yes, no)
        if isinstance(node, ast.Call):
            return self.call(node, names, guard)
        raise Unsupported(f"`{ast.unparse(node)}` is not supported")

    def is_condition(self, node: ast.expr, names: dict) -> bool:
        """The value of the expression is True or False, not a number."""
        if isinstance(node, ast.BoolOp):
            return all(self.is_condition(v, names) for v in node.values)
        if isinstance(node, ast.Name):
            return node.id in names and z3.is_bool(names[node.id])
        return isinstance(node, ast.Compare) or isinstance(getattr(node, "op", None), ast.Not)

    def truth(self, node: ast.expr, names: dict, guard: list) -> z3.BoolRef:
        """The expression as a condition. A number is true if it is not 0."""
        if isinstance(node, ast.BoolOp):
            is_and, parts = isinstance(node.op, ast.And), []
            for value in node.values:  # each part is evaluated only if the ones before did not decide
                before = parts if is_and else [z3.Not(p) for p in parts]
                parts.append(self.truth(value, names, guard + before))
            return z3.And(parts) if is_and else z3.Or(parts)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return z3.Not(self.truth(node.operand, names, guard))
        if isinstance(node, ast.Compare):
            parts, left = [], self.term(node.left, names, guard)
            for operator, right_node in zip(node.ops, node.comparators):  # a < b < c means a < b and b < c
                right = self.term(right_node, names, guard + parts)
                parts.append(_compare(operator, left, right, node))
                left = right
            return z3.And(parts)
        value = self.term(node, names, guard)
        return value if z3.is_bool(value) else value != 0

    def arithmetic(self, node: ast.BinOp, names: dict, guard: list) -> z3.ArithRef:
        if isinstance(node.op, ast.Pow):  # 2 ** 31 is common in specifications, x ** y is not linear
            base, exponent = getattr(node.left, "value", None), getattr(node.right, "value", None)
            if type(base) is int and type(exponent) is int and abs(base) <= 1000 and 0 <= exponent <= 256:
                return z3.IntVal(base ** exponent)
        a = _number(self.term(node.left, names, guard))
        b = _number(self.term(node.right, names, guard))
        if isinstance(node.op, ast.Add):
            return a + b
        if isinstance(node.op, ast.Sub):
            return a - b
        if isinstance(node.op, ast.Mult):
            return a * b
        if isinstance(node.op, (ast.FloorDiv, ast.Mod)):
            if not (isinstance(node.right, ast.Constant) and node.right.value):  # 100 needs no proof
                self.partial.append((guard, b != 0, ast.unparse(node.right)))
            # Python rounds down, Z3 rounds so that the remainder is not negative. For a negative
            # divisor these are different: 7 // -2 is -4 in Python, and 7 div -2 is -3 in Z3.
            quotient = z3.If(b > 0, a / b, -a / -b)
            return quotient if isinstance(node.op, ast.FloorDiv) else a - b * quotient
        if isinstance(node.op, ast.Div):
            raise Unsupported(f"`{ast.unparse(node)}` is a float, and floats are rounded")
        raise Unsupported(f"the operator in `{ast.unparse(node)}` is not supported")

    def call(self, node: ast.Call, names: dict, guard: list) -> z3.ExprRef:
        name = getattr(node.func, "id", "")
        fits = len(node.args) == 1 if name in ("abs", "int", "bool") else name in ("min", "max") and len(node.args) > 1
        if not fits or node.keywords or name in self.redefined:
            raise Unsupported(f"the call `{ast.unparse(node)}` is not supported")
        if name == "bool":
            return self.truth(node.args[0], names, guard)
        values = [_number(self.term(a, names, guard)) for a in node.args]
        result = values[0]
        if name == "abs":
            return z3.If(result >= 0, result, -result)
        for v in values[1:]:
            result = z3.If(v < result if name == "min" else v > result, v, result)
        return result


def _number(value: z3.ExprRef) -> z3.ArithRef:
    return z3.If(value, z3.IntVal(1), z3.IntVal(0)) if z3.is_bool(value) else value  # True + 1 is 2


def _compare(operator: ast.cmpop, a: z3.ExprRef, b: z3.ExprRef, node: ast.Compare) -> z3.BoolRef:
    if a.sort() != b.sort() or not isinstance(operator, (ast.Eq, ast.NotEq)):
        a, b = _number(a), _number(b)
    table = {ast.Eq: lambda: a == b, ast.NotEq: lambda: a != b, ast.Lt: lambda: a < b,
             ast.LtE: lambda: a <= b, ast.Gt: lambda: a > b, ast.GtE: lambda: a >= b}
    if type(operator) not in table:
        raise Unsupported(f"the comparison `{ast.unparse(node)}` is not supported")
    return table[type(operator)]()


@lru_cache(maxsize=8)
def _assigned_names(source: str) -> list[str]:
    """All names that the file defines. One of them could be `min` with another meaning."""
    names = []
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(n.name)
        elif isinstance(n, ast.alias):
            names.append(n.asname or n.name)
        elif isinstance(n, ast.arg):
            names.append(n.arg)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.append(n.id)
    return names


def _module_numbers(unit: FunctionUnit) -> dict[str, z3.ExprRef]:
    """Constants like LIMIT = 100, if the name is assigned only once in the whole file.

    Another file could still change such a value. This is not checked.
    """
    numbers = {}
    for n in unit.module.body:
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Constant):
            name, value = n.targets[0].id, n.value.value
            if type(value) is int and _assigned_names(unit.source).count(name) == 1:
                numbers[name] = z3.IntVal(value)
    return numbers
