"""Follows input through one function.

For every name the analysis remembers from which inputs its value can come (its origins).
Inputs are the parameters, input(), sys.argv and flask.request.

    def show(name, page):
        page = int(page)            page has no origin any more: a number cannot carry an attack
        path = "/srv/" + name       path comes from `name`
        if name not in NAMES:
            abort(404)              from here on `name` is checked, and `path` with it
        open(path)                  so the pattern for open() finds nothing here

This is an approximation. It looks at one function at a time, believes type annotations, and
knows only common forms of checks (see `checks`). Both kinds of mistakes happen: samples/ has
examples, and scripts/benchmark.py counts them.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass, field, replace
from functools import lru_cache

from src.source import FUNCTIONS, FunctionUnit, NotReadable

# Code can be written to make the analysis endless, for example with 30 nested loops. Real functions
# need some hundred steps, very large ones some thousand. MAX_TEXT is for `x += x` in 40 lines.
MAX_STEPS = 100_000
MAX_TEXT = 200

NOTHING: frozenset[str] = frozenset()
NUMBERS = {"int", "float", "bool"}

# The result of these functions cannot contain an attack text, whatever goes in.
CLEAN_RESULTS = frozenset({"int", "float", "bool", "len", "ord", "hash", "isinstance"})

# These hand their input on without mixing it with anything else.
SAME_VALUE = {"str", "os.fspath", "pathlib.Path", "os.path.abspath", "os.path.expanduser",
              "os.path.normpath", "os.path.realpath", "strip", "lower", "upper", "resolve"}

EXITS = {"sys.exit", "exit", "quit", "os._exit", "os.abort", "flask.abort", "abort"}
FILLING_METHODS = {"append", "extend", "insert", "add", "update", "setdefault"}
OTHER_URL_PARTS = {"scheme", "port", "fragment"}  # a check of these says nothing about the host
CHARACTER_CHECKS = {"isdigit", "isdecimal", "isnumeric", "isalpha", "isalnum", "isidentifier"}


@dataclass(frozen=True)
class Value:
    """What is known about the value of an expression."""
    origins: frozenset[str] = NOTHING  # unchecked inputs that it can contain
    text: str = ""                     # constant text at its start: "https://a.example/" + x
    whole: bool = False                # `text` is the complete value
    raw: bool = False                  # it is an input itself, not something built from one
    based: bool = False                # something fixed stands before the input: "/srv/" + x


@dataclass
class State:
    names: dict[str, Value] = field(default_factory=dict)
    checked: frozenset[str] = NOTHING  # inputs that passed a check on the way to this point
    constants: dict[str, Value] = field(default_factory=dict)  # names of the module, never changed here

    def get(self, name: str) -> Value:
        value = self.names.get(name) or self.constants.get(name) or Value()
        if value.origins.isdisjoint(self.checked):
            return value
        return replace(value, origins=value.origins - self.checked)

    def after_check(self, inputs: frozenset[str]) -> State:
        return State(dict(self.names), self.checked | inputs, self.constants)

    def copy(self) -> State:
        return self.after_check(NOTHING)


@dataclass
class Call:
    """One call in the function, with what is known about its arguments."""
    node: ast.Call
    name: str                      # with resolved imports: "subprocess.run". ".read" after another call
    receiver: Value                # the object before the dot
    positional: list[Value]
    keywords: dict[str, Value]

    @property
    def method(self) -> str:
        return self.name.rsplit(".", 1)[-1]

    def argument(self, index: int, *names: str) -> Value:
        if index < len(self.positional):
            return self.positional[index]
        return next((self.keywords[n] for n in names if n in self.keywords), Value())

    def keyword_node(self, name: str) -> ast.expr | None:
        return next((k.value for k in self.node.keywords if k.arg == name), None)

    def is_true(self, name: str) -> bool:
        """The keyword argument is present and not a constant like False or None."""
        node = self.keyword_node(name)
        return node is not None and not (isinstance(node, ast.Constant) and not node.value)


class Flow:
    """Walks once through a function. Afterwards `calls` contains every call with its arguments.

    cleaners:      functions whose result is harmless for the class that is being looked for
    prefix_checks: path.startswith(...) and path.is_relative_to(...) count as a check
    trust_checks:  False means: ignore all cleaners and checks. This finds the functions in
                   which input would reach a dangerous call if the check were wrong.
    """

    def __init__(self, unit: FunctionUnit, cleaners: frozenset[str] = NOTHING,
                 prefix_checks: bool = False, trust_checks: bool = True):
        self.cleaners = CLEAN_RESULTS | cleaners
        self.prefix_checks = prefix_checks
        self.trust_checks = trust_checks
        self.aliases = _imports(unit.module) | _imports(unit.node)
        self.loop_exits: list[list[State]] = []
        self.steps = 0
        self._calls: dict[int, Call] = {}

        if isinstance(unit.node, ast.Module):
            self.block(unit.node.body, State())
        else:
            self.function(unit.node, State(constants=_constants(unit.module)))

    @property
    def calls(self) -> list[Call]:
        return list(self._calls.values())

    # -- statements -------------------------------------------------------------------------

    def function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, state: State) -> None:
        inner = state.copy()
        a = node.args
        for default in a.defaults + [d for d in a.kw_defaults if d]:
            self.value(default, state)
        for p in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
            is_number = p.annotation is not None and ast.unparse(p.annotation) in NUMBERS
            known = p.arg in ("self", "cls") or is_number
            inner.names[p.arg] = Value() if known else Value(frozenset({p.arg}), raw=True)
        self.block(node.body, inner)

    def block(self, statements: list[ast.stmt], state: State) -> State | None:
        """State after the statements. None: they always leave the block (return, raise, break)."""
        for statement in statements:
            state = self.statement(statement, state)
            if state is None:
                return None
        return state

    def statement(self, node: ast.stmt, state: State) -> State | None:
        if isinstance(node, (ast.Return, ast.Raise)):
            self.children(node, state)
            return None
        if isinstance(node, (ast.Break, ast.Continue)):
            self.loop_exits[-1].append(state)
            return None
        if isinstance(node, ast.If):
            self.value(node.test, state)
            yes, no = self.checks(node.test, state)
            return _merge(self.block(node.body, state.after_check(yes)),
                          self.block(node.orelse, state.after_check(no)))
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            return self.loop(node, state)
        if isinstance(node, (ast.Try, ast.TryStar)):
            return self.attempt(node, state)
        if isinstance(node, ast.Match):
            return self.match(node, state)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.value(item.context_expr, state)
                if item.optional_vars:
                    self.assign(item.optional_vars, value, state)
            return self.block(node.body, state)

        if isinstance(node, ast.Assign):
            value = self.value(node.value, state)
            for target in node.targets:
                self.assign(target, value, state)
        elif isinstance(node, ast.AnnAssign):
            if node.value:
                self.assign(node.target, self.value(node.value, state), state)
        elif isinstance(node, ast.AugAssign):
            self.assign(node.target, _concat([self.value(node.target, state), self.value(node.value, state)]), state)
        elif isinstance(node, FUNCTIONS):
            self.function(node, state)
        elif isinstance(node, ast.ClassDef):
            self.block(node.body, state.copy())
        elif isinstance(node, ast.Expr):
            self.value(node.value, state)
            if isinstance(node.value, ast.Call) and self.full_name(node.value.func) in EXITS:
                return None
        else:
            self.children(node, state)
        return state

    def loop(self, node: ast.For | ast.AsyncFor | ast.While, state: State) -> State | None:
        self.loop_exits.append([])
        after, no = state, NOTHING
        for _ in range(2):  # the second round sees what the first one has assigned
            start = after.copy()
            yes = NOTHING
            if isinstance(node, ast.While):
                self.value(node.test, start)
                yes, no = self.checks(node.test, start)
            else:
                self.assign(node.target, self.value(node.iter, start), start)
            after = _merge(after, self.block(node.body, start.after_check(yes)))
        after = after.after_check(no)  # `while x not in NAMES: x = input()`
        for exit_state in self.loop_exits.pop():
            after = _merge(after, exit_state)
        return self.block(node.orelse, after)

    def attempt(self, node: ast.Try | ast.TryStar, state: State) -> State | None:
        body = self.block(node.body, state.copy())
        broken = _merge(state, body)  # an exception can come at any point of the body
        after = self.block(node.orelse, body) if body else None
        for handler in node.handlers:
            after = _merge(after, self.block(handler.body, broken.copy()))
        last = self.block(node.finalbody, (after or broken).copy())
        return last if after else None

    def match(self, node: ast.Match, state: State) -> State:
        subject = self.value(node.subject, state)
        after = state.copy()
        for case in node.cases:
            inner = state.copy()
            for pattern in ast.walk(case.pattern):
                if getattr(pattern, "name", None):
                    inner.names[pattern.name] = subject
            after = _merge(after, self.block(case.body, inner))
        return after

    def assign(self, target: ast.expr, value: Value, state: State) -> None:
        if isinstance(target, ast.Name):
            state.names[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.assign(element, Value(value.origins, raw=value.raw), state)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, value, state)
        elif isinstance(target, ast.Attribute) and self.full_name(target)[:1] not in ("", "."):
            state.names[self.full_name(target)] = value  # self.path = value
        elif isinstance(target, ast.Subscript) and self.full_name(target.value):
            box = self.full_name(target.value)  # box["key"] = value: the box now contains it too
            state.names[box] = Value(state.get(box).origins | value.origins)

    # -- expressions ------------------------------------------------------------------------

    def value(self, node: ast.expr | None, state: State) -> Value:
        if node is None:
            return Value()
        if isinstance(node, ast.Constant):
            is_text = isinstance(node.value, str)
            return Value(text=node.value if is_text else "", whole=is_text)
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise NotReadable("the code is too complex for the analysis")
        if isinstance(node, ast.Name):
            return state.get(node.id)
        if isinstance(node, ast.Call):
            return self.call(node, state)
        if isinstance(node, ast.Attribute):
            name = self.full_name(node)
            if name == "sys.argv":
                return Value(frozenset({name}), raw=True)
            if name.startswith("flask.request."):  # comes from a stranger, not from the caller
                return Value(frozenset({name}), based=True)
            if name in state.names:
                return state.get(name)
            return self._part_of(self.value(node.value, state))
        if isinstance(node, ast.Subscript):  # TABLE[key] does not come from `key`
            self.value(node.slice, state)
            return self._part_of(self.value(node.value, state))
        if isinstance(node, ast.JoinedStr):
            return _concat([self.value(v, state) for v in node.values])
        if isinstance(node, ast.FormattedValue):
            return replace(self.value(node.value, state), raw=False)
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left, state), self.value(node.right, state)
            if isinstance(node.op, (ast.Add, ast.Div)):  # Path(base) / name
                return _concat([left, right])
            text = left.text.split("%")[0] if isinstance(node.op, ast.Mod) else ""
            return Value(left.origins | right.origins, text)
        if isinstance(node, ast.BoolOp):  # name or "default"
            return _either([self.value(v, state) for v in node.values])
        if isinstance(node, ast.IfExp):
            self.value(node.test, state)
            yes, no = self.checks(node.test, state)
            return _either([self.value(node.body, state.after_check(yes)),
                            self.value(node.orelse, state.after_check(no))])
        if isinstance(node, ast.NamedExpr):
            value = self.value(node.value, state)
            self.assign(node.target, value, state)
            return value
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = state.copy()
            for generator in node.generators:
                self.assign(generator.target, self.value(generator.iter, inner), inner)
                for test in generator.ifs:
                    self.value(test, inner)
                    inner = inner.after_check(self.checks(test, inner)[0])
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return Value(_origins(self.value(p, inner) for p in parts))
        origins = self.children(node, state)
        if isinstance(node, (ast.Compare, ast.Lambda)) or isinstance(getattr(node, "op", None), ast.Not):
            return Value()  # True, False or a function
        return Value(origins)

    @staticmethod
    def _part_of(value: Value) -> Value:
        return Value(value.origins, raw=value.raw, based=value.based)

    def children(self, node: ast.AST, state: State) -> frozenset[str]:
        """Visits all expressions directly below a node and returns the origins of all of them."""
        return _origins([self.value(c, state) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])

    def call(self, node: ast.Call, state: State) -> Value:
        name = self.full_name(node.func)
        is_method = isinstance(node.func, ast.Attribute)
        receiver = self.value(node.func.value, state) if is_method else Value()
        positional = [self.value(a.value if isinstance(a, ast.Starred) else a, state) for a in node.args]
        keywords = {k.arg or "**": self.value(k.value, state) for k in node.keywords}
        call = Call(node, name, receiver, positional, keywords)
        self._record(call)

        arguments = positional + list(keywords.values())
        everything = _origins([receiver, *arguments])
        if name == "input":
            return Value(frozenset({"input()"}), raw=True)
        if self.trust_checks and name in self.cleaners:
            return Value()
        if call.method == "format" and receiver.text:
            return Value(everything, receiver.text.split("{")[0])
        if name == "os.path.join":
            return replace(_concat(positional), text="", whole=False)  # a second absolute path wins
        if call.method in FILLING_METHODS and is_method:
            self.assign(ast.Subscript(node.func.value), Value(_origins(arguments)), state)
        if call.method == "get" and not receiver.origins and not self._is_module(node.func):
            return Value(_origins(arguments[1:]))  # TABLE.get(key, default) does not come from `key`
        parts = [receiver, *arguments]
        same = name in SAME_VALUE or is_method and call.method in SAME_VALUE
        return Value(everything, raw=same and any(p.raw for p in parts), based=any(p.based for p in parts))

    def _record(self, call: Call) -> None:
        """A call in a loop is seen twice. What is known about it adds up."""
        old = self._calls.get(id(call.node))
        if old:
            call.receiver = _either([old.receiver, call.receiver])
            call.positional = [_either(pair) for pair in zip(old.positional, call.positional)]
            call.keywords = {k: _either([old.keywords[k], v]) for k, v in call.keywords.items()}
        self._calls[id(call.node)] = call

    # -- checks -----------------------------------------------------------------------------

    def checks(self, test: ast.expr, state: State) -> tuple[frozenset[str], frozenset[str]]:
        """(inputs that are checked when the test is true, inputs that are checked when it is false)

        `x in NAMES` checks x. `x in BLOCKED: raise` does not, because a list of forbidden
        values is never complete. `len(x) > 10` and `".." in x` say too little about x.
        """
        if not self.trust_checks:
            return NOTHING, NOTHING
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self.checks(test.operand, state)
            return no, yes
        if isinstance(test, ast.BoolOp):
            pairs = [self.checks(v, state) for v in test.values]
            yes, no = [p[0] for p in pairs], [p[1] for p in pairs]
            if isinstance(test.op, ast.And):
                return frozenset().union(*yes), frozenset.intersection(*no)
            return frozenset.intersection(*yes), frozenset().union(*no)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            operator, right = test.ops[0], test.comparators[0]
            if isinstance(operator, ast.Is) and self._is_regex(test.left):  # re.fullmatch(...) is None
                return NOTHING, self.value(test.left, state).origins
            tested = self.value(test.left, state).origins
            if getattr(test.left, "attr", "") in OTHER_URL_PARTS:
                return NOTHING, NOTHING
            if tested and not self.value(right, state).origins and not _is_none(right):
                if isinstance(operator, (ast.In, ast.Eq)):
                    return tested, NOTHING
                if isinstance(operator, (ast.NotIn, ast.NotEq)):
                    return NOTHING, tested
        if isinstance(test, ast.Call):
            name, is_method = self.full_name(test.func), isinstance(test.func, ast.Attribute)
            method = name.rsplit(".", 1)[-1]
            if self._is_regex(test):
                return self.value(test, state).origins, NOTHING
            if name == "isinstance" and len(test.args) == 2 and ast.unparse(test.args[1]) in NUMBERS:
                return self.value(test.args[0], state).origins, NOTHING
            if is_method and (method in CHARACTER_CHECKS
                              or self.prefix_checks and method in ("startswith", "is_relative_to")):
                return self.value(test.func.value, state).origins, NOTHING
        return NOTHING, NOTHING

    def _is_regex(self, node: ast.expr) -> bool:
        if not isinstance(node, ast.Call):
            return False
        name = self.full_name(node.func)
        return name in ("re.match", "re.search") or name.endswith(".fullmatch") or name.endswith(".match")

    # -- names ------------------------------------------------------------------------------

    def full_name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{self.full_name(node.value)}.{node.attr}"
        return ""

    def _is_module(self, node: ast.expr) -> bool:
        while isinstance(node, ast.Attribute):
            node = node.value
        return isinstance(node, ast.Name) and node.id in self.aliases


@lru_cache(maxsize=8)
def _constants(module: ast.Module) -> dict[str, Value]:
    """Names that the module-level code defines. The same for all functions of a file."""
    state = Flow(FunctionUnit("", ast.Module([], []), module, [], "")).block(module.body, State())
    return state.names if state else {}


@lru_cache(maxsize=512)
def _imports(tree: ast.AST) -> dict[str, str]:
    """Local name -> full name: `from pickle import loads as unpack` gives unpack -> pickle.loads"""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                names[a.asname or a.name] = f"{'.' * node.level}{node.module or ''}.{a.name}"
    return names


def _origins(values) -> frozenset[str]:
    return frozenset().union(*(v.origins for v in values))


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _concat(parts: list[Value]) -> Value:
    """A text or path that is put together from several parts."""
    text, whole = "", True
    for part in parts:
        if whole:
            text, whole = text + part.text, part.whole
    if len(text) > MAX_TEXT:
        text, whole = text[:MAX_TEXT], False
    first = parts[0] if parts else Value()
    return Value(_origins(parts), text, whole, based=first.based or not first.origins)


def _either(values: list[Value]) -> Value:
    """A value that is one of the given ones."""
    texts = {(v.text, v.whole) for v in values}
    text, whole = texts.pop() if len(texts) == 1 else ("", False)
    origins = _origins(values)
    raw = bool(origins) and all(v.raw or not v.origins for v in values)
    return Value(origins, text, whole, raw, based=any(v.based and v.origins for v in values))


def _merge(a: State | None, b: State | None) -> State | None:
    """State after two branches come together. An input counts as checked if both branches checked it."""
    if a is None or b is None:
        return a or b
    names = {}
    for name in a.names.keys() | b.names.keys():
        x, y = a.get(name), b.get(name)
        names[name] = x if x is y else _either([x, y])
    return State(names, a.checked & b.checked, a.constants)
