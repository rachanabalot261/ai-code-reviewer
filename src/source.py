"""Cuts a Python file into the pieces that are reviewed one by one."""
from __future__ import annotations
import ast
import io
import tokenize
import warnings
from dataclasses import dataclass

MODULE = "<module>"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class NotReadable(Exception):
    """The file is not valid Python. It must not be reported as clean."""


@dataclass
class FunctionUnit:
    """One function together with the module-level code it depends on (imports, constants).

    The snippet consists of whole lines of the file. Line i of the snippet is line
    `lines[i - 1]` of the file, so no line number has to be calculated.
    """
    name: str            # "get_user", "Repo.find" or "<module>"
    node: ast.AST        # the function in the tree of the whole file; for "<module>" an ast.Module
    module: ast.Module   # the module-level statements without functions and classes
    lines: list[int]
    snippet: str
    source: str = ""     # the whole file

    @property
    def first_line(self) -> int:
        return getattr(self.node, "lineno", 1)

    @property
    def own_lines(self) -> set[int]:
        """The lines of the function with its decorators, but without the code around it."""
        return set(self.lines) if isinstance(self.node, ast.Module) else _lines(self.node)

    def file_line(self, snippet_line: int) -> int:
        """Models sometimes invent line numbers, so the value is limited to the snippet."""
        return self.lines[min(max(snippet_line, 1), len(self.lines)) - 1]


def read_source(path: str) -> str:
    """Text of a Python file, decoded the way Python does it."""
    try:
        with tokenize.open(path) as f:
            return f.read()
    except (SyntaxError, UnicodeDecodeError) as e:
        raise NotReadable(f"cannot be decoded: {e}") from e


def parse(source: str) -> ast.Module:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(source, "<reviewed code>", "exec", dont_inherit=True)  # finds more than ast.parse(), executes nothing
            return ast.parse(source)
    except SyntaxError as e:
        raise NotReadable(f"syntax error in line {e.lineno}: {e.msg}") from e
    except (ValueError, RecursionError, MemoryError) as e:
        raise NotReadable(f"cannot be parsed: {type(e).__name__}: {e}") from e


def without_comments(source: str) -> str:
    """The same code on the same lines."""
    lines = source.split("\n")
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.COMMENT:
                row, column = token.start
                lines[row - 1] = lines[row - 1][:column].rstrip()
    except (tokenize.TokenError, SyntaxError):
        return source
    return "\n".join(lines)


def split_file(source: str) -> list[FunctionUnit]:
    """The code outside of functions, then every function and method. Nested functions stay in the outer one."""
    tree = parse(source)
    text = source.split("\n")
    top = ast.Module([n for n in tree.body if not isinstance(n, (*FUNCTIONS, ast.ClassDef))], [])
    context = _all_lines(top.body)
    outside = list(top.body)       # code that belongs to no function, class attributes included
    outside_lines = set(context)

    def unit(name: str, node: ast.AST, lines: set[int]) -> FunctionUnit:
        ordered = sorted(lines)
        return FunctionUnit(name, node, top, ordered, "\n".join(text[i - 1] for i in ordered), source)

    units = []

    def visit(body: list[ast.stmt], prefix: str, outer: set[int]) -> None:
        for node in body:
            if isinstance(node, FUNCTIONS):
                units.append(unit(prefix + node.name, node, outer | _lines(node)))
            elif isinstance(node, ast.ClassDef):
                header = {node.lineno, *range(_first_line(node), node.body[0].lineno)}
                attributes = [n for n in node.body if not isinstance(n, (*FUNCTIONS, ast.ClassDef))]
                init = [n for n in node.body if getattr(n, "name", "") == "__init__"]
                if attributes:
                    outside.extend(attributes)
                    outside_lines.update(header | _all_lines(attributes))
                # A method often makes no sense without __init__ and the class attributes.
                visit(node.body, f"{prefix}{node.name}.", outer | header | _all_lines(attributes + init))

    visit(tree.body, "", context)
    if outside:
        units.insert(0, unit(MODULE, ast.Module(outside, []), outside_lines))
    return units


def _first_line(node: ast.AST) -> int:
    return min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])


def _lines(node: ast.AST) -> set[int]:
    return set(range(_first_line(node), node.end_lineno + 1))


def _all_lines(nodes: list[ast.stmt]) -> set[int]:
    return set().union(*map(_lines, nodes))
