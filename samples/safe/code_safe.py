import ast
import operator

OPERATORS = {"+": operator.add, "-": operator.sub, "*": operator.mul}


def read_value(text: str):
    """A number, text, list or dictionary written as Python text."""
    return ast.literal_eval(text)


def calculate(left: str, sign: str, right: str) -> float:
    """Result of a formula with one sign."""
    return OPERATORS[sign](float(left), float(right))


def double(number: str) -> int:
    """Twice a number."""
    return eval(f"{int(number)} * 2")
