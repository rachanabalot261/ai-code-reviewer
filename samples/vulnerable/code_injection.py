def calculate(expression: str):
    """Result of a formula."""
    return eval(expression)  # expect: CODE_INJECTION


def apply_rule(rule: str, price: int) -> int:
    """Price after a rule like: price * 2"""
    names = {"price": price}
    exec("result = " + rule, names)  # expect: CODE_INJECTION
    return names["result"]


# Removing the builtins does not help: every value leads back to all loaded classes.
def calculate_strict(expression: str):
    """Result of a formula without functions."""
    return eval(expression, {"__builtins__": {}}, {})  # expect: CODE_INJECTION
