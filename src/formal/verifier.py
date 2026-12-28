"""Checks claims about pure functions with Z3.

Without a specification: can a division by zero happen, can an assert fail?
With a specification (JSON, from a file or from a model): does the claim hold for all inputs?
"""
from __future__ import annotations
import json

import z3
from pydantic import ValidationError

from src import llm
from src.detector.patterns import masked
from src.formal.compiler import FunctionModel, Unsupported, compile_expression, translate
from src.formal.purity import check_purity
from src.models import Z3PropertyJSON, Z3Result
from src.prompts import Z3_PROPERTY_SYSTEM, Z3_PROPERTY_USER, wrap_untrusted
from src.source import FunctionUnit

TIMEOUT_MS = 10_000
z3.set_param("memory_max_size", 1500)  # MB. A hard formula must not take the whole computer.


def verify(unit: FunctionUnit, specs: list[Z3PropertyJSON] = [], ask_model: bool = False) -> list[Z3Result]:
    """All results for one function. An empty list: Z3 has nothing to say about it."""
    own_specs = [s for s in specs if s.function == unit.name]
    purity = check_purity(unit.node)
    if not purity.is_pure:
        return [_result(unit, s, "UNSUPPORTED", f"the function is not pure: {purity.reasons[0]}") for s in own_specs]
    if own_specs:
        return [r for spec in own_specs for r in _check(unit, spec)]

    try:
        model = translate(unit)
    except Unsupported:
        return []
    results = [_check_obligations(unit, model, [])] if model.obligations else []
    if ask_model:
        try:
            results.append(_check(unit, _spec_from_model(unit))[-1])
        except llm.ModelError as e:
            results.append(Z3Result(function=unit.name, property_name="unknown", status="ERROR",
                                    human_readable=f"the model wrote no specification: {e}"))
    return results


def load_specs(path: str) -> list[Z3PropertyJSON]:
    """One specification or a list of them. Each one names its function."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [Z3PropertyJSON.model_validate(d) for d in (data if isinstance(data, list) else [data])]


def _spec_from_model(unit: FunctionUnit) -> Z3PropertyJSON:
    code = wrap_untrusted(masked(unit.snippet, unit.source))
    answer = llm.ask_openai(Z3_PROPERTY_SYSTEM, Z3_PROPERTY_USER.format(code=code))
    try:
        return Z3PropertyJSON.model_validate(answer | {"function": unit.name})
    except ValidationError as e:
        raise llm.ModelError("the specification has the wrong format") from e


def _check(unit: FunctionUnit, spec: Z3PropertyJSON) -> list[Z3Result]:
    """The claim of one specification, and divisions and asserts under its assumptions."""
    try:
        model = translate(unit, {v.get("name"): v.get("type") for v in spec.variables})
        assumptions = [compile_expression(text, model.parameters) for text in _assumptions(spec, model)]
        claim = _check_claim(unit, model, assumptions, spec)
        return [_check_obligations(unit, model, assumptions), claim] if model.obligations else [claim]
    except Unsupported as e:
        return [_result(unit, spec, "UNSUPPORTED", str(e))]
    except z3.Z3Exception as e:
        return [_result(unit, spec, "ERROR", f"Z3: {e}")]


def _assumptions(spec: Z3PropertyJSON, model: FunctionModel) -> list[str]:
    """The limits of the variables and the constraints, all as Python conditions."""
    conditions = []
    for v in spec.variables:
        if v.get("name") not in model.parameters:
            raise Unsupported(f"the specification names `{v.get('name')}`, which is not a parameter")
        conditions += [f"{v['name']} {operator} {v[key]}" for key, operator in (("min", ">="), ("max", "<="))
                       if type(v.get(key)) is int]
    return conditions + spec.constraints


def _check_claim(unit: FunctionUnit, model: FunctionModel, assumptions: list, spec: Z3PropertyJSON) -> Z3Result:
    """Looks for a call that returns a value for which the claim is false. Calls that raise do not count."""
    solver = _solver(assumptions)
    reachable = False
    for path in model.paths:
        if path.ending == "raise":
            continue
        solver.push()
        solver.add(path.conditions)
        reachable = reachable or solver.check() != z3.unsat
        if path.ending == "return":
            solver.add(z3.Not(compile_expression(spec.assertion, model.parameters | {"result": path.result})))
        answer = solver.check()
        if answer == z3.sat:
            values = _values(solver.model(), model.parameters)
            returned = _python_value(solver.model(), path.result) if path.result is not None else None
            return _result(unit, spec, "COUNTEREXAMPLE",
                           f"`{spec.assertion}` is false for {_text(values)}: the function returns {returned}", values)
        if answer == z3.unknown:
            return _result(unit, spec, "TIMEOUT", f"Z3 found no answer in {TIMEOUT_MS // 1000} seconds")
        solver.pop()
    if not reachable:
        return _result(unit, spec, "VACUOUS", "with these assumptions no call returns a value, so every claim would hold")
    conditions = " and ".join(_assumptions(spec, model))
    return _result(unit, spec, "PROVED", f"`{spec.assertion}` holds for every value that the function returns"
                                         + (f", if {conditions}" if conditions else ""))


def _check_obligations(unit: FunctionUnit, model: FunctionModel, assumptions: list) -> Z3Result:
    name = "no failing division or assert"
    solver = _solver(assumptions)
    for o in model.obligations:
        solver.push()
        solver.add(o.conditions)
        solver.add(z3.Not(o.claim))
        answer = solver.check()
        if answer == z3.sat:
            values = _values(solver.model(), model.parameters)
            return Z3Result(function=unit.name, property_name=name, status="COUNTEREXAMPLE", counterexample=values,
                            human_readable=f"{o.fails}, for example with {_text(values)}")
        if answer == z3.unknown:
            return Z3Result(function=unit.name, property_name=name, status="TIMEOUT",
                            human_readable=f"Z3 found no answer in {TIMEOUT_MS // 1000} seconds: {o.holds}")
        solver.pop()
    checked = "; ".join(dict.fromkeys(o.holds for o in model.obligations))
    return Z3Result(function=unit.name, property_name=name, status="PROVED",
                    human_readable=f"for all allowed inputs: {checked}")


def _solver(assumptions: list) -> z3.Solver:
    solver = z3.Solver()
    solver.set("timeout", TIMEOUT_MS)
    solver.add(assumptions)
    return solver


def _values(model: z3.ModelRef, parameters: dict[str, z3.ExprRef]) -> dict[str, int | bool]:
    return {name: _python_value(model, term) for name, term in parameters.items()}


def _python_value(model: z3.ModelRef, term: z3.ExprRef) -> int | bool:
    value = model.eval(term, model_completion=True)
    return z3.is_true(value) if z3.is_bool(value) else value.as_long()


def _text(values: dict) -> str:
    return ", ".join(f"{name} = {value}" for name, value in values.items()) or "every call"


def _result(unit: FunctionUnit, spec: Z3PropertyJSON, status: str, text: str, values: dict | None = None) -> Z3Result:
    return Z3Result(function=unit.name, property_name=spec.property_name, status=status,
                    counterexample=values, human_readable=text)
