"""Triage: decides how much attention a function gets.

FULL    a pattern matched, or the code contains text that talks to a reviewer.
        The models review it without being asked whether it is worth it.
MEDIUM  no pattern matched, but input reaches a dangerous call behind a check, or the function
        touches a database, a shell, files and so on, or it looks generated.
        The sandbox attacks it. A cheap model question decides about the full review.
SKIP    nothing of this. No model sees the function.
"""
from __future__ import annotations
import ast

from src.detector import patterns, structural
from src.models import Triage, VulnerabilityType as V
from src.source import FunctionUnit

STYLE_LIMIT = 0.75

SURFACE_CALLS = {
    "SQL":           {"execute", "executemany", "executescript"},
    "FILESYSTEM":    {"open", "listdir", "remove", "unlink", "rmtree", "read_text", "write_text", "send_file"},
    "SHELL":         {"system", "popen", "Popen", "run", "call", "check_output", "check_call"},
    "CODE":          {"eval", "exec"},
    "NETWORK":       {"urlopen", "get", "post", "put", "request", "create_connection"},
    "SERIALIZATION": {"loads", "load", "Unpickler"},
    "XML":           {"fromstring", "XMLParser", "iterparse", "make_parser"},
    "REDIRECT":      {"redirect", "HttpResponseRedirect", "RedirectResponse"},
}

# What the sandbox tries for each area. FILESYSTEM is missing on purpose: a function that opens
# the path of its caller would always "fail". Paths are tried when a base folder stands in front.
ATTACKS = {
    "SQL": V.SQL_INJECTION, "SHELL": V.COMMAND_INJECTION, "CODE": V.CODE_INJECTION, "NETWORK": V.SSRF,
    "SERIALIZATION": V.INSECURE_DESERIALIZATION, "XML": V.XXE, "REDIRECT": V.OPEN_REDIRECT,
}


def surfaces(node: ast.AST) -> dict[str, int]:
    """Which dangerous areas a function touches, judged by the names of its calls, and in which line."""
    found: dict[str, int] = {}
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            called = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            for name, calls in SURFACE_CALLS.items():
                if called in calls:
                    found.setdefault(name, n.lineno)
    return found


def detect_and_route(unit: FunctionUnit) -> Triage:
    findings = patterns.find(unit)
    touched = surfaces(unit.node)
    style = structural.score(unit.node)

    candidates = {ATTACKS[name]: line for name, line in touched.items() if name in ATTACKS}
    for behind_check in patterns.find(unit, trust_checks=False):
        candidates[behind_check.vuln_type] = behind_check.line_start
    for f in findings:
        candidates.pop(f.vuln_type, None)

    if findings or patterns.reviewer_messages(unit.snippet):
        routing = "FULL"
    elif candidates or touched or style >= STYLE_LIMIT:
        routing = "MEDIUM"
    else:
        routing = "SKIP"
    return Triage(routing=routing, findings=findings, candidates=candidates,
                  surfaces=list(touched), style_score=round(style, 3))
