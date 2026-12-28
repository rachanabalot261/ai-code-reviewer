from __future__ import annotations
import json

from src import llm
from src.models import SEVERITY_ORDER, ChainLink, ChainResult, Finding, Severity, VulnNode
from src.prompts import CHAIN_ANALYZER_SYSTEM, CHAIN_ANALYZER_USER, wrap_untrusted


def _upgrade(sevs: list[Severity]) -> Severity:
    """Two medium findings that work together are high, two with a high one are critical."""
    mx = max(sevs, key=SEVERITY_ORDER.get)
    if len(sevs) >= 2 and mx == Severity.HIGH:
        return Severity.CRITICAL
    if sevs.count(Severity.MEDIUM) >= 2 and mx == Severity.MEDIUM:
        return Severity.HIGH
    return mx


def analyze_chains(findings: list[Finding], source_code: str) -> list[ChainResult]:
    """Asks a model which findings can be combined into one attack.

    The model only chooses among the given findings. Their class, severity and place are taken
    from the findings themselves, not from the answer.
    """
    if len(findings) < 2:
        return []
    nodes = {f"F{i}": VulnNode(id=f"F{i}", vuln_type=f.vuln_type, severity=f.severity,
                               location=f"line {f.line_start}", description=f.description)
             for i, f in enumerate(findings, 1)}
    try:
        answer = llm.ask_openai(CHAIN_ANALYZER_SYSTEM, CHAIN_ANALYZER_USER.format(
            findings_json=wrap_untrusted(json.dumps([n.model_dump(mode="json") for n in nodes.values()], indent=1)),
            code=wrap_untrusted(source_code[:6000])))
        proposals = answer["chains"]
    except (llm.ModelError, KeyError):
        return []

    results: list[ChainResult] = []
    for c in proposals if isinstance(proposals, list) else []:
        try:
            chain = [nodes[i] for i in dict.fromkeys(c["chain"])]
            links = [ChainLink(**link) for link in c.get("links", [])]
            narrative = str(c.get("narrative", ""))
        except (KeyError, TypeError, ValueError):
            continue  # the model invented a finding or a format
        if len(chain) >= 2:
            results.append(ChainResult(chain=chain, links=links, narrative=narrative,
                                       combined_severity=_upgrade([n.severity for n in chain])))
    return results
