"""Readable reports: for the terminal, and as Markdown for GitHub.

Names, inputs and descriptions come from the reviewed code or from a model. They are treated as
text that somebody hostile has written.
"""
from __future__ import annotations
import re

from rich.console import Console
from rich.text import Text

from src.models import CWE, Certainty, FileReport, Finding, ProofStatus, Severity
from src.source import MODULE

COLOURS = {Severity.CRITICAL: "bold white on red", Severity.HIGH: "bold red", Severity.MEDIUM: "yellow",
           Severity.LOW: "blue", Severity.INFO: "blue"}
CERTAINTY_COLOURS = {Certainty.CONFIRMED: "bold red", Certainty.LIKELY: "yellow", Certainty.POSSIBLE: "dim"}
Z3_COLOURS = {"PROVED": "bold green", "COUNTEREXAMPLE": "bold red"}
EXPLAIN = {
    Certainty.CONFIRMED: "confirmed: the sandbox saw the effect",
    Certainty.LIKELY: "likely: two sources agree",
    Certainty.POSSIBLE: "possible: one source only",
}


def one_line(text: str, limit: int = 300) -> str:
    """Without line breaks and control characters, which could fake lines or colours of the report."""
    visible = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text.replace("\n", "\\n"))
    return visible if len(visible) <= limit else visible[:limit] + " ..."


def print_report(report: FileReport, console: Console) -> None:
    how = "models, patterns, sandbox and Z3" if report.mode == "full" else "no model was asked"
    console.print(Text.assemble((one_line(report.filepath), "bold"), f"   {report.mode} mode: {how}"))
    if report.error:
        console.print(Text(f" {one_line(report.error)}", "bold red"))
        if not report.functions:
            return
    for function in report.functions:
        if not (function.findings or function.z3 or function.errors):
            continue
        console.print()
        console.print(Text.assemble(" ", (one_line(function.name), "bold cyan"), (f"   line {function.line}", "dim")))
        for f in function.findings:
            console.print(Text.assemble(
                "   ", (f" {f.severity.value} ", COLOURS[f.severity]), " ", (title(f), "bold"),
                f"   line {f.line_start}   ", (f.certainty.value, CERTAINTY_COLOURS[f.certainty])))
            for label, text in [("code", f.code), *details(f)]:
                _row(console, label, text)
        for z in function.z3:
            console.print(Text.assemble("   ", (f"Z3 {z.status}", Z3_COLOURS.get(z.status, "yellow")),
                                        f"   {one_line(z.property_name)}"))
            _row(console, "", z.human_readable)
        for error in function.errors:
            console.print(Text(f"   {one_line(error)}", "yellow"))
    for chain in report.attack_chains:
        console.print(Text(f"\n Attack chain, {chain.combined_severity.value}", "bold"))
        _row(console, "", chain.narrative)
    console.print()
    for note in report.notes:
        console.print(Text(f" {one_line(note)}", "yellow"))
    console.print(Text(f" {summary(report)}", "bold"))


def _row(console: Console, label: str, text: str) -> None:
    margin = " " * 5 + (f"{label:<11}" if label else "")
    for line in Text(one_line(text)).wrap(console, max(console.width - len(margin), 30)):
        console.print(Text.assemble((margin, "dim"), line))
        margin = " " * len(margin)


def title(f: Finding) -> str:
    return f"{f.vuln_type.value} (CWE-{CWE[f.vuln_type]})"


def details(f: Finding) -> list[tuple[str, str]]:
    """Label and text of everything there is to say about a finding."""
    rows = [("", f.description), ("found by", ", ".join(f.found_by))]
    if f.proof and f.proof.confirmed:
        rows += [("input", f.proof.input_used), ("evidence", f.proof.evidence)]
    else:
        if f.triggering_input:
            rows.append(("claimed input", f.triggering_input))
        if f.proof and f.proof.status in (ProofStatus.NOT_CONFIRMED, ProofStatus.NOT_CHECKABLE):
            rows.append(("sandbox", f"{f.proof.status.value.lower().replace('_', ' ')}: {f.proof.detail}"))
    return rows + [("fix", f.fix)] if f.fix else rows


def summary(report: FileReport) -> str:
    functions = [f for f in report.functions if f.name != MODULE]
    counts = {c: sum(1 for f in report.findings if f.certainty == c) for c in Certainty}
    z3 = sum(1 for function in report.functions for z in function.z3 if z.status == "COUNTEREXAMPLE")
    text = (f"{_plural(len(functions), 'function')}, {_plural(len(report.findings), 'finding')}"
            f" ({', '.join(f'{n} {c.value.lower()}' for c, n in counts.items() if n) or 'none'})")
    return text + (f", {_plural(z3, 'counterexample')}" if z3 else "") + f", {report.elapsed:.1f} s"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


# -- Markdown for GitHub ------------------------------------------------------------------------

def plain(text: str) -> str:
    """Text without any effect in Markdown: no links, pictures, HTML, code marks or @mentions."""
    text = one_line(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_{}\[\]()#+!|~])", r"\\\1", text)
    return text.replace("@", "@\u200b").replace("://", ":\u200b//")


def markdown_finding(f: Finding) -> str:
    rows = [f"**{f.severity.value} {title(f)}** in `{f.function}`", "", plain(f.description), ""]
    rows += [f"- {label}: {plain(text)}" for label, text in details(f)[1:]]
    return "\n".join(rows + [f"- certainty: {EXPLAIN[f.certainty]}"])


def markdown_summary(reports: list[FileReport]) -> str:
    findings = [(r.filepath, f) for r in reports for f in r.findings]
    lines = [f"### Security review: {_plural(len(findings), 'finding')} in {_plural(len(reports), 'file')}", ""]
    if any(r.mode == "offline" for r in reports):
        lines += ["Offline mode: only patterns, sandbox and Z3. No model has read the code.", ""]
    if findings:
        lines += ["| Severity | Class | Place | Certainty |", "|---|---|---|---|"]
        lines += [f"| {f.severity.value} | {title(f)} | {plain(path)}:{f.line_start} | {f.certainty.value.lower()} |"
                  for path, f in findings]
        lines.append("")
    for r in reports:
        if r.error:
            lines.append(f"- {plain(r.filepath)}: {plain(r.error)}")
        lines += [f"- {plain(r.filepath)}: {plain(note)}" for note in r.notes]
        for function in r.functions:
            lines += [f"- {plain(r.filepath)}: {plain(e)}" for e in function.errors]
            lines += [f"- {plain(r.filepath)}: Z3 {z.status}, `{function.name}`: {plain(z.human_readable)}"
                      for z in function.z3 if z.status == "COUNTEREXAMPLE"]
        lines += [f"\n**Attack chain ({c.combined_severity.value}):** {plain(c.narrative)}" for c in r.attack_chains]
    return "\n".join(lines)
