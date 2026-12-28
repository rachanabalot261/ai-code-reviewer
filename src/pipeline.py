"""Reviews one file: triage, models, sandbox and Z3."""
from __future__ import annotations
import time
from collections import Counter

from src import orchestrator
from src.adversarial.generator import PAYLOADS, model_payloads
from src.chainer.analyzer import analyze_chains
from src.detector.patterns import by_type, masked, reviewer_messages
from src.detector.scorer import detect_and_route
from src.formal.verifier import verify
from src.models import FileReport, Finding, FunctionReport, ProofStatus, Triage, Z3PropertyJSON
from src.sandbox_executor import run_exploit_proof
from src.source import MODULE, FunctionUnit, NotReadable, read_source, split_file, without_comments


def analyze_file(path: str, offline: bool, run_sandbox: bool = True, run_z3: bool = True,
                 specs: list[Z3PropertyJSON] = [], only_lines: set[int] | None = None) -> FileReport:
    """Reviews all functions of a file, or only those that contain one of the given lines."""
    start = time.time()
    report = FileReport(filepath=str(path), mode="offline" if offline else "full")
    try:
        source = read_source(path)
        units = split_file(source)
    except (NotReadable, OSError) as e:
        report.error = f"not reviewed: {e}"  # must not look like a clean file
        return report
    try:
        for unit in units:
            if only_lines is None or only_lines & unit.own_lines:
                triage = detect_and_route(unit)
                function = FunctionReport(name=unit.name, line=unit.first_line, routing=triage.routing,
                                          findings=triage.findings)
                report.functions.append(function)  # before all other steps, so that none of them can lose it
                _review(function, unit, triage, offline, run_sandbox, run_z3, specs)
        if not offline:
            report.attack_chains = analyze_chains(report.findings, masked(source, source))
    except Exception as e:
        # Too complex, or a mistake in the reviewer. The other files must still be reviewed.
        report.error = f"not completely reviewed: {type(e).__name__}: {e}"

    text = masked(without_comments(source), source).split("\n")
    for f in report.findings:
        f.code = text[f.line_start - 1].strip()
    for reason, n in Counter(f.not_tried for f in report.functions if f.not_tried).items():
        report.notes.append(f"Sandbox: {n} function(s) not tried: {reason}")
    if lines := reviewer_messages(source):
        places = ", ".join(map(str, lines[:10]))
        report.notes.append(f"Text that seems to talk to an AI reviewer in line {places}. Read it yourself.")
    report.elapsed = round(time.time() - start, 1)
    return report


def _review(report: FunctionReport, unit: FunctionUnit, triage: Triage, offline: bool, run_sandbox: bool,
            run_z3: bool, specs: list[Z3PropertyJSON]) -> None:
    """All steps after the triage. Each one writes its results into the report."""
    if not offline and triage.routing != "SKIP":
        result = orchestrator.analyze(masked(unit.snippet, unit.source), ask_first=triage.routing == "MEDIUM")
        report.findings = orchestrator.merge(triage.findings, result, unit)
        report.errors = [r.error_message for r in (result.openai_raw, result.groq_raw) if r.error_message]
        if result.adjudication_errors:
            report.errors.append(f"no third opinion for {result.adjudication_errors} finding(s)")
    if unit.name != MODULE:
        if run_sandbox:
            _attack(report, unit, triage, offline)
        if run_z3:
            report.z3 = verify(unit, specs, ask_model=not offline)


def _attack(report: FunctionReport, unit: FunctionUnit, triage: Triage, offline: bool) -> None:
    """Tries the function in the sandbox. This can add evidence and findings, never remove any."""
    found = list(dict.fromkeys(f.vuln_type for f in report.findings))
    classes = found + [v for v in triage.candidates if v not in found]
    if not classes:
        return
    proofs = run_exploit_proof(unit.source, unit.name, classes)
    if not offline:
        for vuln_type in found:  # the fixed inputs did not help, a model may know a better one
            if proofs[vuln_type].status == ProofStatus.NOT_CONFIRMED:
                if payloads := model_payloads(unit, vuln_type):
                    proofs |= run_exploit_proof(unit.source, unit.name, [vuln_type], {vuln_type: payloads})

    report.not_tried = next((p.detail for v, p in proofs.items() if v in PAYLOADS
                             and p.status in (ProofStatus.SKIPPED, ProofStatus.NOT_CHECKABLE)), "")
    for f in report.findings:
        f.proof = proofs[f.vuln_type]
    for vuln_type, proof in proofs.items():
        if proof.confirmed and vuln_type not in found:
            pattern, line = by_type(vuln_type), triage.candidates[vuln_type]
            report.findings.append(Finding(
                vuln_type=vuln_type, severity=pattern.severity, line_start=line, line_end=line,
                description="No pattern matched here, but an attack worked in the sandbox.",
                fix=pattern.fix, function=unit.name, found_by=["sandbox"], proof=proof))
