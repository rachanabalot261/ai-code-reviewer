"""Measures the reviewer on the labelled functions in samples/.

    python -m scripts.benchmark              patterns only, takes a second
    python -m scripts.benchmark --sandbox    offline mode with Docker, takes some minutes
    python -m scripts.benchmark --models     everything, needs both keys and costs money

`# expect: CLASS` marks the line of a mistake. Every other line counts as correct. All comments
are removed before the review, so that a model cannot read the expected answer.
"""
from __future__ import annotations
import argparse
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

from src.llm import missing_keys
from src.models import Certainty, VulnerabilityType
from src.orchestrator import LINE_TOLERANCE
from src.pipeline import analyze_file
from src.sandbox_executor import unavailable
from src.source import read_source, without_comments

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
LABEL = re.compile(r"# expect: (\w+)")

Place = tuple[str, str, int]    # class, file, line


def labels(source: str) -> list[tuple[str, int]]:
    return [(label, i) for i, line in enumerate(source.split("\n"), 1) for label in LABEL.findall(line)]


def measure(sandbox: bool, models: bool) -> tuple[list[Place], list[Place], list[Place], list[Place]]:
    """Expected places, those that were found, false alarms, and everything the sandbox confirmed."""
    expected, found, false_alarms, confirmed = [], [], [], []
    tolerance = LINE_TOLERANCE if models else 0    # a model may name the line that builds the query
    for path in sorted(SAMPLES.glob("*/*.py")):
        source, name = read_source(path), f"{path.parent.name}/{path.name}"
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder, "sample.py")
            copy.write_text(without_comments(source), encoding="utf-8")
            report = analyze_file(str(copy), offline=not models, run_sandbox=sandbox, run_z3=False)
        if report.error:
            sys.exit(f"{name}: {report.error}")
        hits = set()
        for f in report.findings:
            matching = [(c, i) for c, i in labels(source)
                        if c == f.vuln_type.value and f.line_start - tolerance <= i <= f.line_end + tolerance]
            hits.update(matching)
            place = (f.vuln_type.value, name, f.line_start)
            if not matching:
                false_alarms.append(place)
            if f.certainty == Certainty.CONFIRMED:
                confirmed.append(place)
        expected += [(c, name, i) for c, i in labels(source)]
        found += [(c, name, i) for c, i in sorted(hits)]
    return expected, found, false_alarms, confirmed


def table(expected: list[Place], found: list[Place], false_alarms: list[Place]) -> str:
    """Precision: how many of the reports are right. Recall: how many of the mistakes are reported."""
    counts = [Counter(c for c, _, _ in places) for places in (expected, found, false_alarms)]
    rows = [(c.value, *(n[c.value] for n in counts)) for c in VulnerabilityType if any(n[c.value] for n in counts)]
    rows.append(("total", len(expected), len(found), len(false_alarms)))
    lines = ["| class | mistakes | found | false alarms | precision | recall |", "|---|--:|--:|--:|--:|--:|"]
    for name, mistakes, right, wrong in rows:
        precision = f"{right / (right + wrong):.2f}" if right + wrong else "-"
        recall = f"{right / mistakes:.2f}" if mistakes else "-"
        lines.append(f"| {name} | {mistakes} | {right} | {wrong} | {precision} | {recall} |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Precision and recall on the labelled samples")
    parser.add_argument("--sandbox", action="store_true", help="attack the functions in Docker too")
    parser.add_argument("--models", action="store_true", help="ask the two models too")
    args = parser.parse_args()
    if args.sandbox and unavailable():
        sys.exit(f"No sandbox: {unavailable()}")
    if args.models and missing_keys():
        sys.exit(f"Not set: {', '.join(missing_keys())}")

    expected, found, false_alarms, confirmed = measure(args.sandbox, args.models)
    print(table(expected, found, false_alarms))
    if args.sandbox:
        wrong = [p for p in confirmed if p in false_alarms]
        print(f"\nConfirmed by the sandbox: {len(confirmed) - len(wrong)} of the {len(expected)} mistakes,"
              f" and {len(wrong)} of the false alarms")
    for heading, places in (("Missed", [p for p in expected if p not in found]), ("False alarms", false_alarms)):
        print(f"\n{heading}:")
        for name, path, line in places:
            code = read_source(SAMPLES / path).split("\n")[line - 1]
            print(f"  samples/{path}:{line}  {name}  {LABEL.sub('', code).strip()}")


if __name__ == "__main__":
    main()
