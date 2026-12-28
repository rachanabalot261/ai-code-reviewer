"""Command line: python -m src.main [--offline] FILE_OR_FOLDER ..."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

from rich.console import Console

from src.formal.verifier import load_specs
from src.llm import missing_keys
from src.models import Certainty, Finding, Severity
from src.pipeline import analyze_file
from src.report import print_report

SKIPPED_FOLDERS = {"venv", "node_modules", "site-packages", "__pycache__"}


def python_files(paths: list[str]) -> list[Path]:
    files = []
    for path in map(Path, paths):
        if path.is_dir():
            files += [f for f in sorted(path.rglob("*.py"))
                      if not any(p in SKIPPED_FOLDERS or p.startswith(".") for p in f.relative_to(path).parts)]
        else:
            files.append(path)
    return files


def blocks(finding: Finding, strict: bool = False) -> bool:
    """A critical finding with more than one source or with evidence stops a merge.

    A pattern alone does not, because patterns are sometimes wrong. With `strict` it does.
    """
    return finding.severity == Severity.CRITICAL and (strict or finding.certainty != Certainty.POSSIBLE)


def parse_arguments(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m src.main", description="Security review of Python code")
    parser.add_argument("paths", nargs="+", metavar="PATH", help="Python files or folders")
    parser.add_argument("--offline", action="store_true", help="ask no model: patterns, sandbox and Z3 only")
    parser.add_argument("--no-sandbox", action="store_true", help="do not run the reviewed code in Docker")
    parser.add_argument("--no-z3", action="store_true", help="skip the check of pure functions")
    parser.add_argument("--spec", metavar="FILE", help="JSON file with claims about pure functions")
    parser.add_argument("--strict", action="store_true", help="critical findings of a single source count too")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None, console: Console | None = None) -> int:
    """0: nothing critical. 1: a critical finding, see `blocks`. 2: something could not be reviewed."""
    args = parse_arguments(arguments)
    console = console or Console(highlight=False, width=None if sys.stdout.isatty() else 110)
    offline = args.offline
    if not offline and missing_keys():
        offline = True
        print(f"{' and '.join(missing_keys())} not set: offline mode, no model is asked\n", file=sys.stderr)
    try:
        specs = load_specs(args.spec) if args.spec else []
    except (OSError, ValueError) as e:
        print(f"The specification cannot be used: {e}", file=sys.stderr)
        return 2
    files = python_files(args.paths)
    if not files:
        print("No Python file found", file=sys.stderr)
        return 2

    reports = []
    for path in files:
        reports.append(analyze_file(str(path), offline, not args.no_sandbox, not args.no_z3, specs))
        if not args.json:
            print_report(reports[-1], console)
            console.print()
    if args.json:
        print(json.dumps([r.model_dump(mode="json") for r in reports], indent=2))

    names = {function.name for r in reports for function in r.functions}
    unknown = [s.function or s.property_name for s in specs if s.function not in names]
    if unknown:
        print(f"No such function for this specification: {', '.join(unknown)}", file=sys.stderr)
    if unknown or any(r.error for r in reports):
        return 2
    return int(any(blocks(f, args.strict) for r in reports for f in r.findings))


if __name__ == "__main__":
    sys.exit(main())
