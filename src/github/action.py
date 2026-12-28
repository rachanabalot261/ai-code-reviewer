"""Entry point of the GitHub Action:  python -m src.github.action FOLDER

FOLDER is a checkout of the pull request. Its files are only read, never imported. The one place
where its code runs is the sandbox.
"""
from __future__ import annotations
import json
import os
import sys
from pathlib import Path

from github import GithubException

from src.github import commenter
from src.llm import missing_keys
from src.main import blocks
from src.models import FileReport, Finding
from src.pipeline import analyze_file
from src.report import markdown_summary, one_line, title

MAX_BYTES = 1_000_000


def main(folder: str) -> int:
    """0: nothing critical. 1: a critical finding. 2: a file could not be reviewed."""
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    head_sha = event["pull_request"]["head"]["sha"]   # GITHUB_SHA is a merge commit, it can't have comments
    pull = commenter.open_pull_request(os.environ["GITHUB_REPOSITORY"], event["pull_request"]["number"])
    if pull.head.sha != head_sha:
        print("There is a newer commit in this pull request. Its own run will review it.")
        return 0

    offline = bool(missing_keys())
    if offline:
        print(f"{' and '.join(missing_keys())} not set, this is normal for pull requests from forks: offline mode")
    changes = commenter.changed_files(pull)
    reports = [_review(Path(folder).resolve(), path, change.touched, offline) for path, change in changes.items()]
    if not reports:
        print("No Python file has changed.")
        return 0

    if summary_file := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(markdown_summary(reports) + "\n")
    try:
        commenter.post(pull, head_sha, reports, changes)
    except GithubException as e:
        # In a pull request from a fork the token can only read. The findings must not get lost.
        print(f"No comments possible (HTTP {e.status}), the findings are shown as annotations.")
        for report in reports:
            for finding in report.findings:
                print(annotation(report.filepath, finding))

    findings = [f for r in reports for f in r.findings]
    print(f"{len(findings)} finding(s) in {len(reports)} file(s). Details are in the summary of this run.")
    if any(blocks(f) for f in findings):
        return 1
    return 2 if any(r.error for r in reports) else 0


def _review(folder: Path, path: str, touched: set[int] | None, offline: bool) -> FileReport:
    """Reviews the changed functions of one file."""
    file = (folder / path).resolve()
    problem = ""
    if file != folder / path or not file.is_file():
        problem = "it is a link or missing"    # a link could lead to a file of the build machine
    elif file.stat().st_size > MAX_BYTES:
        problem = f"it has more than {MAX_BYTES} bytes"
    if problem:
        return FileReport(filepath=path, mode="offline" if offline else "full", error=f"not reviewed: {problem}")

    if b"\r" in file.read_bytes().replace(b"\r\n", b""):
        touched = None   # Python ends a line at a single \r and Git does not: the line numbers would differ
    report = analyze_file(str(file), offline, only_lines=touched)
    report.filepath = path
    return report


def annotation(path: str, f: Finding) -> str:
    """A message at a line of the diff. The text must not be able to start a command of its own."""
    def escape(text: str) -> str:
        return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    def escape_field(text: str) -> str:
        return escape(text).replace(":", "%3A").replace(",", "%2C")

    kind = "error" if blocks(f) else "warning"
    place = f"file={escape_field(path)},line={f.line_start},title={escape_field(title(f))}"
    return f"::{kind} {place}::{escape(one_line(f.description))} ({f.certainty.value.lower()})"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
