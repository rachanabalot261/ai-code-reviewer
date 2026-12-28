"""Reads a pull request and writes comments into it."""
from __future__ import annotations
import hashlib
import os
import re
from dataclasses import dataclass

from github import Auth, Github
from github.PullRequest import PullRequest

from src.models import FileReport, Finding
from src.report import markdown_finding, markdown_summary

MAX_COMMENTS = 20            # the rest is in the summary
MAX_LENGTH = 60_000          # GitHub allows 65536 characters in one comment
SUMMARY = "<!-- ai-code-reviewer summary -->"
KEY = re.compile(r"<!-- ai-code-reviewer ([0-9a-f]{16}) -->")


@dataclass
class Change:
    """Line numbers of one changed file."""
    touched: set[int] | None      # added lines, and the lines next to a removed one. None: the whole file
    visible: set[int]             # all lines of the diff. Only these can have a comment.


def open_pull_request(repository: str, number: int) -> PullRequest:
    client = Github(auth=Auth.Token(os.environ["GITHUB_TOKEN"]), per_page=100,
                    base_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    return client.get_repo(repository, lazy=True).get_pull(number)


def changed_files(pull: PullRequest) -> dict[str, Change]:
    return {f.filename: _parse(f.patch) for f in pull.get_files()
            if f.filename.endswith(".py") and f.status != "removed"}


def _parse(patch: str | None) -> Change:
    if not patch:  # the file is very large, or a line in .gitattributes hides the diff
        return Change(None, set())
    touched, visible, line = set(), set(), 0
    for row in patch.split("\n"):
        if header := re.match(r"@@ -\S+ \+(\d+)", row):
            line = int(header[1])
        elif row.startswith("-"):
            touched |= {line - 1, line}   # a removed check is a change too
        elif not row.startswith("\\"):    # "\ No newline at end of file"
            visible.add(line)
            if row.startswith("+"):
                touched.add(line)
            line += 1
    return Change(touched, visible)


def post(pull: PullRequest, head_sha: str, reports: list[FileReport], changes: dict[str, Change]) -> None:
    """One comment for each new finding, and one summary that is updated with every push."""
    # The marks of earlier comments. Everybody can write such a mark, so only those of bots count.
    seen = {key for c in pull.get_review_comments() if c.user.type == "Bot" for key in KEY.findall(c.body)}
    comments = []
    for report in reports:
        for f in report.findings:
            key = _key(report.filepath, f)
            if key not in seen and f.line_start in changes[report.filepath].visible:
                seen.add(key)
                comments.append({"path": report.filepath, "line": f.line_start, "side": "RIGHT",
                                 "body": f"{markdown_finding(f)}\n\n<!-- ai-code-reviewer {key} -->"})
    if comments:
        # One review instead of single comments: everybody gets one mail, not twenty.
        pull.create_review(commit=pull.base.repo.get_commit(head_sha), event="COMMENT",
                           body=f"Security review: {len(comments)} new", comments=comments[:MAX_COMMENTS])

    text = f"{SUMMARY}\n{markdown_summary(reports)}"[:MAX_LENGTH]
    old = [c for c in pull.get_issue_comments() if c.user.type == "Bot" and c.body.startswith(SUMMARY)]
    if old:
        old[0].edit(text)
    elif any(r.findings or r.error for r in reports):
        pull.create_issue_comment(text)


def _key(path: str, f: Finding) -> str:
    """The same finding has the same key after the next push, even if its line has moved."""
    return hashlib.sha256(f"{f.vuln_type.value}:{path}:{f.code}".encode()).hexdigest()[:16]
