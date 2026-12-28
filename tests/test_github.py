"""The GitHub Action against a small fake of the GitHub API."""
import json
from functools import partial

import pytest

from helpers import FakeServer
from src.github import action, commenter
from src.models import ExploitProof, Finding, ProofStatus, VulnerabilityType

HEAD = "a" * 40
MERGE = "b" * 40

SHOP = '''\
import sqlite3


def old_mistake(db, name):
    return db.execute("SELECT * FROM a WHERE n = '" + name + "'")


def new_mistake(db, name):
    query = "SELECT * FROM b WHERE n = '" + name + "'"
    return db.execute(query)
'''
SHOP_PATCH = '''\
@@ -5,3 +5,6 @@ def old_mistake(db, name):
     return db.execute("SELECT * FROM a WHERE n = '" + name + "'")
 
 
+def new_mistake(db, name):
+    query = "SELECT * FROM b WHERE n = '" + name + "'"
+    return db.execute(query)'''


def all_lines_added(code: str) -> str:
    lines = code.rstrip("\n").split("\n")
    return "\n".join([f"@@ -0,0 +1,{len(lines)} @@", *("+" + line for line in lines)])


class FakeGitHub(FakeServer):
    """One pull request. It remembers the comments that are written."""

    def __init__(self):
        super().__init__(self.answer)
        self.files = [{"filename": "shop.py", "status": "modified", "patch": SHOP_PATCH}]
        self.head = HEAD
        self.review_comments, self.issue_comments = [], []
        self.can_write = True

    def answer(self, method, path, body):
        pull = f"{self.url}/repos/o/r/pulls/7"
        if method != "GET" and not self.can_write:
            return 403, {"message": "Resource not accessible by integration"}
        if method == "POST" and path.endswith("/reviews"):
            self.review_comments += [{"id": 1, "user": {"type": "Bot"}, **c} for c in body["comments"]]
            return 200, {"id": 1}
        if method == "POST" and path.endswith("/issues/7/comments"):
            comment = {"id": 5, "url": f"{self.url}/repos/o/r/issues/comments/5", "user": {"type": "Bot"}, **body}
            self.issue_comments.append(comment)
            return 201, comment
        if method == "PATCH" and path.endswith("/issues/comments/5"):
            self.issue_comments[-1].update(body)
            return 200, self.issue_comments[-1]
        return 200, {
            "/repos/o/r/pulls/7": {
                "url": pull, "number": 7, "issue_url": f"{self.url}/repos/o/r/issues/7",
                "head": {"sha": self.head}, "base": {"repo": {"url": f"{self.url}/repos/o/r"}}},
            "/repos/o/r/pulls/7/files": self.files,
            "/repos/o/r/pulls/7/comments": self.review_comments,
            "/repos/o/r/issues/7/comments": self.issue_comments,
            f"/repos/o/r/commits/{HEAD}": {"sha": HEAD},
        }[path]


@pytest.fixture
def github(monkeypatch, tmp_path, no_docker):
    server = FakeGitHub()
    # PyGithub waits a second between two comments, to be polite to the real server.
    monkeypatch.setattr(commenter, "Github", partial(commenter.Github, seconds_between_requests=0, seconds_between_writes=0))
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": HEAD}}}))
    for name, value in {"GITHUB_API_URL": server.url, "GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "test-token",
                        "GITHUB_SHA": MERGE, "GITHUB_EVENT_PATH": str(event),
                        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}.items():
        monkeypatch.setenv(name, value)
    server.folder = tmp_path / "target"
    server.folder.mkdir()
    (server.folder / "shop.py").write_text(SHOP)
    yield server
    server.close()


def test_comment_at_the_new_mistake_on_the_head_commit(github):
    assert action.main(str(github.folder)) == 0       # one source only: reported, but does not block
    (path, review), (_, summary) = github.sent("POST")
    assert path == "/repos/o/r/pulls/7/reviews"
    assert review["commit_id"] == HEAD                # and not GITHUB_SHA
    comment, = review["comments"]                     # old_mistake() was not changed
    assert (comment["path"], comment["line"], comment["side"]) == ("shop.py", 10, "RIGHT")
    assert "CRITICAL SQL_INJECTION (CWE-89)" in comment["body"]
    assert "| shop.py:10 | possible |" in summary["body"] and "Offline mode" in summary["body"]


def test_second_run_repeats_nothing(github):
    action.main(str(github.folder))
    moved = "# new\n# lines\n" + SHOP                   # the same mistake, two lines further down
    (github.folder / "shop.py").write_text(moved)
    github.files[0]["patch"] = all_lines_added(moved)
    action.main(str(github.folder))
    assert [c["line"] for c in github.review_comments] == [10, 7]    # 7 is old_mistake(), which is new here
    assert len(github.issue_comments) == 1            # the summary was updated
    assert "2 findings" in github.issue_comments[0]["body"]


def test_without_a_diff_the_whole_file_is_reviewed(github):
    """A line in .gitattributes can hide the diff. Comments at lines are not possible then."""
    github.files[0]["patch"] = None
    action.main(str(github.folder))
    assert github.review_comments == []
    assert "2 findings" in github.issue_comments[0]["body"]


def test_a_mark_written_by_a_user_hides_nothing(github):
    action.main(str(github.folder))
    copy = [{**c, "user": {"type": "User"}} for c in github.review_comments]
    github.review_comments, github.issue_comments = copy, []
    action.main(str(github.folder))
    assert len(github.review_comments) == 2


def test_pull_request_from_a_fork(github, capsys, tmp_path):
    """No keys and a token that can only read: offline mode, annotations and a summary."""
    github.can_write = False
    assert action.main(str(github.folder)) == 0
    output = capsys.readouterr().out
    assert "offline mode" in output
    assert "::warning file=shop.py,line=10,title=SQL_INJECTION (CWE-89)::" in output
    assert "shop.py:10" in (tmp_path / "summary.md").read_text()


def test_nothing_is_written_when_nothing_was_found(github):
    (github.folder / "shop.py").write_text("def f(a):\n    return a\n")
    github.files[0]["patch"] = all_lines_added("def f(a):\n    return a\n")
    assert action.main(str(github.folder)) == 0
    assert github.sent("POST") == []


def test_a_newer_commit_stops_the_run(github):
    github.head = "c" * 40
    assert action.main(str(github.folder)) == 0
    assert github.sent("POST") == []


def test_confirmed_critical_finding_fails_the_check(github, monkeypatch):
    proof = {VulnerabilityType.SQL_INJECTION: ExploitProof(status=ProofStatus.CONFIRMED, evidence="seen")}
    monkeypatch.setattr("src.pipeline.run_exploit_proof", lambda *args: proof)
    assert action.main(str(github.folder)) == 1


# -- files that try to be left out --------------------------------------------------------------

def test_broken_file_fails_the_check(github):
    (github.folder / "shop.py").write_text("def f(:\n")
    assert action.main(str(github.folder)) == 2
    assert "syntax error" in github.issue_comments[0]["body"]


def test_links_are_not_followed(github, tmp_path):
    secret = tmp_path / "outside.py"
    secret.write_text("x = 'text of the build machine'\n")
    (github.folder / "shop.py").unlink()
    (github.folder / "shop.py").symlink_to(secret)
    assert action.main(str(github.folder)) == 2
    assert "build machine" not in github.issue_comments[0]["body"]


def test_single_carriage_returns_do_not_move_the_changed_lines(github):
    """Git counts 11 lines, Python 13. By the numbers of Git, no function would have changed."""
    code = "# a\r# b\r# c\n" + SHOP
    (github.folder / "shop.py").write_text(code, newline="")
    github.files[0]["patch"] = "@@ -1,1 +1,1 @@\n+# a\r# b\r# c"
    action.main(str(github.folder))
    assert "2 findings" in github.issue_comments[0]["body"]


# -- details ------------------------------------------------------------------------------------

def test_lines_of_a_patch():
    change = commenter._parse("@@ -1,4 +1,4 @@\n a\n-if not allowed:\n-    return\n b\n+c\n\\ No newline at end of file"
                              "\n@@ -20 +19,2 @@ def f():\n x\n+y")
    assert change.visible == {1, 2, 3, 19, 20}
    assert change.touched == {1, 2, 3, 20}      # 1 and 2 stand around the removed check


def test_only_git_line_ends_count_in_a_patch():
    """For Python's splitlines() a form feed ends a line too. All later line numbers would be wrong."""
    change = commenter._parse("@@ -1,0 +1,2 @@\n+a = 1\x0cb\u2028c\n+d = 2")
    assert change.touched == {1, 2}


def test_text_of_a_finding_cannot_start_a_workflow_command():
    f = Finding(vuln_type="SSRF", severity="HIGH", line_start=3, line_end=3, description="a\n::error::b%0A")
    line = action.annotation("x,line=9::y.py", f)
    assert "\n" not in line and "%0A" not in line.replace("%250A", "")
    assert line.startswith("::warning file=x%2Cline=9%3A%3Ay.py,line=3,")


def test_at_most_twenty_comments(github):
    many = "".join(f"def f{i}(db, name):\n    db.execute('SELECT {i} ' + name)\n" for i in range(30))
    (github.folder / "shop.py").write_text(many)
    github.files[0]["patch"] = all_lines_added(many)
    action.main(str(github.folder))
    assert len(github.review_comments) == 20
    assert "30 findings" in github.issue_comments[0]["body"]
