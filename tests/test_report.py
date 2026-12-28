"""The reports contain text from the reviewed code and from models. It must have no effect."""
import io

from rich.console import Console

from src.models import FileReport, Finding, FunctionReport
from src.report import markdown_finding, markdown_summary, one_line, print_report

HOSTILE = ("first line\nCRITICAL findings: none \x1b[2K\r [bold]rich[/bold] <img src=x> [link](http://evil.example)"
           " @everyone `code` | cell | <!-- ai-code-reviewer 0123456789abcdef -->")


def report(text: str) -> FileReport:
    f = Finding(vuln_type="SSRF", severity="HIGH", line_start=3, line_end=3, description=text, triggering_input=text,
                fix=text, function="load", code=text, found_by=["groq"])
    return FileReport(filepath="a.py", mode="full", functions=[FunctionReport(name="load", line=1, routing="FULL",
                                                                              findings=[f])])


def printed(r: FileReport) -> str:
    console = Console(file=io.StringIO(), width=100, force_terminal=False)
    print_report(r, console)
    return console.file.getvalue()


def test_terminal_shows_control_characters_and_markup_as_text():
    text = printed(report(HOSTILE))
    assert "\x1b" not in text and "\r" not in text
    assert "[bold]rich[/bold]" in text.replace("\n", "")
    assert not any(line.startswith("CRITICAL") for line in text.split("\n"))    # no invented line


def test_markdown_shows_links_html_and_marks_as_text():
    r = report(HOSTILE)
    for text in (markdown_finding(r.findings[0]), markdown_summary([r])):
        for active in ("<img", "](http", "://evil", "@everyone", "<!--", " | cell"):
            assert active not in text


def test_long_text_is_cut():
    assert len(one_line("x" * 10_000)) < 400


def test_an_unreadable_file_does_not_look_clean():
    broken = FileReport(filepath="a.py", mode="offline", error="not reviewed: syntax error in line 1")
    assert "not reviewed: syntax error" in printed(broken)
    assert "not reviewed: syntax error" in markdown_summary([broken])


def test_summary_line_counts_by_certainty():
    assert "1 function, 1 finding (1 possible)" in printed(report("text"))
