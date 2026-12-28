"""The command line, started like a user does it."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.main import blocks, main, python_files
from src.models import ExploitProof, Finding

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = "samples/vulnerable/sql_injections.py"


def run(*arguments: str) -> subprocess.CompletedProcess:
    """A new process without keys. The sandbox has its own tests."""
    env = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY")} | {"SANDBOX_IMAGE": "no-such-image"}
    return subprocess.run([sys.executable, "-m", "src.main", *arguments], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=60)


def test_offline_run_without_keys():
    r = run("--offline", SAMPLE)
    assert r.returncode == 0 and r.stderr == ""
    assert "get_user" in r.stdout and "SQL_INJECTION (CWE-89)   line 10" in r.stdout
    assert "6 functions, 5 findings (5 possible)" in r.stdout
    assert "Sandbox: 6 function(s) not tried: " in r.stdout      # the image is missing, or Docker is


def test_missing_keys_are_said_and_not_an_error():
    r = run("--no-sandbox", SAMPLE)
    assert "OPENAI_API_KEY and GROQ_API_KEY not set: offline mode" in r.stderr
    assert "5 findings" in r.stdout


def test_json():
    report, = json.loads(run("--offline", "--json", SAMPLE).stdout)
    findings = [f for function in report["functions"] for f in function["findings"]]
    assert [f["line_start"] for f in findings] == [10, 16, 23, 32, 47]
    assert findings[0]["certainty"] == "POSSIBLE"


def test_what_is_switched_off_does_not_run(tmp_path, monkeypatch):
    """Whoever writes --no-sandbox relies on it that the reviewed code is not executed."""
    file = tmp_path / "a.py"
    file.write_text("def f(x):\n    return eval(x)\n\ndef g(a: int) -> int:\n    return 1 // a\n")
    started = []

    def fake_sandbox(source, function, classes):
        started.append("sandbox")
        return {c: ExploitProof(status="SKIPPED") for c in classes}

    monkeypatch.setattr("src.pipeline.run_exploit_proof", fake_sandbox)
    monkeypatch.setattr("src.pipeline.verify", lambda *args, **kwargs: started.append("Z3") or [])
    main(["--offline", "--no-sandbox", "--no-z3", str(file)])
    assert started == []
    main(["--offline", str(file)])
    assert set(started) == {"sandbox", "Z3"}


def test_strict_makes_a_single_source_count():
    assert run("--offline", "--strict", SAMPLE).returncode == 1


def test_specification_from_a_file():
    r = run("--offline", "--spec", "samples/demo.spec.json", "samples/demo.py")
    assert "Z3 PROVED   a discount never raises the price" in r.stdout
    assert "line 31: division by zero, because `count` is 0" in r.stdout


@pytest.mark.parametrize("content", [b"def f(:\n", b"\xff\xfe\x00", b"x = " + b"-" * 200_000 + b"1\n"])
def test_a_file_that_cannot_be_reviewed_ends_with_2(tmp_path, content):
    file = tmp_path / "broken.py"
    file.write_bytes(content)
    r = run("--offline", str(file))
    assert r.returncode == 2 and "not reviewed" in r.stdout and "Traceback" not in r.stderr


def test_wrong_calls_end_with_2(tmp_path):
    assert run("--offline", "no/such/file.py").returncode == 2
    r = run("--offline", str(tmp_path))                 # an empty folder is not "all clean"
    assert r.returncode == 2 and "No Python file found" in r.stderr
    spec = tmp_path / "spec.json"
    spec.write_text('{"property_name": "p", "function": "discuont", "assertion": "result > 0"}')
    r = run("--offline", "--spec", str(spec), "samples/demo.py")
    assert r.returncode == 2 and "No such function for this specification: discuont" in r.stderr


@pytest.mark.parametrize("content, message", [
    ("", "Expecting value"), ('{"function": "discount"', "delimiter"), ('[{"function": "discount"}]', "assertion")])
def test_a_specification_that_cannot_be_used_ends_with_2(tmp_path, content, message):
    """Not with 1, because 1 means a critical finding."""
    spec = tmp_path / "spec.json"
    spec.write_text(content)
    r = run("--offline", "--spec", str(spec), "samples/demo.py")
    assert r.returncode == 2 and message in r.stderr and "Traceback" not in r.stderr


def test_folders_without_installed_packages(tmp_path):
    for name in ("a.py", "b/c.py", ".venv/x.py", "node_modules/y.py", "b/text.txt"):
        file = tmp_path / name
        file.parent.mkdir(exist_ok=True)
        file.write_text("x = 1\n")
    assert [f.relative_to(tmp_path).as_posix() for f in python_files([str(tmp_path)])] == ["a.py", "b/c.py"]


def test_what_blocks_a_merge():
    def finding(severity, found_by):
        return Finding(vuln_type="SSRF", severity=severity, line_start=1, line_end=1, description="", found_by=found_by)

    assert blocks(finding("CRITICAL", ["pattern", "groq"]))
    assert not blocks(finding("CRITICAL", ["pattern"]))
    assert blocks(finding("CRITICAL", ["pattern"]), strict=True)
    assert not blocks(finding("HIGH", ["pattern", "groq"]))


def test_same_result_inside_of_one_process(capsys, no_docker):
    assert main(["--offline", str(ROOT / SAMPLE)]) == 0
    assert "5 findings" in capsys.readouterr().out
