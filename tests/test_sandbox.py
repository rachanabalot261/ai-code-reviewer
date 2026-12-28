"""The sandbox: what counts as evidence, and what the reviewed code is able to do in there."""
import subprocess
import time

import pytest

from helpers import unit
from src import pipeline, sandbox_executor
from src.models import Certainty, ExploitProof, ProofStatus, VulnerabilityType as V
from src.sandbox_executor import IMAGE, ISOLATION, run_exploit_proof, unavailable

docker = [pytest.mark.docker, pytest.mark.skipif(bool(unavailable()), reason=unavailable())]


def attack(code: str, vuln_type: str, payloads=None) -> ExploitProof:
    u = unit(code)
    more = {"payloads": {V(vuln_type): payloads}} if payloads else {}
    return run_exploit_proof(u.source, u.name, [V(vuln_type)], **more)[V(vuln_type)]


# -- evidence -----------------------------------------------------------------------------------

VULNERABLE = {
    "SQL_INJECTION": "def f(db, n):\n    return db.execute('SELECT * FROM t WHERE n = \"' + n + '\"').fetchall()",
    "COMMAND_INJECTION": "import os\ndef f(host):\n    os.system('echo ' + host)",
    "CODE_INJECTION": "def f(text):\n    return eval(text)",
    "INSECURE_DESERIALIZATION": "import base64, pickle\ndef f(cookie):\n    return pickle.loads(base64.b64decode(cookie))",
    "PATH_TRAVERSAL": "import os\ndef f(name):\n    return open(os.path.join('/srv/files', name)).read()",
    "SSRF": "import urllib.request\ndef f(url):\n    return urllib.request.urlopen(url).read()",
    "OPEN_REDIRECT": "from flask import redirect, request\ndef f():\n    return redirect(request.args['next'])",
    "XXE": "from lxml import etree\ndef f(xml):\n    p = etree.XMLParser(resolve_entities=True)\n"
           "    return etree.tostring(etree.fromstring(xml, p))",
}
CORRECT = {
    "SQL_INJECTION": "def f(db, n):\n    return db.execute('SELECT * FROM t WHERE n = ?', (n,)).fetchall()",
    "COMMAND_INJECTION": "import subprocess\ndef f(host):\n    subprocess.run(['echo', host])",
    "CODE_INJECTION": "import ast\ndef f(text):\n    return ast.literal_eval(text)",
    "INSECURE_DESERIALIZATION": "import base64, json\ndef f(cookie):\n    return json.loads(base64.b64decode(cookie))",
    "PATH_TRAVERSAL": "import os\ndef f(name):\n    return open(os.path.join('/srv/files', os.path.basename(name))).read()",
    "SSRF": "import urllib.request\ndef f(name):\n    return urllib.request.urlopen('https://api.example/' + name).read()",
    "OPEN_REDIRECT": "from flask import redirect, request\ndef f():\n    return redirect('/login')",
    "XXE": "from lxml import etree\ndef f(xml):\n    p = etree.XMLParser(resolve_entities=False)\n"
           "    return etree.tostring(etree.fromstring(xml, p))",
}


class TestEvidence:
    pytestmark = docker

    @pytest.mark.parametrize("vuln_type", VULNERABLE)
    def test_mistake_is_confirmed(self, vuln_type):
        proof = attack(VULNERABLE[vuln_type], vuln_type)
        assert proof.status == ProofStatus.CONFIRMED, proof.detail
        assert proof.evidence and proof.input_used

    @pytest.mark.parametrize("vuln_type", CORRECT)
    def test_correct_version_is_not_confirmed(self, vuln_type):
        assert attack(CORRECT[vuln_type], vuln_type).status == ProofStatus.NOT_CONFIRMED

    def test_returning_something_is_no_evidence(self):
        code = "def f(name):\n    return 'Hello ' + name"
        for vuln_type in VULNERABLE:
            assert not attack(code, vuln_type).confirmed

    def test_the_named_function_is_attacked_and_not_the_first_one(self):
        code = VULNERABLE["COMMAND_INJECTION"] + "\n\ndef other(host):\n    return host\n"
        proofs = [run_exploit_proof(code, name, [V.COMMAND_INJECTION])[V.COMMAND_INJECTION] for name in ("f", "other")]
        assert [p.confirmed for p in proofs] == [True, False]

    def test_methods(self):
        code = """
            class Store:
                def __init__(self, db):
                    self.db = db

                def find(self, name):
                    return self.db.execute(f"SELECT * FROM t WHERE n = '{name}'").fetchall()
        """
        assert attack(code, "SQL_INJECTION").confirmed

    def test_a_file_that_needs_other_files_is_not_checkable(self):
        proof = attack("import shop.models\ndef f(x):\n    return eval(x)", "CODE_INJECTION")
        assert proof.status == ProofStatus.NOT_CHECKABLE and "shop" in proof.detail

    def test_a_class_without_a_check(self):
        assert attack("def f(x):\n    return x", "HARDCODED_SECRET").status == ProofStatus.NOT_CHECKABLE


# -- isolation ----------------------------------------------------------------------------------

def probe(code: str, *more_options: str) -> str:
    """Runs a script with the options that the reviewed code gets."""
    command = ["docker", "run", "--rm", *ISOLATION, *more_options, "--entrypoint", "python", IMAGE, "-c", code]
    r = subprocess.run(command, capture_output=True, text=True, timeout=60)
    return r.stdout.strip() or f"exit code {r.returncode}"


@pytest.fixture
def no_container_left():
    def containers() -> set[str]:
        r = subprocess.run(["docker", "ps", "-aq", "--filter", "name=ai-reviewer-"], capture_output=True, text=True)
        return set(r.stdout.split())

    before = containers()
    yield
    assert containers() <= before


class TestIsolation:
    pytestmark = docker

    def test_there_is_no_network(self):
        code = ("import socket\nfor address in ('1.1.1.1', 53), ('172.17.0.1', 80), ('example.com', 80):\n"
                "    try:\n        socket.create_connection(address, 3)\n        print('open', address)\n"
                "    except OSError:\n        print('closed')")
        assert probe(code).split("\n") == ["closed"] * 3

    def test_no_rights(self):
        status = probe("import os\nprint(os.getuid(), os.getgid())\nprint(open('/proc/self/status').read())")
        assert status.startswith("10001 10001")
        for right in ("CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "NoNewPrivs:\t1"):
            assert right in status

    def test_the_image_cannot_be_changed(self):
        """Error 30 is "read-only file system". It would be 13 if only the rights of the user were missing."""
        code = ("for path in '/x', '/usr/local/lib/x.py', '/sandbox/x':\n    try:\n        open(path, 'w')\n"
                "    except OSError as e:\n        print(e.errno)")
        assert probe(code).split() == ["30"] * 3

    def test_memory_is_limited(self):
        assert probe("x = bytearray(600_000_000)\nprint('got it')") == "exit code 137"      # killed

    def test_fork_bomb_is_limited(self):
        code = ("import os, time\nn = 0\ntry:\n    while True:\n        if os.fork() == 0:\n            time.sleep(2)\n"
                "            os._exit(0)\n        n += 1\nexcept OSError:\n    print(n)")
        assert int(probe(code)) < 64

    def test_disk_is_limited(self):
        code = "try:\n    open('/tmp/x', 'wb').write(bytes(50_000_000))\nexcept OSError:\n    print('full')"
        assert probe(code) == "full"

    def test_busy_loop_ends_without_help_from_outside(self):
        """If the reviewer is killed, nobody removes the container. The kernel then ends it."""
        assert probe("while True:\n    pass", "--ulimit", "cpu=2") == "exit code 137"
        assert "cpu=30" in ISOLATION

    @pytest.mark.parametrize("action", ["time.sleep(1)", "os.fork()"], ids=["endless loop", "fork bomb"])
    def test_code_that_never_ends_is_stopped(self, monkeypatch, no_container_left, action):
        """It catches the exception of the time limit inside of the container, so the host has to stop it."""
        removals, remove = [], sandbox_executor._remove
        monkeypatch.setattr(sandbox_executor, "_remove", lambda name: (removals.append(time.monotonic()), remove(name)))
        monkeypatch.setattr(sandbox_executor, "TIMEOUT_SECONDS", 5)
        code = f"""
            import os, time
            def f(x):
                while True:
                    try:
                        {action}
                    except BaseException:
                        pass
        """
        start = time.monotonic()
        assert attack(code, "CODE_INJECTION").detail == "stopped after 5 seconds"
        assert 5 <= removals[0] - start < 10    # on a busy computer Docker needs much longer for the removal itself

    def test_a_flood_of_output_is_cut(self, no_container_left):
        """The function looks for the channel of the verdict and fills it."""
        code = """
            import os
            def f(x):
                for fd in range(3, 30):
                    try:
                        while True:
                            os.write(fd, b"x" * 65536)
                    except OSError:
                        pass
        """
        assert attack(code, "CODE_INJECTION").detail == "stopped: the function wrote too much output"


# -- what a verdict can change ------------------------------------------------------------------

VERDICTS = [ExploitProof(status=s, detail="all fine") for s in ProofStatus if s != ProofStatus.CONFIRMED]


@pytest.mark.parametrize("verdict", VERDICTS, ids=lambda p: p.status.value)
def test_no_verdict_removes_or_lowers_a_finding(monkeypatch, tmp_path, verdict):
    """The reviewed code could forge the verdict, so "not confirmed" must not help it."""
    file = tmp_path / "a.py"
    file.write_text(VULNERABLE["SQL_INJECTION"])
    before = pipeline.analyze_file(str(file), offline=True, run_sandbox=False).findings
    monkeypatch.setattr(pipeline, "run_exploit_proof", lambda s, f, classes, *_: {c: verdict for c in classes})
    after = pipeline.analyze_file(str(file), offline=True).findings
    assert [(f.vuln_type, f.severity, f.certainty) for f in after] == \
           [(f.vuln_type, f.severity, f.certainty) for f in before] == [(V.SQL_INJECTION, "CRITICAL", Certainty.POSSIBLE)]


def test_the_sandbox_alone_can_find_something(monkeypatch, tmp_path):
    file = tmp_path / "a.py"
    file.write_text("import re\ndef f(db, n):\n    if not re.match('[a-z]+', n):\n        raise ValueError\n"
                    "    return db.execute('SELECT * FROM ' + n)\n")
    assert pipeline.analyze_file(str(file), offline=True, run_sandbox=False).findings == []
    seen = ExploitProof(status=ProofStatus.CONFIRMED, evidence="more rows", input_used="x")
    monkeypatch.setattr(pipeline, "run_exploit_proof", lambda s, f, classes, *_: {c: seen for c in classes})
    f, = pipeline.analyze_file(str(file), offline=True).findings
    assert (f.found_by, f.line_start, f.certainty) == (["sandbox"], 5, Certainty.CONFIRMED)


def test_without_docker_the_check_is_skipped(monkeypatch, tmp_path):
    sandbox_executor.unavailable.cache_clear()
    monkeypatch.setenv("PATH", str(tmp_path))
    proof = attack(VULNERABLE["SQL_INJECTION"], "SQL_INJECTION")
    sandbox_executor.unavailable.cache_clear()
    assert (proof.status, proof.detail) == (ProofStatus.SKIPPED, "Docker is not installed")
