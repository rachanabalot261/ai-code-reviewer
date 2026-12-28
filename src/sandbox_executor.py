"""Starts the sandbox container and reads its verdict.

The reviewed code is hostile until proven otherwise, and the verdict comes from the same
container. A manipulated verdict must therefore do no harm: CONFIRMED can only raise a finding,
and every other status leaves it as it was.
"""
from __future__ import annotations
import json
import os
import subprocess
import threading
import time
import uuid
from functools import lru_cache

from src.adversarial.generator import PAYLOADS
from src.models import ExploitProof, ProofStatus, VulnerabilityType

IMAGE = os.environ.get("SANDBOX_IMAGE", "ai-reviewer-sandbox")
TIMEOUT_SECONDS = 25
MAX_OUTPUT = 100_000

ISOLATION = [
    "--network", "none",                      # only the loopback interface of the container
    "--dns-option", "timeout:1", "--dns-option", "attempts:1",    # name lookups fail fast
    "--read-only",                            # no changes to the image, except in these folders:
    *(option for folder in ("/tmp", "/work", "/var", "/srv", "/data", "/app", "/opt", "/home")
      for option in ("--tmpfs", f"{folder}:rw,nosuid,nodev,size=8m,mode=1777")),
    "--user", "10001:10001",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--memory", "256m", "--memory-swap", "256m",
    "--cpus", "1",
    "--pids-limit", "64",
    "--ulimit", "nofile=256",
    "--ulimit", "cpu=30",                     # seconds. Ends a busy loop even if this program was killed.
    "--ipc", "none",
    "--log-driver", "none",                   # otherwise the output would fill the disk of the host
]


@lru_cache
def unavailable() -> str:
    """Why the sandbox cannot be used, or an empty text."""
    try:
        r = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, text=True, timeout=20)
    except OSError:
        return "Docker is not installed"
    except subprocess.TimeoutExpired:
        return "Docker does not answer"
    if r.returncode == 0:
        return ""
    if "no such image" in r.stderr.lower():
        return f"the image is missing, build it with: docker build -t {IMAGE} docker/"
    return "Docker is not running"


def run_exploit_proof(source: str, function: str, vuln_types: list[VulnerabilityType],
                      payloads: dict[VulnerabilityType, list[str]] = PAYLOADS) -> dict[VulnerabilityType, ExploitProof]:
    """Attacks one function of a file. Returns one verdict for each vulnerability class."""
    result = {v: _proof(ProofStatus.NOT_CHECKABLE, "there is no sandbox check for this class")
              for v in vuln_types if v not in payloads}
    checkable = [v for v in vuln_types if v in payloads]
    if not checkable:
        return result
    if unavailable():
        return result | {v: _proof(ProofStatus.SKIPPED, unavailable()) for v in checkable}

    output, problem = _run_container(json.dumps({
        "code": source, "function": function, "attacks": {v.value: payloads[v] for v in checkable}}))
    try:
        verdicts = json.loads(output)
        return result | {v: ExploitProof.model_validate(verdicts[v.value]) for v in checkable}
    except (ValueError, KeyError, TypeError):
        return result | {v: _proof(ProofStatus.NOT_CONFIRMED, problem or "the sandbox gave no verdict") for v in checkable}


def _run_container(job: str) -> tuple[bytes, str]:
    """(output, problem). Limits time and output, and always removes the container."""
    name = f"ai-reviewer-{uuid.uuid4().hex[:12]}"
    process = subprocess.Popen(["docker", "run", "--rm", "-i", "--name", name, *ISOLATION, IMAGE],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def stop() -> None:
        # Killing the docker command would leave the container running, so the container is removed.
        # More than once, because on a slow computer it may not exist yet.
        while process.poll() is None:
            _remove(name)
            time.sleep(0.5)

    start = time.monotonic()
    timer = threading.Timer(TIMEOUT_SECONDS, stop)
    timer.start()
    try:
        try:
            process.stdin.write(job.encode())
            process.stdin.close()
        except BrokenPipeError:
            pass
        output = process.stdout.read(MAX_OUTPUT + 1)
        if len(output) > MAX_OUTPUT:
            return b"", "stopped: the function wrote too much output"
        if not output and time.monotonic() - start >= TIMEOUT_SECONDS:
            return b"", f"stopped after {TIMEOUT_SECONDS} seconds"
        return output, process.stderr.read(300).decode(errors="replace").strip()
    finally:
        timer.cancel()
        # In this order: Docker cannot remove a container while it waits for somebody to read its output.
        process.kill()
        process.wait()
        process.stdout.close()
        process.stderr.close()
        timer.join()
        _remove(name)


def _remove(name: str) -> None:
    subprocess.run(["docker", "rm", "--force", name], capture_output=True)


def _proof(status: ProofStatus, detail: str) -> ExploitProof:
    return ExploitProof(status=status, detail=detail)
