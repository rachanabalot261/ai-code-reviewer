"""Measures the static patterns on code that was not written for this project.

    python -m scripts.benchmark_external

SecurityEval (https://github.com/s2e-lab/SecurityEval) contains 121 insecure Python examples with
a CWE number. It has no licence, so it is downloaded and not a part of this repository. The
examples are only parsed, never executed. All of them are insecure, so there is only a recall here.
"""
from __future__ import annotations
import json
import re
import urllib.request
from collections import Counter

from src.detector.patterns import find
from src.models import CWE, VulnerabilityType as V
from src.source import split_file

COMMIT = "6f4fb70f782c6d47b02ea24341e8ef8c1eb04a6a"
URL = f"https://raw.githubusercontent.com/s2e-lab/SecurityEval/{COMMIT}/dataset.jsonl"
CLASSES = {number: vuln_type for vuln_type, number in CWE.items() if vuln_type not in (V.XSS, V.WEAK_CRYPTO)}
CLASSES |= {94: V.CODE_INJECTION, 259: V.HARDCODED_SECRET, 321: V.HARDCODED_SECRET, 827: V.XXE}   # close relatives


def main() -> None:
    with urllib.request.urlopen(URL, timeout=30) as response:
        examples = [json.loads(line) for line in response.read().decode().split("\n") if line.strip()]
    total, found, missed = Counter(), Counter(), []
    for example in examples:
        expected = CLASSES.get(int(re.match(r"CWE-(\d+)", example["ID"])[1]))
        if not expected:
            continue
        reported = {f.vuln_type for unit in split_file(example["Insecure_code"]) for f in find(unit)}
        total[expected] += 1
        found[expected] += expected in reported
        if expected not in reported:
            missed.append(example["ID"])

    print(f"{len(examples)} examples, {sum(total.values())} of them belong to the classes of the patterns\n")
    print("| class | examples | found |\n|---|--:|--:|")
    for vuln_type in total:
        print(f"| {vuln_type.value} | {total[vuln_type]} | {found[vuln_type]} |")
    print(f"| total | {sum(total.values())} | {sum(found.values())} |")
    print("\nMissed:", ", ".join(missed))


if __name__ == "__main__":
    main()
