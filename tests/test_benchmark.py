"""The script that measures precision and recall."""
import ast
from collections import Counter

from scripts import benchmark
from src.models import VulnerabilityType
from src.source import MODULE, read_source, split_file, without_comments


def sample_files():
    return sorted(benchmark.SAMPLES.glob("*/*.py"))


def test_readme_shows_the_current_result(no_docker):
    """The table in the README is the output of `python -m scripts.benchmark`."""
    expected, found, false_alarms, _ = benchmark.measure(sandbox=False, models=False)
    readme = (benchmark.SAMPLES.parent / "README.md").read_text(encoding="utf-8")
    assert benchmark.table(expected, found, false_alarms) in readme


def test_labels_name_known_classes_and_every_class_has_both_kinds():
    vulnerable = Counter(c for f in sample_files() for c, _ in benchmark.labels(read_source(f)))
    assert set(vulnerable) <= {v.value for v in VulnerabilityType}
    assert len(vulnerable) == 9 and min(vulnerable.values()) >= 3
    safe = [u for f in sample_files() if f.parent.name == "safe" for u in split_file(read_source(f)) if u.name != MODULE]
    assert len(safe) >= 40
    assert not any(benchmark.labels(u.snippet) for u in safe)


def test_the_reviewer_does_not_see_the_labels():
    for file in sample_files():
        source = read_source(file)
        text = without_comments(source)
        assert "expect:" not in text
        assert ast.dump(ast.parse(text)) == ast.dump(ast.parse(source))       # the code is the same
        assert text.count("\n") == source.count("\n")                          # and the lines too


def test_precision_and_recall():
    places = [("SSRF", "a.py", i) for i in range(4)]
    text = benchmark.table(expected=places, found=places[:3], false_alarms=[("SSRF", "b.py", 1)])
    assert "| SSRF | 4 | 3 | 1 | 0.75 | 0.75 |" in text
