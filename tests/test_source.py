"""Cutting a file into functions."""
import ast

import pytest

from src.source import NotReadable, parse, read_source, split_file

CODE = '''\
import os

LIMIT = 10


@cache
async def load(name):
    def inner():
        return 1
    return os.path.join("/srv", name)


class Repo:
    folder = "/srv"

    def __init__(self, db):
        self.db = db

    def find(self, name):
        return self.db.get(name)
'''


def test_every_function_and_method_is_found():
    assert [u.name for u in split_file(CODE)] == ["<module>", "load", "Repo.__init__", "Repo.find"]


def test_lines_of_a_snippet_are_lines_of_the_file():
    for unit in split_file(CODE):
        for i, line in enumerate(unit.snippet.split("\n"), 1):
            assert line == CODE.split("\n")[unit.file_line(i) - 1]


def test_every_snippet_is_valid_python():
    for unit in split_file(CODE):
        ast.parse(unit.snippet)


def test_a_method_brings_the_code_that_it_depends_on():
    find = split_file(CODE)[-1]
    for text in ("import os", 'folder = "/srv"', "self.db = db", "return self.db.get(name)"):
        assert text in find.snippet
    assert "async def load" not in find.snippet


def test_line_numbers_invented_by_a_model_stay_inside_of_the_snippet():
    load = split_file(CODE)[1]
    assert load.file_line(-3) == load.lines[0]
    assert load.file_line(9999) == load.lines[-1]


@pytest.mark.parametrize("content, message", [
    (b"def f(:\n    pass\n", "syntax error in line 1"),
    (b"name = '\xff'\n", "cannot be decoded"),
    (b"# coding: no-such-encoding\n", "cannot be decoded"),
    (b"x = 1\x00\n", "cannot be parsed|syntax error"),
    (b"x = " + b"-" * 200_000 + b"1\n", "cannot be parsed|syntax error"),
])
def test_unreadable_files_are_an_error_and_not_an_empty_result(tmp_path, content, message):
    file = tmp_path / "broken.py"
    file.write_bytes(content)
    with pytest.raises(NotReadable, match=message):
        parse(read_source(str(file)))


def test_other_encodings_and_line_ends(tmp_path):
    file = tmp_path / "old.py"
    file.write_bytes("# coding: latin-1\r\nname = 'K\u00f6ln'\r\n".encode("latin-1"))
    assert read_source(str(file)).split("\n")[1] == "name = 'K\u00f6ln'"
