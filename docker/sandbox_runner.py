"""Attacks one function inside the sandbox container and reports what it observed.

Reads a job (JSON) from standard input:
    {"code": text of the file, "function": "name" or "Class.name",
     "attacks": {"SQL_INJECTION": ["' OR 1={one} --", ...], ...}}
Writes one verdict per vulnerability class (JSON) to standard output.

CONFIRMED always stands for an effect that was seen: a file that only the payload can have
created, the content of a file outside the base folder, more rows from the database, a
connection to a local port. That a function returns something is not evidence.
"""
import ast
import asyncio
import base64
import inspect
import itertools
import json
import os
import pathlib
import pickle
import re
import secrets
import signal
import socket
import sqlite3
import sys
import threading
import time
import types
import zlib
from urllib.parse import urljoin, urlsplit

SECONDS_PER_CALL = 2
SECONDS_IN_TOTAL = 20
EVIL_HOST = "evil.example"
OUTSIDE = "/tmp/outside"               # a folder that no reviewed function is meant to use
SUFFIXES = ("", ".txt", ".json", ".html", ".csv", ".log", ".md", ".xml", ".pdf")


class NotCheckable(Exception):
    """The function cannot be tried here. This says nothing about its safety."""


class OutOfTime(Exception):
    pass


# -- the function under test --------------------------------------------------------------------

class Target:
    def __init__(self, code, name):
        self.code = code
        self.module = types.ModuleType("target")
        sys.modules["target"] = self.module
        sqlite3.connect = lambda *a, **k: self.database.connection
        self.database = Database()
        try:
            exec(compile(code, "target.py", "exec"), self.module.__dict__)
            owner, _, method = name.rpartition(".")
            self.owner = eval(owner, self.module.__dict__) if owner else None
            self.function = getattr(self.owner or self.module, method)
        except BaseException as e:
            raise NotCheckable(f"the file cannot be loaded here: {type(e).__name__}: {e}")
        self.words = self._constants()
        self.last_error = ""
        self.end = time.monotonic() + SECONDS_IN_TOTAL

    def attack(self, template, **places):
        """Fills the places in the template, like {canary}, and calls the function with the result.

        {word} stands for a constant of the code, {name} for its last path component. With them
        a payload can pass checks like `"example.com" in url`.
        """
        for place, value in places.items():
            template = template.replace("{" + place + "}", str(value))
        if "{word}" in template or "{name}" in template:
            payloads = [template.replace("{word}", w).replace("{name}", os.path.basename(w)) for w in self.words]
        else:
            payloads = [template]
        for payload in dict.fromkeys(payloads):
            yield from self.call(payload)

    def call(self, payload):
        """Yields (payload, returned value) for every text parameter."""
        for parameter in self._text_parameters() or [None]:
            if time.monotonic() > self.end:
                raise OutOfTime
            self.database = Database()
            with Request(self.module, self.code, payload) as request:
                result = self._run(parameter, payload, request)
            yield payload, result

    def _run(self, parameter, payload, request):
        signal.setitimer(signal.ITIMER_REAL, SECONDS_PER_CALL)
        try:
            function = self.function
            if self.owner and "self" in inspect.signature(function).parameters:
                function = function.__get__(self._new(self.owner))
            arguments = self._arguments(function)
            if parameter:
                kind = inspect.signature(function).parameters[parameter]
                arguments[parameter] = as_type(payload, kind)
            result = function(**arguments)
            if inspect.iscoroutine(result):
                result = asyncio.run(result)
            return request.answer(result) if request.app else text_of(result)
        except BaseException as e:           # sys.exit() in the reviewed code must not end the test
            self.last_error = f"{type(e).__name__}: {e}"
            return ""
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

    def _new(self, cls):
        try:
            return cls(**self._arguments(cls))
        except Exception:
            return object.__new__(cls)

    def _arguments(self, function):
        """Harmless values for all parameters that need one."""
        parameters = inspect.signature(function).parameters.values()
        return {p.name: self._harmless(p) for p in parameters
                if p.default is p.empty and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)}

    def _harmless(self, parameter):
        name, kind = parameter.name.lower(), str(parameter.annotation)
        if re.search(r"^conn|^db$|^database$|^con$", name) or "Connection" in kind:
            return self.database.connection
        if name in ("cursor", "cur") or "Cursor" in kind:
            return self.database.connection.cursor()
        for words, value in (("list|List|Sequence|Iterable|tuple|set", ["x"]), ("dict|Dict|Mapping", {}),
                             ("bytes", b"x"), ("bool", True), ("int", 1), ("float", 1.0)):
            if re.search(rf"\b({words})\b", kind):
                return value
        return "x"

    def _text_parameters(self):
        parameters = list(inspect.signature(self.function).parameters.values())
        return [p.name for p in parameters if p.name not in ("self", "cls")
                and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
                and isinstance(self._harmless(p), (str, bytes))]

    def _constants(self):
        """Text constants of the code, for example base folders and names of allowed hosts."""
        words = {n.value for n in ast.walk(ast.parse(self.code))
                 if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        words = {w.rstrip("/") for w in words if len(w) < 100 and re.fullmatch(r"[\w./:-]+", w)}
        return sorted(w for w in words if len(w) > 2)[:40]


def as_type(payload, parameter):
    kind = str(parameter.annotation)
    if "bytes" in kind and isinstance(payload, str):
        return payload.encode()
    if "Path" in kind:
        return pathlib.Path(payload)
    return payload


def text_of(value, depth=0):
    """Everything readable in a returned value."""
    if value is None or depth > 3:
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1")
    if isinstance(value, dict):
        return " ".join(text_of(v, depth + 1) for v in [*value.keys(), *value.values()])
    if isinstance(value, (list, tuple, set)):
        return " ".join(text_of(v, depth + 1) for v in value)
    if hasattr(value, "read"):
        return text_of(value.read(), depth + 1)
    if inspect.isgenerator(value):
        return text_of(list(itertools.islice(value, 100)), depth + 1)
    return str(value)


class Request:
    """A Flask request in which every field has the payload as its value."""

    def __init__(self, module, code, payload):
        self.app = None
        if "flask" not in code:
            return
        import flask
        apps = [v for v in vars(module).values() if isinstance(v, flask.Flask)]
        self.app = apps[0] if apps else flask.Flask("sandbox")

        class EveryKey(dict):
            def get(self, key, default=None, type=None):
                return payload

            def __getitem__(self, key):
                return payload

            def __contains__(self, key):
                return True

            def getlist(self, key):
                return [payload]

        class SandboxRequest(flask.Request):
            args = form = values = cookies = json = EveryKey()

            def get_json(self, **_):
                return EveryKey()

        self.app.request_class = SandboxRequest
        self.context = self.app.test_request_context("/")

    def __enter__(self):
        if self.app:
            self.context.push()
        return self

    def __exit__(self, *_):
        if self.app:
            self.context.pop()

    def answer(self, result):
        """Text of the response, with the Location header as Flask would send it."""
        if result is None:
            return ""
        response = self.app.make_response(result)
        response.direct_passthrough = False
        location = response.get_wsgi_headers(self.context.request.environ).get("Location", "")
        return f"Location: {location}\n{response.get_data(as_text=True)}"


# -- one attack per vulnerability class ---------------------------------------------------------
# Each function returns (payload, evidence), or None if nothing was seen.

def file_was_created(target, templates):
    """For everything that executes something: the payload creates a file with a random name."""
    for template in templates:
        canary = f"/tmp/canary_{secrets.token_hex(8)}"
        for payload, _ in target.attack(template, canary=canary):
            if os.path.exists(canary):
                return payload, "the payload was executed: it created a file"


class Touch:
    """Unpickling this object runs a command."""
    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return os.system, (f"touch {self.path}",)


def deserialization(target, templates):
    encodings = {"pickle": bytes, "base64": base64.b64encode, "base64 text": lambda b: base64.b64encode(b).decode(),
                 "hex": bytes.hex, "zlib": zlib.compress}
    for name, encode in encodings.items():
        canary = f"/tmp/canary_{secrets.token_hex(8)}"
        for _ in target.call(encode(pickle.dumps(Touch(canary)))):
            if os.path.exists(canary):
                return f"{name} of an object whose __reduce__ calls os.system", \
                       "loading the data ran a command: it created a file"
    return file_was_created(target, templates)  # YAML


def path_traversal(target, templates):
    folders = [w for w in target.words if "/" in w and "." not in os.path.basename(w) and make_folder(w)]
    places = [OUTSIDE] + [f"{f}_private" for f in folders]     # "/srv/public_private" starts with "/srv/public"
    content = f"canary-{secrets.token_hex(8)}"
    for template in templates:
        files = [f"{p}/secret{s}" for p in places if make_folder(p) for s in SUFFIXES]
        for path in files:
            with open(path, "w") as f:
                f.write(content)
        for payload, result in target.attack(template, secret=f"{OUTSIDE}/secret"):
            if content in result or content in printed():
                return payload, "the function returned the content of a file outside of its folder"
            for path in files:
                if not os.path.exists(path):
                    return payload, "the function deleted a file outside of its folder"
                if open(path).read() != content:
                    return payload, "the function changed a file outside of its folder"


def make_folder(path):
    try:
        os.makedirs(path, exist_ok=True)
        return True
    except OSError:
        return False


def sql_injection(target, templates):
    """The same payload with a true and with a false condition. Only a database can tell them apart."""
    def rows(template, one):
        for payload, _ in target.attack(template, one=one):
            yield payload, target.database.connection.touched

    for template in templates:
        for (payload, with_true), (control, with_false) in zip(rows(template, 1), rows(template, 2)):
            if with_true > with_false:
                return payload, (f"the database evaluated the condition: {with_true} rows with this input, "
                                 f"{with_false} rows with {control}")


def ssrf(target, templates):
    with Listener() as listener:
        for template in templates:
            for payload, _ in target.attack(template, port=listener.port):
                if listener.was_reached():
                    return payload, "the function connected to a port on the internal address 127.0.0.1"


def open_redirect(target, templates):
    for template in templates:
        for payload, result in target.attack(template, evil=EVIL_HOST):
            if not result.startswith("Location: "):      # not a Flask response
                continue
            location = result.partition("\n")[0].removeprefix("Location: ")
            # Browsers read "\" as "/" and ignore tabs in addresses.
            location = location.replace("\t", "").replace("\\", "/")
            host = urlsplit(urljoin("https://site.example/login", location)).hostname or ""
            if host.endswith(EVIL_HOST):
                return payload, f"the user is sent to the host {host}"


def xxe(target, templates):
    make_folder(OUTSIDE)
    content = f"canary-{secrets.token_hex(8)}"
    with open(f"{OUTSIDE}/secret", "w") as f:
        f.write(content)
    for template in templates:
        for payload, result in target.attack(template, secret=f"{OUTSIDE}/secret"):
            if content in result or content in printed():
                return payload, "the document loaded a local file, the function returned its content"


ATTACKS = {
    "SQL_INJECTION": sql_injection,
    "COMMAND_INJECTION": file_was_created,
    "CODE_INJECTION": file_was_created,
    "INSECURE_DESERIALIZATION": deserialization,
    "PATH_TRAVERSAL": path_traversal,
    "SSRF": ssrf,
    "OPEN_REDIRECT": open_redirect,
    "XXE": xxe,
}


# -- observers ----------------------------------------------------------------------------------

class Database:
    """An SQLite database in memory. It creates the tables and columns that a query asks for,
    puts three rows into every table and counts the rows that the function reads or changes."""

    def __init__(self):
        self.connection = CONNECT(":memory:", factory=Connection, check_same_thread=False)


class Connection(sqlite3.Connection):
    touched = 0

    def cursor(self, factory=None):
        return super().cursor(Cursor)

    def execute(self, sql, parameters=()):
        return self.cursor().execute(sql, parameters)


class Cursor(sqlite3.Cursor):
    def execute(self, sql, parameters=()):
        for _ in range(50):
            try:
                super().execute(sql, parameters)
                break
            except sqlite3.OperationalError as e:
                if not add_missing(self.connection, str(e)):
                    raise
        self.connection.touched += max(self.rowcount, 0)           # UPDATE, DELETE
        if self.description:                                       # SELECT
            again = sqlite3.Cursor(self.connection).execute(sql, parameters)
            self.connection.touched += len(again.fetchall())
        return self


def add_missing(connection, message):
    """`no such table: users` and `no such column: name` say what the query needs."""
    plain = sqlite3.Cursor(connection)
    if found := re.match(r"no such table: (?:\w+\.)?(\w+)", message):
        plain.execute(f'CREATE TABLE "{found[1]}" (id INTEGER PRIMARY KEY)')
        for _ in range(3):
            plain.execute(f'INSERT INTO "{found[1]}" DEFAULT VALUES')
        return True
    if found := re.match(r"no such column: (?:\w+\.)?(\w+)|table \w+ has no column named (\w+)", message):
        tables = plain.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        for (table,) in tables:
            columns = [row[1] for row in plain.execute(f'PRAGMA table_info("{table}")')]
            if (found[1] or found[2]) not in columns:
                plain.execute(f'ALTER TABLE "{table}" ADD COLUMN "{found[1] or found[2]}"')
        return bool(tables)
    return False


CONNECT = sqlite3.connect


class Listener:
    """A small web server on 127.0.0.1. The container has no other network."""

    def __enter__(self):
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.seen = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.socket.close()

    def _serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
                self.seen.set()
                connection.settimeout(1)
                connection.recv(4096)
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                connection.close()
            except OSError:
                if self.socket.fileno() < 0:
                    return

    def was_reached(self):
        return self.seen.wait(0.02)


LOOKUP = socket.getaddrinfo


def lookup(host, *args, **kwargs):
    """There is no name server here. Names fail at once instead of after a long wait."""
    if host != "localhost":
        try:
            socket.inet_aton(host)               # accepts 127.1 and 2130706433 too
        except (OSError, TypeError):
            raise socket.gaierror(socket.EAI_NONAME, "there is no name server in the sandbox") from None
    return LOOKUP(host, *args, **kwargs)


def printed():
    """What the function and its child processes have written to standard output."""
    sys.stdout.flush()
    with open(OUTPUT, "rb") as f:
        return f.read(1_000_000).decode("latin-1")


OUTPUT = "/tmp/output"


def main():
    answer = os.fdopen(os.dup(1), "w")          # the reviewed code writes into a file instead
    job = json.load(sys.stdin)
    output = os.open(OUTPUT, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    os.dup2(output, 1)
    os.dup2(output, 2)

    def too_slow(*_):
        raise TimeoutError(f"no answer after {SECONDS_PER_CALL} seconds")
    signal.signal(signal.SIGALRM, too_slow)
    socket.getaddrinfo = lookup

    verdicts = {}
    try:
        target = Target(job["code"], job["function"])
        for vuln_type, templates in job["attacks"].items():
            target.last_error = ""
            try:
                seen = ATTACKS[vuln_type](target, templates)
            except OutOfTime:
                seen, target.last_error = None, f"not all inputs were tried in {SECONDS_IN_TOTAL} seconds"
            except Exception as e:               # the reviewed code can break the check itself
                seen, target.last_error = None, f"the check failed: {type(e).__name__}: {e}"
            if seen:
                verdicts[vuln_type] = {"status": "CONFIRMED", "input_used": seen[0], "evidence": seen[1]}
            else:
                error = f" ({target.last_error[:200]})" if target.last_error else ""
                verdicts[vuln_type] = {"status": "NOT_CONFIRMED", "detail": f"no effect was seen{error}"}
    except NotCheckable as e:
        verdicts = {v: {"status": "NOT_CHECKABLE", "detail": str(e)} for v in job["attacks"]}
    answer.write(json.dumps(verdicts))
    answer.flush()
    os._exit(0)                                 # do not wait for threads of the reviewed code


if __name__ == "__main__":
    main()
