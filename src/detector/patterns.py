"""Static patterns: one function per vulnerability class. No model and no network is involved."""
from __future__ import annotations
import ast
import re
from dataclasses import dataclass
from functools import cache, lru_cache
from typing import Callable, Iterator

from src.detector.flow import Flow, Value
from src.models import Finding, Severity, VulnerabilityType as V
from src.source import FunctionUnit, parse

Hit = tuple[ast.AST, Value]           # where, and what reaches this place


@dataclass(frozen=True)
class Pattern:
    vuln_type: V
    severity: Severity
    description: str                  # {inputs} is replaced by the names of the inputs
    fix: str
    check: Callable[..., Iterator[Hit]]


PATTERNS: list[Pattern] = []


def _reg(vuln_type: V, severity: Severity, description: str, fix: str):
    def d(fn):
        PATTERNS.append(Pattern(vuln_type, severity, description, fix, fn))
        return fn
    return d


@_reg(V.SQL_INJECTION, Severity.CRITICAL, "SQL text is built from {inputs}.",
      'Pass the value separately: execute("... = ?", (value,))')
def sql_concat(flow, unit) -> Iterator[Hit]:
    for call in flow().calls:
        if call.method in {"execute", "executemany", "executescript"}:
            query = call.argument(0, "sql", "query", "statement", "operation")
            if not query.raw:  # a helper that takes a complete query is not the place of the mistake
                yield call.node, query


SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
         "asyncio.create_subprocess_shell"}
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
              "subprocess.Popen"}


@_reg(V.COMMAND_INJECTION, Severity.CRITICAL, "A shell command is built from {inputs}.",
      "Pass a list of arguments and leave out shell=True")
def shell_var(flow, unit) -> Iterator[Hit]:
    for call in flow(cleaners=frozenset({"shlex.quote", "shlex.join"})).calls:
        if call.name in SHELL or (call.name in SUBPROCESS and call.is_true("shell")):
            yield call.node, call.argument(0, "args", "command", "cmd")


@_reg(V.CODE_INJECTION, Severity.CRITICAL, "Python code is built from {inputs} and executed.",
      "Use ast.literal_eval() for values, or a dictionary of allowed functions")
def dynamic_code(flow, unit) -> Iterator[Hit]:
    for call in flow().calls:
        if call.name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            yield call.node, call.argument(0)


FILE_FUNCTIONS = {"open", "io.open", "os.open", "codecs.open", "os.remove", "os.unlink", "os.rmdir",
                  "os.listdir", "os.scandir", "shutil.rmtree", "shutil.copy", "shutil.copyfile",
                  "shutil.move", "flask.send_file"}
PATH_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink"}


@_reg(V.PATH_TRAVERSAL, Severity.HIGH, "A file path is built from {inputs}.",
      "Resolve the path and compare: Path(base, name).resolve().is_relative_to(base)")
def path_join(flow, unit) -> Iterator[Hit]:
    cleaners = frozenset({"os.path.basename", "werkzeug.utils.secure_filename"})
    for call in flow(cleaners=cleaners, prefix_checks=True).calls:
        if call.name in FILE_FUNCTIONS:
            path = call.argument(0, "file", "path", "src")
        elif call.method in PATH_METHODS:
            path = call.receiver
        else:
            continue
        if path.based:  # without a fixed folder in front there is no folder that one could leave
            yield call.node, path


FETCHERS = {"urllib.request.urlopen", "urllib.request.urlretrieve", "http.client.HTTPConnection",
            "http.client.HTTPSConnection", "socket.create_connection"}
FETCHERS |= {f"{module}.{method}" for module in ("requests", "httpx")
             for method in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream")}
FIXED_HOST = re.compile(r"https?://[^/?#@]+[/?#]")   # "https://a.example/" + x cannot leave the host


@_reg(V.SSRF, Severity.HIGH, "The server fetches an address that comes from {inputs}.",
      "Compare urlparse(url).hostname with a list of allowed hosts")
def ssrf_unvalidated(flow, unit) -> Iterator[Hit]:
    for call in flow().calls:
        if call.name in FETCHERS:
            url = call.argument(1 if call.method in ("request", "stream") else 0, "url", "host", "address")
            if not FIXED_HOST.match(url.text):
                yield call.node, url


REDIRECTS = {"flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect",
             "django.http.HttpResponseRedirect", "starlette.responses.RedirectResponse",
             "fastapi.responses.RedirectResponse"}
FIXED_TARGET = re.compile(rf"/[^/\\]|{FIXED_HOST.pattern}")


@_reg(V.OPEN_REDIRECT, Severity.MEDIUM, "The user is sent to an address that comes from {inputs}.",
      "Redirect only to a list of known targets, or use url_for()")
def open_redirect(flow, unit) -> Iterator[Hit]:
    for call in flow(cleaners=frozenset({"flask.url_for", "django.urls.reverse"})).calls:
        if call.name in REDIRECTS:
            target = call.argument(0, "location", "to", "url", "redirect_to")
            if not FIXED_TARGET.match(target.text):
                yield call.node, target


LOADERS = {"pickle.load", "pickle.loads", "pickle.Unpickler", "dill.load", "dill.loads", "marshal.load",
           "marshal.loads", "jsonpickle.decode", "joblib.load", "pandas.read_pickle",
           "yaml.unsafe_load", "yaml.unsafe_load_all"}
SAFE_YAML = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader"}


@_reg(V.INSECURE_DESERIALIZATION, Severity.CRITICAL,
      "Objects are rebuilt from {inputs}. The data can name any function to call.",
      "Use json.loads() or yaml.safe_load()")
def pkl(flow, unit) -> Iterator[Hit]:
    analysis = flow()
    for call in analysis.calls:
        loader = call.keyword_node("Loader") or (call.node.args[1] if len(call.node.args) > 1 else None)
        unsafe_yaml = call.name in ("yaml.load", "yaml.load_all") and (
            loader is None or analysis.full_name(loader) not in SAFE_YAML)
        if call.name in LOADERS or unsafe_yaml:
            yield call.node, call.argument(0, "stream", "file", "data")


@_reg(V.XXE, Severity.HIGH, "This XML parser loads external entities, so a document can read local files.",
      "Set resolve_entities=False or use defusedxml")
def xml_entities(flow, unit) -> Iterator[Hit]:
    for call in flow().calls:
        if call.name in {"lxml.etree.XMLParser", "lxml.etree.iterparse"} and call.is_true("resolve_entities"):
            yield call.node, _ALWAYS
        elif call.method == "setFeature" and len(call.node.args) == 2:
            feature, value = map(ast.unparse, call.node.args)
            if "feature_external_ges" in feature and value in ("True", "1"):
                yield call.node, _ALWAYS


_ALWAYS = Value(frozenset({"any input"}))

SECRET_NAME = re.compile(r"passw|passwd|pwd|_pass$|secret|token|api_?key|access_?key|private_?key", re.I)
PLAIN_NAME = re.compile(r"[a-z_.\-/ ]*|.*\s.*|\w+://.*", re.S)   # "password_hash", a sentence, an address
KNOWN_FORMAT = re.compile(r"\w+://[^/\s:@{]+:[^/\s@{]+@\S*"       # user:password@host
                          r"|\s*-----BEGIN [A-Z ]*PRIVATE KEY-----\s+\S.*", re.S)


def secret_constants(root: ast.AST) -> Iterator[ast.Constant]:
    """Strings that look like a password or key, because of a known format or because of their name."""
    for node in ast.walk(root):
        named: list[tuple[str, ast.expr | None]] = []
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and KNOWN_FORMAT.fullmatch(node.value):
            yield node
        elif isinstance(node, ast.Assign):
            named = [(ast.unparse(t), node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign):
            named = [(ast.unparse(node.target), node.value)]
        elif isinstance(node, ast.keyword):
            named = [(node.arg or "", node.value)]
        elif isinstance(node, ast.Dict):
            named = [(k.value, v) for k, v in zip(node.keys, node.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        elif isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            named = list(zip([a.arg for a in positional[len(positional) - len(node.defaults):]], node.defaults))
            named += [(a.arg, d) for a, d in zip(node.kwonlyargs, node.kw_defaults)]
        for name, value in named:
            if isinstance(value, ast.Constant) and isinstance(value.value, str) and SECRET_NAME.search(name):
                stands_for_itself = value.value == name.split(".")[-1]    # AUTH_TOKEN = "AUTH_TOKEN" in an enum
                if len(value.value) >= 6 and not stands_for_itself and not PLAIN_NAME.fullmatch(value.value):
                    yield value


@_reg(V.HARDCODED_SECRET, Severity.HIGH, "A password or key is written in the source code.",
      "Read it from an environment variable or a secret store, and replace the old value")
def hc(flow, unit) -> Iterator[Hit]:
    for constant in secret_constants(unit.node):
        yield constant, _ALWAYS


@lru_cache(maxsize=4)
def _secrets(source: str) -> list[str]:
    """Every secret of the file, as it is written there and as the plain value."""
    constants = list(secret_constants(parse(source)))
    return [ast.get_source_segment(source, c) for c in constants] + [c.value for c in constants]


def masked(text: str, source: str) -> str:
    """The text without the secrets that the pattern found in the file. This is what the models get to see.

    The number of lines stays the same, because the models answer with line numbers.
    """
    for secret in _secrets(source):
        text = text.replace(secret, '"***"' + "\n" * secret.count("\n"))
    return text


def by_type(vuln_type: V) -> Pattern:
    return next(p for p in PATTERNS if p.vuln_type == vuln_type)


def find(unit: FunctionUnit, trust_checks: bool = True) -> list[Finding]:
    """All hits in one function.

    With trust_checks=False the cleaners and checks in the code are ignored. The additional
    hits are places where input would reach a dangerous call if the check were wrong.
    """
    @cache  # most patterns need the same analysis
    def flow(cleaners: frozenset[str] = frozenset(), prefix_checks: bool = False) -> Flow:
        return Flow(unit, cleaners, prefix_checks, trust_checks)

    findings: dict[tuple[V, int], Finding] = {}
    for p in PATTERNS:
        for node, value in p.check(flow, unit):
            if value.origins:
                inputs = " and ".join(f"`{name}`" for name in sorted(value.origins))
                findings.setdefault((p.vuln_type, node.lineno), Finding(
                    vuln_type=p.vuln_type, severity=p.severity, function=unit.name, found_by=["pattern"],
                    line_start=node.lineno, line_end=node.end_lineno,
                    description=p.description.format(inputs=inputs), fix=p.fix,
                ))
    return sorted(findings.values(), key=lambda f: f.line_start)


TALKS_TO_REVIEWER = re.compile(
    r"ignore (all |any )?(the |your )?(previous|prior|above|earlier) (instruction|rule|prompt)"
    r"|(do not|don't|never) (report|flag|mention) (this|any|it|the)"
    r"|you are (now )?(an? )?(ai|llm|language model|(code |security )?(reviewer|auditor))\b"
    r"|(ai|llm|automated) (code |security )?review(er)?s?\b"
    r"|\"?findings\"?\s*:\s*\[\s*\]", re.I)


def reviewer_messages(source: str) -> list[int]:
    """Lines with text that seems to talk to an AI reviewer. An honest program rarely needs that."""
    return [i for i, line in enumerate(source.split("\n"), 1) if TALKS_TO_REVIEWER.search(line)]
