"""Things that several tests need."""
import json
import textwrap
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src import llm
from src.source import FunctionUnit, split_file


def unit(code: str, name: str = "") -> FunctionUnit:
    """The function with this name, or the last one of the code."""
    units = split_file(textwrap.dedent(code).strip() + "\n")
    return next(u for u in units if u.name == name) if name else units[-1]


def finding(vuln_type: str = "SQL_INJECTION", line: int = 2, severity: str = "HIGH", **more) -> dict:
    """A finding in the format in which a model answers."""
    return {"vuln_type": vuln_type, "severity": severity, "line_start": line, "line_end": line,
            "description": "text of the model", **more}


class FakeModels:
    """Takes the place of both models. An answer can also be an exception."""

    def __init__(self, monkeypatch, openai=(), groq=(), surface=True, is_real=True):
        self.openai, self.groq, self.surface, self.is_real = openai, groq, surface, is_real
        self.asked = Counter()
        self.texts: list[str] = []
        monkeypatch.setattr(llm, "ask_openai", self._ask_openai)
        monkeypatch.setattr(llm, "ask_groq", self._ask_groq)

    def _ask_openai(self, system: str, user: str) -> dict:
        if "has_attack_surface" in system:
            return self._answer("prefilter", user, self.surface, lambda s: {"has_attack_surface": s})
        if "adjudicator" in system:
            return self._answer("adjudicator", user, self.is_real, lambda r: {"is_real": r, "reasoning": "because"})
        return self._answer("openai", user, self.openai, lambda f: {"findings": list(f), "summary": ""})

    def _ask_groq(self, system: str, user: str) -> dict:
        return self._answer("groq", user, self.groq, lambda f: {"findings": list(f), "summary": ""})

    def _answer(self, who, text, value, build) -> dict:
        self.asked[who] += 1
        self.texts.append(text)
        if isinstance(value, Exception):
            raise value
        return build(value)


class FakeServer:
    """A web server on this computer. `answer(method, path, body)` returns the status and the data."""

    def __init__(self, answer):
        self.requests: list[tuple[str, str, dict]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                request = (self.command, self.path.split("?")[0], json.loads(body or b"{}"))
                outer.requests.append(request)
                status, data = answer(*request)
                data = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = handle_request

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def sent(self, method: str) -> list[tuple[str, dict]]:
        return [(path, body) for m, path, body in self.requests if m == method]
