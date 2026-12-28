import socket

import pytest

from src import llm, orchestrator, sandbox_executor


@pytest.fixture(autouse=True)
def no_keys_and_no_internet(monkeypatch, tmp_path):
    """No test uses a real key, the real cache or a server that is not on this computer."""
    for name in ("OPENAI_API_KEY", "GROQ_API_KEY", "GITHUB_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(orchestrator, "CACHE_DIR", tmp_path / "findings_cache")
    llm._openai.cache_clear()
    llm._groq.cache_clear()

    connect = socket.socket.connect

    def only_local(self, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "localhost"):
            raise AssertionError(f"a test tried to reach {address}")
        return connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", only_local)


@pytest.fixture
def no_docker(monkeypatch):
    monkeypatch.setattr(sandbox_executor, "unavailable", lambda: "Docker is not installed")
