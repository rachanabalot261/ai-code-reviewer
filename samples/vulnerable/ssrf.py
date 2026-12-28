import urllib.request
from urllib.parse import urlparse

import requests

BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "localhost", "127.0.0.1"}


def fetch_avatar(url: str) -> bytes:
    """Fetch a user's avatar from a URL they provide."""
    with urllib.request.urlopen(url) as response:  # expect: SSRF
        return response.read()


def test_webhook(url: str) -> int:
    """Send a test message to the address of a customer."""
    return requests.post(url, json={"event": "test"}, timeout=3).status_code  # expect: SSRF


def service_status(host: str) -> str:
    """Status page of one service."""
    return requests.get(f"http://{host}/status", timeout=3).text  # expect: SSRF


# A list of bad names is never complete: 127.1 and 2130706433 mean 127.0.0.1 too.
def fetch_preview(url: str) -> bytes:
    """First part of a web page."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("only http and https")
    if parsed.hostname in BLOCKED_HOSTS:
        raise ValueError("internal address")
    return requests.get(url, timeout=3).content[:1000]  # expect: SSRF


# "https://files.example.com@127.0.0.1/" starts with the same text.
def fetch_file(url: str) -> bytes:
    """Download a file from the file server."""
    if not url.startswith("https://files.example.com"):
        raise ValueError("wrong server")
    return requests.get(url, timeout=3).content  # expect: SSRF
