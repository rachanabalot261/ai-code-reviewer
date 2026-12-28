import urllib.request
from urllib.parse import quote, urlparse

import requests

ALLOWED_HOSTS = {"images.example.com", "cdn.example.com"}
SERVICES = {"mail": "http://mail.internal:8080", "shop": "http://shop.internal:8080"}


def fetch_avatar(url: str) -> bytes:
    """Fetch a user's avatar from a URL they provide."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("this host is not allowed")
    with urllib.request.urlopen(url) as response:
        return response.read()


def user_profile(name: str) -> dict:
    """Public profile of a user."""
    return requests.get(f"https://api.example.com/users/{quote(name)}", timeout=3).json()


def service_status(name: str) -> str:
    """Status page of one service."""
    return requests.get(SERVICES[name] + "/status", timeout=3).text


def search(term: str) -> dict:
    """Search results for a term."""
    return requests.get("https://api.example.com/search", params={"q": term}, timeout=3).json()
