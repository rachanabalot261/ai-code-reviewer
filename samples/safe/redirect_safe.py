from urllib.parse import urlparse

from flask import Flask, redirect, request, url_for

app = Flask(__name__)
ALLOWED_HOSTS = {"example.com", "www.example.com"}
SECTIONS = {"news": "/news", "shop": "https://shop.example.com/"}


@app.route("/users/<name>")
def profile(name: str) -> str:
    """Page of a user."""
    return "profile"


def handle_login_redirect():
    """After login, redirect user to their requested page."""
    next_url = request.args.get("next", "/dashboard")
    parsed = urlparse(next_url)
    if parsed.scheme != "https" or parsed.netloc not in ALLOWED_HOSTS:
        next_url = "/dashboard"
    return redirect(next_url)


def open_profile(name: str):
    """Go to the page of a user."""
    return redirect(url_for("profile", name=name))


def open_section(key: str):
    """Go to one part of the site."""
    return redirect(SECTIONS.get(key, "/"))


def after_logout():
    """Go back to the page the user came from."""
    target = request.args.get("next", "/")
    if target not in {"/", "/goodbye"}:
        target = "/"
    return redirect(target)
