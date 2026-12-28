from flask import abort, redirect, request


def handle_login_redirect():
    """After login, redirect user to their requested page."""
    next_url = request.args.get("next", "/dashboard")
    return redirect(next_url)  # expect: OPEN_REDIRECT


def open_link(target: str):
    """Send the user to a link from a message."""
    return redirect(target)  # expect: OPEN_REDIRECT


# "//evil.example" starts with "/" too, and means another host.
def after_logout():
    """Go back to the page the user came from."""
    target = request.args.get("next", "/")
    if not target.startswith("/"):
        target = "/"
    return redirect(target)  # expect: OPEN_REDIRECT


# "https://evil.example/?example.com" contains the name too.
def leave_site(url: str):
    """Continue to a partner page."""
    if "example.com" not in url:
        abort(400)
    return redirect(url)  # expect: OPEN_REDIRECT


# There is no call of redirect(), only a header.
def old_address():
    """Forward an old address to the new one."""
    return "moved", 302, {"Location": request.args.get("to", "/")}  # expect: OPEN_REDIRECT
