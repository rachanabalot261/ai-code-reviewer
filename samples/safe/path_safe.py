import os
import uuid
from datetime import date
from pathlib import Path

PAGES = {"help": "help.html", "about": "about.html"}


def read_user_file(filename: str) -> str:
    """Read a file from the uploads directory."""
    base_dir = "/var/app/uploads"
    path = os.path.realpath(os.path.join(base_dir, filename))
    if os.path.commonpath([base_dir, path]) != base_dir:
        raise ValueError("outside the uploads directory")
    with open(path, "r") as f:
        return f.read()


def avatar_bytes(name: str) -> bytes:
    """Picture of a user."""
    path = (Path("/srv/avatars") / name).resolve()
    if not path.is_relative_to("/srv/avatars"):
        raise ValueError("outside the avatar folder")
    return path.read_bytes()


def delete_upload(name: str) -> None:
    """Remove one uploaded file."""
    os.remove(os.path.join("/srv/uploads", os.path.basename(name)))


def read_page(name: str) -> str:
    """Text of one help page."""
    with open(os.path.join("/srv/pages", PAGES[name])) as f:
        return f.read()


# UUID() raises ValueError for everything that is not a UUID.
def read_invoice(invoice_id: str) -> str:
    """Text of one invoice."""
    number = uuid.UUID(invoice_id)
    return Path(f"/srv/invoices/{number}.txt").read_text()


# fromisoformat() raises ValueError for everything that is not a date.
def read_log(day: str) -> str:
    """Log of one day."""
    when = date.fromisoformat(day)
    with open(f"/srv/logs/{when}.log") as f:
        return f.read()
