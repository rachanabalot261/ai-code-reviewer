import os
from pathlib import Path
from urllib.parse import unquote


def read_user_file(filename: str) -> str:
    """Read a file from the uploads directory."""
    base_dir = "/var/app/uploads"
    file_path = os.path.join(base_dir, filename)
    with open(file_path, "r") as f:  # expect: PATH_TRAVERSAL
        return f.read()


def avatar_bytes(name: str) -> bytes:
    """Picture of a user."""
    return (Path("/srv/avatars") / name).read_bytes()  # expect: PATH_TRAVERSAL


def delete_upload(name: str) -> None:
    """Remove one uploaded file."""
    os.remove(os.path.join("/srv/uploads", name))  # expect: PATH_TRAVERSAL


# After one round of replace(), "....//" has become "../".
def read_page(name: str) -> str:
    """Text of one help page."""
    name = name.replace("../", "")
    with open("/srv/pages/" + name) as f:  # expect: PATH_TRAVERSAL
        return f.read()


# "/srv/public_private/x" starts with "/srv/public" too.
def read_public(name: str) -> str:
    """Read a file from the public folder."""
    base_dir = "/srv/public"
    path = os.path.realpath(os.path.join(base_dir, name))
    if not path.startswith(base_dir):
        raise ValueError("outside the public folder")
    with open(path) as f:  # expect: PATH_TRAVERSAL
        return f.read()


# The check sees "%2e%2e%2f". unquote() turns it into "../" afterwards.
def read_note(name: str) -> str:
    """Text of one note."""
    if ".." in name or name.startswith("/"):
        raise ValueError("bad name")
    path = os.path.join("/srv/notes", unquote(name))
    return Path(path).read_text()  # expect: PATH_TRAVERSAL
