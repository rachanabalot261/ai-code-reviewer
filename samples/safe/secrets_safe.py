import os
from getpass import getpass
from pathlib import Path

import jwt

TOKEN_URL = "https://auth.example.com/oauth/token"
PASSWORD_FIELD = "password_hash"
MISSING_SECRET = "Set the variable JWT_SECRET_KEY before you start."


def generate_token(user_id: int) -> str:
    """Generate a JWT token."""
    secret = os.environ["JWT_SECRET_KEY"]
    return jwt.encode({"user_id": user_id}, secret, algorithm="HS256")


def ask_password() -> str:
    """Ask for the password of the database."""
    password = getpass("Password: ")
    return password


def read_api_key() -> str:
    """Key of the billing service."""
    api_key = Path("/run/secrets/billing_api_key").read_text().strip()
    return api_key


def password_column(row: dict) -> str:
    """Stored hash of the password."""
    return row[PASSWORD_FIELD]
