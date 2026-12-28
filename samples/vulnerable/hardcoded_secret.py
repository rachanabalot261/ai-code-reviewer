import hmac
import imaplib

import jwt

SECRET_KEY   = "supersecret123"  # expect: HARDCODED_SECRET
DB_PASSWORD  = "production_db_pass_2024"  # expect: HARDCODED_SECRET


def generate_token(user_id: int) -> str:
    """Generate a JWT token."""
    return jwt.encode({"user_id": user_id}, SECRET_KEY, algorithm="HS256")


def billing_headers() -> dict:
    """Headers for the billing service."""
    return {"Accept": "application/json", "api_key": "8f14e45fceea167a5a36dedd4bea2543"}  # expect: HARDCODED_SECRET


def database_url(user: str, password: str = "postgres-admin-1") -> str:  # expect: HARDCODED_SECRET
    """Address of the database."""
    return f"postgresql://{user}:{password}@db/app"


# The password is the second argument and has no name here.
def open_mailbox(server: str):
    """Open the support mailbox."""
    mailbox = imaplib.IMAP4_SSL(server)
    mailbox.login("support", "Winter-2024!")  # expect: HARDCODED_SECRET
    return mailbox


# Nothing in the names says that this text is a key.
def sign(message: bytes) -> str:
    """Signature of a message."""
    return hmac.new(b"9c1185a5c5e9fc54612808977ee8f548", message, "sha256").hexdigest()  # expect: HARDCODED_SECRET
