import ast
import hmac
import json
import os
import pickle

import yaml


def load_user_session(session_data: str) -> dict:
    """Load user session from cookie value."""
    try:
        data = json.loads(session_data)
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def load_settings(text: str) -> dict:
    """Settings from a YAML text."""
    return yaml.safe_load(text)


def load_plugin_settings(text: str) -> dict:
    """Settings of a plugin from a YAML text."""
    return yaml.load(text, Loader=yaml.SafeLoader)


def parse_point(text: str) -> tuple:
    """A point like (1, 2)."""
    return ast.literal_eval(text)


# The bytes come from dumps() in the same line.
def copy_of(value):
    """Independent copy of a value."""
    return pickle.loads(pickle.dumps(value))


# Only somebody who knows the key can write a message that gets to loads().
def read_job(body: bytes, signature: str):
    """Job description from a signed queue message."""
    expected = hmac.new(os.environ["QUEUE_KEY"].encode(), body, "sha256").hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError("wrong signature")
    return pickle.loads(body)
