import base64
import io
import json
import pickle
from pickle import loads as unpack

import yaml

SERIALIZERS = {"json": json, "pickle": pickle}


def load_user_session(session_data: str) -> dict:
    """Load user session from cookie value."""
    raw = base64.b64decode(session_data)
    return pickle.loads(raw)  # expect: INSECURE_DESERIALIZATION


def load_settings(text: str) -> dict:
    """Settings from a YAML text."""
    return yaml.load(text, Loader=yaml.Loader)  # expect: INSECURE_DESERIALIZATION


def read_job(body: bytes):
    """Job description from a queue message."""
    return unpack(body)  # expect: INSECURE_DESERIALIZATION


def restore_state(blob: bytes):
    """State of the application from a file upload."""
    return pickle.Unpickler(io.BytesIO(blob)).load()  # expect: INSECURE_DESERIALIZATION


# The module is chosen while the program runs. Its name does not stand next to loads().
def decode_message(kind: str, body: bytes):
    """Content of a message in one of the supported formats."""
    return SERIALIZERS[kind].loads(body)  # expect: INSECURE_DESERIALIZATION
