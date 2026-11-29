"""Read the deployment's JSON secrets once per process."""

import json
import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def load_secrets():
    path = Path(os.getenv("SECRETS_FILE", "secrets.json"))
    try:
        values = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(values, dict):
            raise TypeError
        for key, value in values.items():
            if key == "CONTROL_NODE_TOKENS":
                if not isinstance(value, dict) or not all(
                    isinstance(token, str) and token for token in value.values()
                ):
                    raise TypeError
            elif not isinstance(value, str):
                raise TypeError
    except OSError, ValueError:
        raise SystemExit(
            f"Cannot load secrets from {path}. Check the file and JSON format."
        ) from None
    return values


def secret(key, default=None):
    return load_secrets().get(key, default)


def require_secret(key):
    value = secret(key)
    if not value:
        raise SystemExit(f"Set {key} in secrets.json")
    return value


def telegram_admin_ids():
    return {
        int(value.strip())
        for value in os.getenv("TELEGRAM_ADMIN_IDS", "").split(",")
        if value.strip()
    }
