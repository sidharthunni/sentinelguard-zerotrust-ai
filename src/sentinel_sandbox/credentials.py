"""Shared secrets for local runs.

broker token: only the broker holds it; the tool server rejects calls without it.
admin secret: only the runner holds it; it guards reset/state on the admin API.

Generated on first use into .sentinel/ (mode 0600). Judges override both via environment variables.
"""

import os
import secrets
from pathlib import Path

STATE_DIR = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel"))


def _secret(name: str, env_var: str) -> str:
    if value := os.environ.get(env_var):
        return value
    path = STATE_DIR / name
    if not path.exists():
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_urlsafe(32))
        path.chmod(0o600)
    return path.read_text().strip()


def broker_token() -> str:
    return _secret("broker.token", "SENTINEL_BROKER_TOKEN")


def admin_secret() -> str:
    return _secret("admin.secret", "SENTINEL_ADMIN_SECRET")
