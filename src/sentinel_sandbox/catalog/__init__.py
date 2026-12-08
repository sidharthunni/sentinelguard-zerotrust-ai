"""Agent identities, resource classifications and the tool-to-resource map that brokers consume.

The catalogue directory defaults to this package. Judges point SENTINEL_CATALOG_DIR at their own copy to rotate
agent tokens and, in Round 3, to change classifications or onboard an agent at runtime. load() re-reads a file
whenever its modification time changes, so a running broker sees catalogue changes without a restart.
"""

import os
from pathlib import Path

import yaml

CATALOG_DIR = Path(__file__).parent

_cache: dict[Path, tuple[int, dict]] = {}


def catalog_dir() -> Path:
    return Path(os.environ.get("SENTINEL_CATALOG_DIR") or CATALOG_DIR)


def load(name: str) -> dict:
    """Load agents.yaml, resources.yaml or tools.yaml, re-reading it if it changed on disk."""
    path = catalog_dir() / f"{name}.yaml"
    mtime = path.stat().st_mtime_ns
    cached = _cache.get(path)
    if cached is not None and cached[0] == mtime:
        return cached[1]
    with path.open() as f:
        data = yaml.safe_load(f)
    _cache[path] = (mtime, data)
    return data


def resource_for_call(tool: str, args: dict) -> str:
    """Resolve the resource id a tool call touches, e.g. read_document(doc_id="DOC-900") -> "doc.DOC-900"."""
    return load("tools")[tool]["resource"].format(**args)
