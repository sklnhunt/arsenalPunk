"""Configuration loading: tools.yaml, profiles.yaml, and per-engagement scope.yaml."""
from __future__ import annotations
import os
from pathlib import Path
import yaml

# Base directory holding config/ and wordlists/.
# Resolution order:
#   1. ARSENAL_BASE env var (set this if you `pipx install .` the package)
#   2. the source tree (works when run in place or via `pip install -e .`)
def base_dir() -> Path:
    env = os.environ.get("ARSENAL_BASE")
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parent.parent


PKG_ROOT = base_dir()
CONFIG_DIR = PKG_ROOT / "config"


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"missing config file: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_tools() -> dict:
    return _load_yaml(CONFIG_DIR / "tools.yaml")


def load_profiles() -> dict:
    return _load_yaml(CONFIG_DIR / "profiles.yaml")


def engagements_root() -> Path:
    """Where engagement folders live. Override with ARSENAL_HOME."""
    root = os.environ.get("ARSENAL_HOME")
    if root:
        return Path(root).expanduser()
    return Path.home() / "engagements"


def engagement_dir(name: str) -> Path:
    return engagements_root() / name


def load_scope(name: str) -> dict:
    path = engagement_dir(name) / "scope.yaml"
    if not path.exists():
        raise FileNotFoundError(
            f"no engagement '{name}' (expected {path}). Run: arsenal init {name} ..."
        )
    return _load_yaml(path)


def resolve_path(p: str) -> Path:
    """Resolve a path that may be relative to the base dir (e.g. wordlists/...).
    Falls back to the current working directory if not found under the base dir."""
    pp = Path(p).expanduser()
    if pp.is_absolute():
        return pp
    primary = base_dir() / pp
    if primary.exists():
        return primary
    cwd = Path.cwd() / pp
    return cwd if cwd.exists() else primary


def keys_path() -> Path:
    """Where the external-intelligence API keys live. Outside the repo, like the
    engagements. ARSENAL_KEYS overrides it (tests, or a key file kept elsewhere)."""
    override = os.environ.get("ARSENAL_KEYS")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "arsenal" / "keys.yaml"


def load_keys() -> dict:
    """The external-intelligence keys, or an empty mapping when the file is absent.
    Values are never printed by arsenal; surface.py only asks whether a provider's
    fields are present and uses them in the request that needs them."""
    path = keys_path()
    if not path.exists():
        return {}
    keys = _load_yaml(path)
    if not isinstance(keys, dict):
        raise ValueError(f"{path} must hold a mapping of provider names to keys")
    return keys
