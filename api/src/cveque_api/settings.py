"""The API's settings: the HTTP-only half, loaded from THREAT_* variables.

Host, port, the static site folder, the CORS origins, the allowed Host
names and the body size belong to the server, not to the library. The library's own settings (the snapshot,
the limits, the defaults) ride along as ``lib``, so one object configures the
whole app and ``create_app`` can build the Library from it.

Importing this module reads no environment variable; only ``load_settings``
and ``Settings.from_env`` do.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from cveque_lib.config import (
    ConfigError,
    Settings as LibSettings,
    load_settings as load_lib_settings,
)

_ORIGIN_RE = re.compile(r"^https?://[^/\s:]+(:\d+)?$")

_TRUE_VALUES = {"1", "true", "yes", "on"}

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765  # 8000 is often taken on developer machines
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB, fixed by the API contract


def _env_port(env: dict) -> int:
    """THREAT_PORT: an integer 1 to 65535, the default when unset."""
    raw = env.get("THREAT_PORT")
    if raw is None or not raw.strip():
        return DEFAULT_PORT
    text = raw.strip()
    try:
        value = int(text)
    except ValueError:
        raise ConfigError(
            f"THREAT_PORT: allowed an integer between 1 and 65535, got {text!r}"
        )
    if value < 1 or value > 65535:
        raise ConfigError(
            f"THREAT_PORT: allowed an integer between 1 and 65535, got {text!r}"
        )
    return value


def _env_origins(env: dict) -> tuple:
    raw = env.get("THREAT_CORS_ORIGINS", "")
    origins = tuple(part.strip() for part in raw.split(",") if part.strip())
    for origin in origins:
        # No wildcard; every origin must look like http(s)://host[:port]
        if "*" in origin or not _ORIGIN_RE.fullmatch(origin):
            raise ConfigError(
                "THREAT_CORS_ORIGINS: allowed http(s)://host[:port] origins "
                f"only, no wildcard, got {origin!r}"
            )
    return origins


def _env_hosts(env: dict) -> tuple:
    """THREAT_ALLOWED_HOSTS: comma-separated Host names, plain and
    lowercase. The Host check compares them with the name of a Host
    header, so an entry it could never match simply never passes; no
    value here is refused."""
    raw = env.get("THREAT_ALLOWED_HOSTS", "")
    names = tuple(part.strip().lower() for part in raw.split(",") if part.strip())
    return names


def _env_path(env: dict, name: str):
    raw = env.get(name, "")
    raw = raw.strip() if isinstance(raw, str) else ""
    return Path(raw) if raw else None


def _env_export(env: dict) -> bool:
    """THREAT_EXPORT: the data files written after every refresh and
    served at /data/. The plain API server defaults to off; start.py
    sets it on. Any other value is off, as the library's flags are."""
    raw = env.get("THREAT_EXPORT")
    if raw is None or not raw.strip():
        return False
    return raw.strip().lower() in _TRUE_VALUES


@dataclass
class Settings:
    """The HTTP half of the configuration, plus the library's."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    site_dir: object = None  # Path | None: folder served at / when set
    cors_origins: tuple = ()
    allowed_hosts: tuple = ()  # Host names from THREAT_ALLOWED_HOSTS
    max_body_bytes: int = MAX_BODY_BYTES
    export: bool = False  # the data files at /data/, written after refresh
    lib: LibSettings = field(default_factory=LibSettings)

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Settings":
        """Settings from an environment mapping (default: os.environ)."""
        return load_settings(env)


def load_settings(env: dict | None = None) -> Settings:
    """Build the API Settings from an environment mapping (default: the
    process environment). Raises ConfigError on an unusable value."""
    env = os.environ if env is None else env
    return Settings(
        host=env.get("THREAT_HOST", "").strip() or DEFAULT_HOST,
        port=_env_port(env),
        site_dir=_env_path(env, "THREAT_SITE_DIR"),
        cors_origins=_env_origins(env),
        allowed_hosts=_env_hosts(env),
        export=_env_export(env),
        lib=load_lib_settings(env),
    )