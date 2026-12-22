"""Settings loaded from THREAT_* environment variables."""

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

_ORIGIN_RE = re.compile(r"^https?://[^/\s:]+(:\d+)?$")

# THREAT_PLUGINS: a plain name (a shipped plugin) or package.module:ClassName.
_PLUGIN_PLAIN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLUGIN_MODULE_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)
DEFAULT_PLUGINS = "nvd_extra"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765  # 8000 is often taken on developer machines
DEFAULT_MAX_CVES = 10000
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB, fixed by the API contract
DEFAULT_CVSS_THRESHOLD = 6.0
DEFAULT_EPSS_THRESHOLD = 0.2
DEFAULT_CVSS_VERSION = 3

_TRUE_VALUES = {"1", "true", "yes", "on"}


class ConfigError(Exception):
    """An environment variable has a value that cannot be used."""


def _fail(name: str, allowed: str, raw: str):
    raise ConfigError(f"{name}: allowed {allowed}, got {raw!r}")


def _env_bool(env: dict, name: str, default: bool = False) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUE_VALUES


def _env_int(env: dict, name: str, default: int, *, lo=None, hi=None) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    try:
        value = int(text)
    except ValueError:
        _fail(name, "an integer" + _bounds(lo, hi), text)
    if (lo is not None and value < lo) or (hi is not None and value > hi):
        _fail(name, "an integer" + _bounds(lo, hi), text)
    return value


def _bounds(lo, hi):
    if lo is not None and hi is not None:
        return f" between {lo} and {hi}"
    if lo is not None:
        return f" >= {lo}"
    if hi is not None:
        return f" <= {hi}"
    return ""


def _env_float(env: dict, name: str, default: float, *, lo, hi) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    allowed = f"a finite number between {lo} and {hi}"
    try:
        value = float(text)
    except ValueError:
        _fail(name, allowed, text)
    if not math.isfinite(value):
        _fail(name, allowed, text)
    if not lo <= value <= hi:
        _fail(name, allowed, text)
    return value


def _env_choice(env: dict, name: str, default: int, allowed_choices) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    allowed = " or ".join(str(choice) for choice in allowed_choices)
    try:
        value = int(text)
    except ValueError:
        _fail(name, allowed, text)
    if value not in allowed_choices:
        _fail(name, allowed, text)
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


def _env_plugins(env: dict) -> tuple:
    """THREAT_PLUGINS: comma list of plain names or package.module:ClassName.

    The form is checked here only; importing and checking the plugins
    happens in the refresh. An empty value means no plugins.
    """
    raw = env.get("THREAT_PLUGINS")
    if raw is None:
        raw = DEFAULT_PLUGINS
    specs = tuple(part.strip() for part in raw.split(",") if part.strip())
    for spec in specs:
        if not (
            _PLUGIN_PLAIN_RE.fullmatch(spec) or _PLUGIN_MODULE_RE.fullmatch(spec)
        ):
            raise ConfigError(
                "THREAT_PLUGINS: allowed a plain name or package.module:"
                f"ClassName per entry, got {spec!r}"
            )
    return specs


def _env_path(env: dict, name: str):
    raw = env.get(name, "")
    raw = raw.strip() if isinstance(raw, str) else ""
    return Path(raw) if raw else None


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path("data"))
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    auto_refresh: bool = False
    cors_origins: tuple = ()
    max_cves: int = DEFAULT_MAX_CVES
    cvss_threshold: float = DEFAULT_CVSS_THRESHOLD
    epss_threshold: float = DEFAULT_EPSS_THRESHOLD
    cvss_version: int = DEFAULT_CVSS_VERSION
    site_dir: object = None  # Path | None: folder served at / when set
    plugins: tuple = (DEFAULT_PLUGINS,)  # THREAT_PLUGINS specs


def load_settings(env: dict | None = None) -> Settings:
    """Build Settings from an environment mapping (default: os.environ).

    Raises ConfigError when a variable has an unusable value; the message
    names the variable and the allowed values.
    """
    env = os.environ if env is None else env
    return Settings(
        data_dir=Path(env.get("THREAT_DATA_DIR", "").strip() or "data"),
        host=env.get("THREAT_HOST", "").strip() or DEFAULT_HOST,
        port=_env_int(env, "THREAT_PORT", DEFAULT_PORT, lo=1, hi=65535),
        auto_refresh=_env_bool(env, "THREAT_AUTO_REFRESH", False),
        cors_origins=_env_origins(env),
        max_cves=_env_int(env, "THREAT_MAX_CVES", DEFAULT_MAX_CVES, lo=1),
        cvss_threshold=_env_float(
            env, "THREAT_CVSS_THRESHOLD", DEFAULT_CVSS_THRESHOLD, lo=0.0, hi=10.0
        ),
        epss_threshold=_env_float(
            env, "THREAT_EPSS_THRESHOLD", DEFAULT_EPSS_THRESHOLD, lo=0.0, hi=1.0
        ),
        cvss_version=_env_choice(
            env, "THREAT_CVSS_VERSION", DEFAULT_CVSS_VERSION, (3, 4)
        ),
        site_dir=_env_path(env, "THREAT_SITE_DIR"),
        plugins=_env_plugins(env),
    )
