"""The plugin interface: Metric, Plugin, check_plugin and clean_value.

A plugin adds values per CVE ("CISA says: exploited", "3 Metasploit
modules"). Plugins run only while the snapshot is refreshed and write into
it; requests read the snapshot and never load or run plugin code.

A plugin implements exactly one of the three methods:

- ``rows(ctx)``: its own download. Yields ``(cve_id, {metric id: value})``
  and replaces everything it wrote before.
- ``nvd_values(cve)``: values from one NVD CVE object. Returns
  ``{metric id: value}`` for that one CVE.
- ``record_rows(ctx)``: its own download. Yields ``(kind, cve_id, key,
  value)`` records (see ``records.py``) and replaces everything it wrote
  before. It declares the kinds in ``records``; ``metrics`` may be empty.
"""

import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .. import sources
from . import records as records_module

# Ids follow one rule, for plugins and for metrics:
ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")

TYPES = ("number", "percent", "date", "flag", "category", "text")

# The facts a CVE gets in GET /score and GET /cves/{id} (the table of
# GET /environment). A metric may answer one of them: it declares ``fact``
# and the facts module asks "which metrics answer this question?", so the
# facts never name a plugin. The type must fit the fact. ``exploit`` is a
# flag that is true or null, never false: nobody can say there is none.
FACTS = ("automatable", "impact", "network", "weakness", "exploit")
FACT_TYPES = {
    "automatable": "flag",
    "impact": "category",
    "network": "flag",
    "weakness": "text",
    "exploit": "flag",
}

MAX_METRICS = 20
LABEL_MAX = 40
HELP_MAX = 200
TEXT_MAX = 200

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Control characters (C0, DEL, C1) are removed from text values.
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f]")

# The only characters UTF-8 cannot encode are lone surrogates; replace them
# with U+FFFD, the same rule service._utf8_safe follows.
_SURROGATE_RE = re.compile("[\ud800-\udfff]")

_SCOPES = ("rows", "nvd_values", "record_rows")

# The signed 64-bit range SQLite stores integers in.
_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1


class PluginError(Exception):
    """A plugin is not usable; the refresh logs one line and goes on."""


@dataclass(frozen=True)
class Metric:
    """One value a plugin adds per CVE.

    ``id`` is stored and shown as "<plugin id>.<metric id>". ``label`` is
    for menus (up to 40 characters). ``type`` is one of TYPES. ``scale`` is
    "linear" or "log", only for number (default linear). ``values`` is only
    for category: ((value, label), ...) ordered from low to high. ``fact``
    is the fact of the decision table this metric answers ("automatable",
    "impact", "network", "weakness" or "exploit"), or None; the type must
    fit it.
    """

    id: str
    label: str
    type: str
    help: str = ""
    scale: str | None = None
    values: tuple = ()
    fact: str | None = None


class Plugin:
    """Base class for plugins. Subclasses set the attributes below and
    implement exactly one of rows(), nvd_values() or record_rows()."""

    id = ""
    name = ""
    description = ""
    url = None
    licence = ""
    version = 1  # raise it when the values of all CVEs must be worked out again
    metrics: tuple = ()
    records: tuple = ()  # the record kinds record_rows() writes
    refresh_hours: int | None = None  # skip a refresh when the data is younger

    def rows(self, ctx):
        """Yield (cve_id, {metric id: value}); replaces all previous values."""
        raise NotImplementedError("this plugin uses nvd_values()")

    def nvd_values(self, cve):
        """Return {metric id: value} for one NVD CVE object."""
        raise NotImplementedError("this plugin uses rows()")

    def record_rows(self, ctx):
        """Yield (kind, cve_id, key, value) records; replaces all previous
        records of the plugin."""
        raise NotImplementedError("this plugin uses rows()")


def uses_rows(plugin) -> bool:
    """True when the subclass implements rows() (not nvd_values())."""
    return type(plugin).rows is not Plugin.rows


def uses_records(plugin) -> bool:
    """True when the subclass implements record_rows()."""
    return type(plugin).record_rows is not Plugin.record_rows


def check_plugin(plugin) -> None:
    """Raise PluginError with one clear sentence when the plugin is unusable."""
    if not isinstance(plugin, Plugin):
        raise PluginError("plugin is not a Plugin instance")
    if not isinstance(plugin.id, str) or not ID_RE.fullmatch(plugin.id):
        raise PluginError(
            f"plugin id must match ^[a-z][a-z0-9_]{{1,31}}$, got {plugin.id!r}"
        )
    if not isinstance(plugin.name, str) or not plugin.name.strip():
        raise PluginError(f"plugin {plugin.id}: name is required")
    if not isinstance(plugin.description, str):
        raise PluginError(f"plugin {plugin.id}: description must be text")
    if not isinstance(plugin.licence, str):
        raise PluginError(f"plugin {plugin.id}: licence must be text")
    if plugin.url is not None and (
        not isinstance(plugin.url, str) or not plugin.url.startswith("https://")
    ):
        raise PluginError(f"plugin {plugin.id}: url must be https, got {plugin.url!r}")

    implemented = [scope for scope in _SCOPES
                   if getattr(type(plugin), scope) is not getattr(Plugin, scope)]
    if len(implemented) != 1:
        raise PluginError(
            f"plugin {plugin.id}: must implement exactly one of rows(), "
            f"nvd_values() or record_rows(), implements "
            f"{', '.join(implemented) or 'none'}"
        )

    declared = tuple(plugin.records)
    if uses_records(plugin):
        if not declared:
            raise PluginError(
                f"plugin {plugin.id}: record_rows() needs the record kinds "
                "declared in records"
            )
        for kind_id in declared:
            if not isinstance(kind_id, str) or records_module.kind(kind_id) is None:
                raise PluginError(
                    f"plugin {plugin.id}: unknown record kind {kind_id!r}"
                )
    elif declared:
        raise PluginError(
            f"plugin {plugin.id}: declares records but does not implement "
            "record_rows()"
        )

    metrics = tuple(plugin.metrics)
    minimum = 0 if uses_records(plugin) else 1
    if not minimum <= len(metrics) <= MAX_METRICS:
        raise PluginError(
            f"plugin {plugin.id}: must define {minimum} to {MAX_METRICS} "
            f"metrics, got {len(metrics)}"
        )
    seen = set()
    for metric in metrics:
        if not isinstance(metric, Metric):
            raise PluginError(
                f"plugin {plugin.id}: every metric must be a Metric instance"
            )
        if not isinstance(metric.id, str) or not ID_RE.fullmatch(metric.id):
            raise PluginError(
                f"plugin {plugin.id}: metric id must match "
                f"^[a-z][a-z0-9_]{{1,31}}$, got {metric.id!r}"
            )
        if metric.id in seen:
            raise PluginError(f"plugin {plugin.id}: duplicate metric id {metric.id!r}")
        seen.add(metric.id)
        if metric.type not in TYPES:
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: unknown type "
                f"{metric.type!r}, allowed {' | '.join(TYPES)}"
            )
        if metric.fact is not None:
            if metric.fact not in FACTS:
                raise PluginError(
                    f"plugin {plugin.id}, metric {metric.id}: unknown fact "
                    f"{metric.fact!r}, allowed {' | '.join(FACTS)}"
                )
            if metric.type != FACT_TYPES[metric.fact]:
                raise PluginError(
                    f"plugin {plugin.id}, metric {metric.id}: fact "
                    f"{metric.fact!r} needs type {FACT_TYPES[metric.fact]!r}, "
                    f"got {metric.type!r}"
                )
        if not isinstance(metric.label, str) or not 1 <= len(metric.label) <= LABEL_MAX:
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: label must be "
                f"1 to {LABEL_MAX} characters"
            )
        if not isinstance(metric.help, str) or len(metric.help) > HELP_MAX:
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: help must be at most "
                f"{HELP_MAX} characters"
            )
        if metric.type == "category" and not metric.values:
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: a category needs "
                "values ((value, label), ...)"
            )
        if metric.type == "category":
            for pair in metric.values:
                if (
                    not isinstance(pair, tuple)
                    or len(pair) != 2
                    or not isinstance(pair[0], str)
                    or not isinstance(pair[1], str)
                ):
                    raise PluginError(
                        f"plugin {plugin.id}, metric {metric.id}: values must be "
                        "(value, label) pairs of text"
                    )
        if metric.scale is not None and metric.type != "number":
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: scale is only for "
                "number metrics"
            )
        if metric.scale is not None and metric.scale not in ("linear", "log"):
            raise PluginError(
                f"plugin {plugin.id}, metric {metric.id}: scale must be "
                f"'linear' or 'log', got {metric.scale!r}"
            )

    hours = plugin.refresh_hours
    if hours is not None and (
        not isinstance(hours, int) or isinstance(hours, bool) or hours < 1
    ):
        raise PluginError(
            f"plugin {plugin.id}: refresh_hours must be null or a positive "
            f"number of hours, got {hours!r}"
        )


def _clean_real(value, kind: str):
    """A number or percent value: finite, and ints inside the signed 64-bit
    range SQLite stores. An int too large for a float (OverflowError) or
    outside that range is a ValueError: one bad value, skipped and counted,
    never a crash that would stop the whole refresh."""
    if isinstance(value, bool):
        raise ValueError(f"{kind} must be a number, not bool")
    if not isinstance(value, (int, float)):
        raise ValueError(f"{kind} must be a number")
    try:
        finite = math.isfinite(value)
    except OverflowError:
        raise ValueError(f"{kind} must be finite") from None
    if not finite:
        raise ValueError(f"{kind} must be finite")
    if isinstance(value, int) and not _INT64_MIN <= value <= _INT64_MAX:
        raise ValueError(f"{kind} is outside the signed 64-bit range")
    return value


def clean_value(metric: Metric, value):
    """Return the value to store, or None for "no value".

    Raises ValueError when the value does not fit the metric. None means
    "no value" and is not stored; everything else must fit exactly.
    """
    if value is None:
        return None
    if metric.type == "number":
        return _clean_real(value, "number")
    if metric.type == "percent":
        value = _clean_real(value, "percent")
        if not 0.0 <= value <= 1.0:
            raise ValueError("percent must be between 0 and 1")
        return value
    if metric.type == "flag":
        if not isinstance(value, bool):
            raise ValueError("flag must be a bool")
        return value
    if metric.type == "date":
        if not isinstance(value, str) or not DATE_RE.fullmatch(value):
            raise ValueError("date must be YYYY-MM-DD")
        try:
            datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            raise ValueError(f"date is not a real date: {value!r}") from None
        return value
    if metric.type == "category":
        allowed = {pair[0] for pair in metric.values}
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(
                f"category must be one of {sorted(allowed)}, got {value!r}"
            )
        return value
    # text
    if not isinstance(value, str):
        raise ValueError("text must be a string")
    text = _CONTROL_RE.sub("", value.strip())
    if not text:
        raise ValueError("text must not be empty")
    text = _SURROGATE_RE.sub("\ufffd", text)
    return text[:TEXT_MAX]


class PluginContext:
    """What a plugin sees during the refresh: ctx.download(url) and ctx.log.

    Downloads are https-only, go through sources.download with its size
    limit, land in their own folder cache/plugins/<id>/ and are never taken
    from a cached copy.
    """

    def __init__(self, plugin_id: str, cache_dir, *, session=None, log=None):
        self._plugin_id = plugin_id
        self._folder = Path(cache_dir) / "plugins" / plugin_id
        self._session = session
        self._log = log if log is not None else (lambda message: None)

    @property
    def plugin_id(self) -> str:
        return self._plugin_id

    def download(self, url: str, *, name: str | None = None,
                 max_bytes: int | None = None, etag: bool = False,
                 keep_on_error: bool = False, check=None) -> Path:
        """Download url into this plugin's own cache folder; returns the path.

        The general options go to sources.download: ``name`` is the cache
        filename (URL basenames can collide), ``max_bytes`` is the size cap
        for this download, ``etag`` keeps the server's ETag and sends it as
        If-None-Match (a 304 keeps the cached file), ``keep_on_error``
        returns the last good file instead of raising when the download
        fails, and ``check`` (task 36) is run on the temp file before it
        replaces the good one; a failed check keeps the old file and the
        old ETag and raises.
        """
        return sources.download(
            url, self._folder, session=self._session, use_cache=False,
            name=name, max_bytes=max_bytes, etag=etag,
            keep_on_error=keep_on_error, check=check,
        )

    def log(self, text: str) -> None:
        self._log(text)
