"""Loading plugins named by THREAT_PLUGINS.

A plain name is a shipped plugin (fixed dictionary below, never built from
the text); ``package.module:ClassName`` is imported. Importing happens in
the refresh only; an import that fails, or a plugin that check_plugin
refuses, does not stop the refresh: one log line, and the refresh goes on.
"""

import importlib
import os

from . import PluginError, check_plugin

DEFAULT_PLUGINS = "nvd_extra,osv"

# The fixed dictionary of shipped plugins: name -> (module, class). A plain
# name in THREAT_PLUGINS is looked up here; it is never built from the text.
# The modules live in this package, so the path follows __package__.
SHIPPED = {
    "nvd_extra": (f"{__package__}.nvd_extra", "NvdExtraPlugin"),
    "metasploit": (f"{__package__}.metasploit", "MetasploitPlugin"),
    "osv": (f"{__package__}.osv", "OsvPlugin"),
}

# Ids the built-in sources and the CSV loader own; a plugin may not take one.
RESERVED_IDS = frozenset({"nvd", "epss", "kev"})

# Manifests written before a metric could declare the "fact" it answers:
# the metric ids that answered each question back then. A snapshot written
# before the change has no "fact" in its manifest; the facts module asks
# here, inside plugins/, so it keeps giving the same facts until the next
# refresh writes the manifests with "fact" in them.
LEGACY_FACTS = {
    "nvd_extra.automatable": "automatable",
    "nvd_extra.impact": "impact",
    "nvd_extra.network": "network",
    "nvd_extra.weakness": "weakness",
}


def legacy_fact(full_id):
    """The fact a metric answered before manifests carried it, or None."""
    return LEGACY_FACTS.get(full_id)


def is_shipped(spec) -> bool:
    """True when a THREAT_PLUGINS spec names one of the plugins that ship
    with the server (the fixed dictionary above). The runner marks such a
    source public in its manifest, and the export takes only public
    sources; a plugin from a ``package.module:Class`` spec is another's
    and is not shipped."""
    return spec in SHIPPED


def parse_specs(raw) -> tuple:
    """Split a THREAT_PLUGINS value into specs. Empty value: no plugins."""
    if raw is None:
        raw = DEFAULT_PLUGINS
    return tuple(part.strip() for part in str(raw).split(",") if part.strip())


def read_specs_env(env=None) -> tuple:
    """THREAT_PLUGINS from an environment mapping (default: os.environ)."""
    env = os.environ if env is None else env
    return parse_specs(env.get("THREAT_PLUGINS", DEFAULT_PLUGINS))


def _resolve_spec(spec: str):
    """Return a plugin instance for one spec, or raise PluginError."""
    if ":" in spec:
        module_path, class_name = spec.split(":", 1)
        try:
            module = importlib.import_module(module_path)
        except Exception as exc:  # noqa: BLE001 - reported as one log line
            raise PluginError(f"cannot import {module_path}: {exc}") from exc
        try:
            cls = getattr(module, class_name)
        except AttributeError:
            raise PluginError(
                f"module {module_path} has no class {class_name}"
            ) from None
        if not isinstance(cls, type):
            raise PluginError(f"{spec} is not a class")
    else:
        shipped = SHIPPED.get(spec)
        if shipped is None:
            raise PluginError(f"unknown shipped plugin {spec!r}")
        module_path, class_name = shipped
        try:
            module = importlib.import_module(module_path)
            cls = getattr(module, class_name)
        except Exception as exc:  # noqa: BLE001 - reported as one log line
            raise PluginError(f"cannot load shipped plugin {spec}: {exc}") from exc
    try:
        plugin = cls()
    except Exception as exc:  # noqa: BLE001 - reported as one log line
        raise PluginError(f"{spec}: cannot be instantiated: {exc}") from exc
    check_plugin(plugin)
    if plugin.id in RESERVED_IDS or plugin.id.startswith("csv_"):
        raise PluginError(
            f"plugin id {plugin.id!r} is reserved (nvd, epss, kev, csv_*)"
        )
    return plugin


def resolve_specs(specs, *, log=None):
    """Import and check every spec, in order.

    Returns (loaded, failed): loaded is a list of (spec, plugin) pairs in
    spec order, failed the specs that could not be loaded. A spec that
    cannot be imported, or whose plugin check_plugin refuses, is logged as
    one line and skipped; the rest still load. Two plugins with one id:
    the first stays, the second is refused with a log line.
    """
    log = log if log is not None else (lambda message: None)
    loaded = []
    failed = []
    seen_ids = set()
    for spec in specs:
        try:
            plugin = _resolve_spec(spec)
        except PluginError as exc:
            log(f"plugin {spec}: {exc}")
            failed.append(spec)
            continue
        if plugin.id in seen_ids:
            log(f"plugin {spec}: id {plugin.id!r} already taken, skipped")
            continue
        seen_ids.add(plugin.id)
        loaded.append((spec, plugin))
    return loaded, failed


def load_plugins(specs, *, log=None) -> list:
    """The plugin instances of resolve_specs, in spec order."""
    loaded, _failed = resolve_specs(specs, log=log)
    return [plugin for _spec, plugin in loaded]
