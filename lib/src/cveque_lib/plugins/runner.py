"""Run plugins and CSV sources during a refresh.

Plugins run only here, never during a request. Everything happens in one
transaction with a SAVEPOINT per unit of work (one per plugin, one per
plugin-and-year for the nvd_values plugins, one per CSV file): a failure
rolls back to the values the previous build wrote, marks the source
"stale" when it has values ("no_data" when it has none) and the refresh
goes on. A damaged feed or an unexpected error inside a plugin marks that
plugin, or the year as unreadable, and nothing more; a database error at
COMMIT may still stop the refresh. KeyboardInterrupt stops everything.
The store write functions used here do not commit; this module owns the
transaction.
"""

import gzip
import json
import sqlite3
import traceback
from contextlib import suppress
from pathlib import Path

import ijson

from .. import service, sources, store
from . import (
    ID_RE,
    PluginContext,
    clean_value,
    csv_source,
    loader,
    uses_records,
    uses_rows,
)
from . import records as records_module

INSERT_BATCH = 1000
_INSERT_VALUE_SQL = (
    "INSERT OR REPLACE INTO source_values (cve, metric, value) VALUES (?,?,?)"
)


class PluginRunError(Exception):
    """A plugin produced unusable data; its old values stay."""


def _normalize_id(raw):
    """One CVE id, normalised as the API does; None when it cannot be."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip().upper()
    return candidate if service.CVE_ID_RE.fullmatch(candidate) else None


def _stored(value):
    """A cleaned value the way SQLite stores it (flag as 0 or 1)."""
    if isinstance(value, bool):
        return 1 if value else 0
    return value


def _kind_label(kind_id):
    """The label of a record kind, for the manifest. check_plugin refuses
    an unknown kind, so the fallback cannot happen in a checked plugin."""
    kind = records_module.kind(kind_id)
    return kind.label if kind is not None else kind_id


def _plugin_manifest(plugin, spec) -> str:
    """What the API needs to show the source, from the plugin itself. The
    spec is stored so the refresh can find the source again when a
    package.module:Class plugin cannot be imported; the API never shows
    it. A metric carries the fact it answers (null when none), so the
    facts never name a plugin; the declared record kinds go next to the
    metrics. "public" is true only for the plugins that ship (the fixed
    dictionary in loader.py); the export takes only public sources."""
    return json.dumps(
        {
            "id": plugin.id,
            "name": plugin.name,
            "description": plugin.description,
            "url": plugin.url,
            "licence": plugin.licence,
            "version": plugin.version,
            "spec": spec,
            "public": loader.is_shipped(spec),
            "metrics": [
                {
                    "id": metric.id,
                    "label": metric.label,
                    "type": metric.type,
                    "help": metric.help,
                    "scale": (metric.scale or "linear")
                    if metric.type == "number"
                    else None,
                    "values": [list(pair) for pair in metric.values]
                    if metric.type == "category"
                    else [],
                    "fact": metric.fact,
                }
                for metric in plugin.metrics
            ],
            "records": [
                {"id": kind_id, "label": _kind_label(kind_id)}
                for kind_id in plugin.records
            ],
        },
        separators=(",", ":"),
    )


def _manifest_spec(manifest):
    """The THREAT_PLUGINS spec stored in a manifest, or None."""
    if not manifest:
        return None
    try:
        data = json.loads(manifest)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    spec = data.get("spec")
    return spec if isinstance(spec, str) else None


def _find_source_by_spec(conn, spec):
    """The source id a spec last loaded as: its manifest carries the spec."""
    for row in conn.execute("SELECT id, manifest FROM sources").fetchall():
        if _manifest_spec(row["manifest"]) == spec:
            return row[0]
    return None


def _error_text(exc, source_id) -> str:
    """Short safe text for sources.error: never a path, URL query or CVE id."""
    if isinstance(exc, (PluginRunError, csv_source.CsvError)):
        return str(exc)[:200]
    return f"{type(exc).__name__} in {source_id}"


def _log_skips(log, source_id, bad_values, bad_ids):
    if bad_values or bad_ids:
        log(
            f"source {source_id}: skipped {bad_values} invalid values "
            f"and {bad_ids} rows with unknown CVE ids"
        )


def _set_skipped(conn, source_id, bad_values, bad_ids) -> None:
    """Store the skipped counts of a good update in the meta table, the way
    GET /sources shows them. The runner owns the transaction; this does not
    commit. A failed update never reaches this, so the last good count stays.
    """
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        (
            f"plugin_{source_id}_skipped",
            json.dumps({"values": bad_values, "ids": bad_ids}),
        ),
    )


def _log_traceback(log, source_id, exc) -> None:
    """An unexpected plugin crash: its traceback goes to the refresh log so
    an administrator can see the file and the line, while the /sources error
    text stays short. Expected "unusable data" messages (PluginRunError,
    CsvError) are already logged and get no traceback. A traceback can hold
    values from the plugin's data, which the README warns about."""
    if isinstance(exc, (PluginRunError, csv_source.CsvError)):
        return
    log(f"plugin {source_id} crashed:\n{traceback.format_exc()}")


def _kept_cves(conn, source_id) -> int:
    """The CVEs a failed source keeps: it holds values or records (a
    plugin writes one kind), so the larger count is its coverage."""
    return max(
        store.count_source_values(conn, source_id),
        store.count_source_records(conn, source_id),
    )


def _mark_failure(conn, source_id, manifest, version, exc, log) -> int:
    """After a rollback: the data stays as stale; a source without values
    or records is no_data, at the first failure and at every one after
    it."""
    text = _error_text(exc, source_id)
    if store.source_has_data(conn, source_id):
        conn.execute(
            "UPDATE sources SET status = 'stale', error = ? WHERE id = ?",
            (text, source_id),
        )
        log(f"source {source_id}: {text} (older data kept)")
        return _kept_cves(conn, source_id)
    conn.execute(
        "INSERT OR REPLACE INTO sources (id, manifest, version, status, "
        "updated_at, cves, error) VALUES (?,?,?,?,?,?,?)",
        (source_id, manifest, version, "no_data", None, 0, text),
    )
    log(f"source {source_id}: {text} (no data)")
    return 0


def _mark_named_failure(conn, source_id, log) -> None:
    """A named source that could not be loaded: its data stays as stale;
    with no values and no records it is (or stays) no_data."""
    text = "plugin could not be loaded"
    if store.source_has_data(conn, source_id):
        conn.execute(
            "UPDATE sources SET status = 'stale', error = ? WHERE id = ?",
            (text, source_id),
        )
        log(f"source {source_id}: {text} (older data kept)")
    elif store.get_source_row(conn, source_id) is not None:
        conn.execute(
            "UPDATE sources SET status = 'no_data', error = ? WHERE id = ?",
            (text, source_id),
        )
        log(f"source {source_id}: {text} (no data)")


def _remove_source(conn, source_id, log) -> None:
    """A plugin or CSV file no longer named: rows, records, line and meta
    keys go."""
    log(f"source {source_id}: no longer named, removed")
    conn.execute(
        "DELETE FROM source_values WHERE metric IN "
        "(SELECT num FROM source_metrics WHERE source = ?)",
        (source_id,),
    )
    conn.execute("DELETE FROM source_records WHERE source = ?", (source_id,))
    conn.execute("DELETE FROM source_metrics WHERE source = ?", (source_id,))
    conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))
    sha_prefix = f"plugin_{source_id}_sha_"
    skipped_key = f"plugin_{source_id}_skipped"
    for key in [row[0] for row in conn.execute("SELECT key FROM meta")]:
        if key.startswith(sha_prefix) or key == skipped_key:
            conn.execute("DELETE FROM meta WHERE key = ?", (key,))


def run_plugin_phase(conn, *, data_dir, cache_dir, prev_path,
                     years_built, session, log, built_at) -> dict:
    """Run every named plugin and every custom CSV file. Returns
    {source id: cve count}. Never raises for a single plugin's failure.

    prev_path is the previous build to keep older data from (None for a
    fast build, which is a copy and already holds it).
    """
    specs = loader.read_specs_env()
    loaded, load_failed_specs = loader.resolve_specs(specs, log=log)
    plugins = [plugin for _spec, plugin in loaded]
    spec_by_id = {plugin.id: spec for spec, plugin in loaded}

    custom_dir = Path(data_dir) / "custom"
    csv_order = []
    csv_by_id = {}
    if custom_dir.is_dir():
        for path in sorted(custom_dir.glob("*.csv")):
            source_id = csv_source.source_id(path.name)
            if source_id in csv_by_id:
                log(f"csv {path.name}: id {source_id} already taken by an "
                    "earlier file, skipped")
                continue
            csv_by_id[source_id] = path
            csv_order.append(source_id)

    conn.isolation_level = None  # explicit transaction control for savepoints
    conn.execute("BEGIN")
    try:
        counts = _run_phase(
            conn, cache_dir=cache_dir, prev_path=prev_path,
            years_built=years_built, session=session, log=log,
            built_at=built_at, plugins=plugins, spec_by_id=spec_by_id,
            load_failed_specs=load_failed_specs,
            csv_by_id=csv_by_id, csv_order=csv_order, custom_dir=custom_dir,
        )
        conn.execute("COMMIT")
        return counts
    except BaseException:
        with suppress(sqlite3.Error):
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.isolation_level = ""


def _run_phase(conn, *, cache_dir, prev_path, years_built,
               session, log, built_at, plugins, spec_by_id,
               load_failed_specs, csv_by_id, csv_order, custom_dir):
    # the number of configured plugins that could not be loaded; the specs
    # and the reasons go to the log (resolve_specs already logged them),
    # never into the API. Written on every refresh, so a fast build does not
    # keep the previous count.
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        ("plugins_not_loaded", str(len(load_failed_specs))),
    )

    expected = {plugin.id for plugin in plugins} | set(csv_by_id)

    # 1. older data of the sources this refresh knows (a full build starts
    #    empty; a fast build is a copy and already holds it). Sources whose
    #    spec failed to load are seeded too, found through the spec in the
    #    old manifest, so their data can be kept as stale.
    if prev_path is not None:
        _seed_previous(conn, prev_path, expected, set(load_failed_specs), log)

    # 2. named plugins that failed to load: the source is found by the spec
    #    stored in its manifest (a plain name is its own id), and the data
    #    stays as stale. Dropping the spec removes the data (step 6).
    for spec in load_failed_specs:
        source_id = _find_source_by_spec(conn, spec)
        if source_id is None and ID_RE.fullmatch(spec):
            if store.get_source_row(conn, spec) is not None:
                source_id = spec  # a manifest from before the spec was stored
        if source_id is not None:
            expected.add(source_id)
            _mark_named_failure(conn, source_id, log)

    counts = {}

    # 3. plugins with their own download (rows() or record_rows()), each in
    #    its own SAVEPOINT. A plugin whose good data is the same version
    #    and younger than its refresh_hours is not called on a fast build;
    #    its data and status stay. A full refresh always calls it.
    fast = prev_path is None
    for plugin in plugins:
        if not (uses_rows(plugin) or uses_records(plugin)):
            continue
        if _plugin_fresh(conn, plugin, fast=fast, built_at=built_at):
            counts[plugin.id] = _kept_count(conn, plugin)
            log(f"source {plugin.id}: good data under "
                f"{plugin.refresh_hours} h old, kept")
            continue
        if uses_rows(plugin):
            counts[plugin.id] = _run_rows_plugin(
                conn, plugin, spec_by_id[plugin.id], cache_dir=cache_dir,
                session=session, log=log, built_at=built_at,
            )
        else:
            counts[plugin.id] = _run_records_plugin(
                conn, plugin, spec_by_id[plugin.id], cache_dir=cache_dir,
                session=session, log=log, built_at=built_at,
            )

    # 4. nvd_values() plugins; several share one pass over a yearly file
    nvd_plugins = [
        plugin for plugin in plugins
        if not uses_rows(plugin) and not uses_records(plugin)
    ]
    if nvd_plugins:
        counts.update(
            _run_nvd_plugins(
                conn, nvd_plugins, spec_by_id, cache_dir=cache_dir,
                session=session, log=log, built_at=built_at,
                years_built=years_built,
            )
        )

    # 5. CSV files, each in its own SAVEPOINT. Two files may cover the same
    #    CVEs; only two file names that map to one source id collide, and
    #    that was skipped above.
    for source_id in csv_order:
        counts[source_id] = _run_one_csv(
            conn, source_id, csv_by_id[source_id], log=log,
            built_at=built_at, custom_dir=custom_dir,
        )

    # 6. sources no longer named: their rows, line and meta keys go
    for row in conn.execute("SELECT id FROM sources").fetchall():
        if row[0] not in expected:
            _remove_source(conn, row[0], log)

    return counts


def _seed_previous(conn, prev_path, expected, failed_specs, log) -> None:
    """Copy the old sources, metric rows, values and feed hashes of the
    sources this refresh knows from the previous build. A spec that failed
    to load is matched through the spec stored in the old manifest, so its
    data can be kept as stale."""
    try:
        prev = store.open_read(prev_path)
    except (sqlite3.Error, OSError):
        log("plugins: previous snapshot unreadable, older plugin data not kept")
        return
    try:
        try:
            if not store.plugin_tables_present(prev):
                return  # a snapshot from before plugins: nothing to keep
            seed_ids = set(expected)
            if failed_specs:
                for row in prev.execute(
                    "SELECT id, manifest FROM sources"
                ).fetchall():
                    if _manifest_spec(row["manifest"]) in failed_specs:
                        seed_ids.add(row[0])
            prev_meta = store.get_meta(prev)
            for source_id in seed_ids:
                store.seed_source_from(prev, conn, source_id)
                if store.records_present(prev):
                    store.seed_source_records_from(prev, conn, source_id)
                sha_prefix = f"plugin_{source_id}_sha_"
                skipped_key = f"plugin_{source_id}_skipped"
                for key, value in prev_meta.items():
                    if key.startswith(sha_prefix) or key == skipped_key:
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) "
                            "VALUES (?, ?)",
                            (key, value),
                        )
        except sqlite3.Error:
            # the previous file is damaged: build on, without old plugin data
            log("plugins: previous snapshot unreadable, "
                "older plugin data not kept")
    finally:
        prev.close()


def _plugin_fresh(conn, plugin, *, fast, built_at) -> bool:
    """True when the plugin's good data is the same version and younger
    than its refresh_hours, so the plugin is not called at all and its
    status stays ok. Only a fast build skips: a full refresh rebuilds
    everything ("a forced full refresh ignores it"). The parse helper is
    imported here because refresh imports this module."""
    hours = plugin.refresh_hours
    if hours is None or not fast:
        return False
    row = store.get_source_row(conn, plugin.id)
    if (
        row is None
        or row["status"] != "ok"
        or row["version"] != plugin.version
    ):
        return False
    from ..refresh import parse_built_at  # refresh imports this module
    updated = parse_built_at(row["updated_at"])
    now = parse_built_at(built_at)
    if updated is None or now is None:
        return False
    age_seconds = (now - updated).total_seconds()
    return 0 <= age_seconds < hours * 3600


def _kept_count(conn, plugin) -> int:
    """The CVE count of a skipped plugin: what its kept data covers."""
    if uses_rows(plugin):
        return store.count_source_values(conn, plugin.id)
    return store.count_source_records(conn, plugin.id)


# ---------------------------------------------------------------- rows() plugins


def _run_rows_plugin(conn, plugin, spec, *, cache_dir, session, log,
                     built_at) -> int:
    plugin_id = plugin.id
    savepoint = f"sp_{plugin_id}"
    conn.execute(f'SAVEPOINT "{savepoint}"')
    try:
        counts = _rows_plugin_work(
            conn, plugin, spec, cache_dir=cache_dir, session=session, log=log,
            built_at=built_at,
        )
        conn.execute(f'RELEASE "{savepoint}"')
        return counts
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001 - one plugin never stops the refresh
        with suppress(sqlite3.Error):
            conn.execute(f'ROLLBACK TO "{savepoint}"')
            conn.execute(f'RELEASE "{savepoint}"')
        _log_traceback(log, plugin_id, exc)
        return _mark_failure(
            conn, plugin_id, _plugin_manifest(plugin, spec), plugin.version,
            exc, log,
        )


def _rows_plugin_work(conn, plugin, spec, *, cache_dir, session, log,
                      built_at) -> int:
    plugin_id = plugin.id
    metrics = {metric.id: metric for metric in plugin.metrics}
    numbers = store.register_source_metrics(conn, plugin_id, metrics)
    store.delete_source_metrics_except(conn, plugin_id, metrics)
    old_row = store.get_source_row(conn, plugin_id)
    previous_good = (old_row["cves"] or 0) if old_row is not None else 0

    # rows() plugins replace all their values on each refresh
    store.delete_source_values(conn, plugin_id)
    store.delete_source_records(conn, plugin_id)  # a plugin writes one kind
    ctx = PluginContext(plugin_id, cache_dir, session=session, log=log)
    good = bad = bad_ids = 0
    batch = []
    for cve_id, values in plugin.rows(ctx):
        normalized = _normalize_id(cve_id)
        if normalized is None:
            bad_ids += 1
            continue
        if not isinstance(values, dict):
            bad += 1
            continue
        cleaned = {}
        for metric_id, value in values.items():
            metric = metrics.get(metric_id)
            if metric is None:
                bad += 1
                continue
            try:
                clean = clean_value(metric, value)
            except ValueError:
                bad += 1
                continue
            if clean is not None:
                cleaned[numbers[metric_id]] = _stored(clean)
        for metric_number, stored in cleaned.items():
            batch.append((normalized, metric_number, stored))
            good += 1
        if len(batch) >= INSERT_BATCH:
            conn.executemany(_INSERT_VALUE_SQL, batch)
            batch = []
    if batch:
        conn.executemany(_INSERT_VALUE_SQL, batch)

    if good + bad > 0 and bad > good:
        raise PluginRunError(
            f"more than half of the values invalid ({bad} of {good + bad})"
        )
    cves = store.count_source_values(conn, plugin_id)
    if previous_good and cves * 2 < previous_good:
        raise PluginRunError(
            f"only {cves} cves, under half of the previous {previous_good}"
        )
    store.set_source_row(
        conn, plugin_id, _plugin_manifest(plugin, spec), plugin.version,
        "ok", built_at, cves, None,
    )
    _set_skipped(conn, plugin_id, bad, bad_ids)
    _log_skips(log, plugin_id, bad, bad_ids)
    return cves


# ---------------------------------------------------------------- record_rows() plugins


def _run_records_plugin(conn, plugin, spec, *, cache_dir, session, log,
                        built_at) -> int:
    plugin_id = plugin.id
    savepoint = f"sp_{plugin_id}"
    conn.execute(f'SAVEPOINT "{savepoint}"')
    try:
        counts = _records_plugin_work(
            conn, plugin, spec, cache_dir=cache_dir, session=session, log=log,
            built_at=built_at,
        )
        conn.execute(f'RELEASE "{savepoint}"')
        return counts
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001 - one plugin never stops the refresh
        with suppress(sqlite3.Error):
            conn.execute(f'ROLLBACK TO "{savepoint}"')
            conn.execute(f'RELEASE "{savepoint}"')
        _log_traceback(log, plugin_id, exc)
        return _mark_failure(
            conn, plugin_id, _plugin_manifest(plugin, spec), plugin.version,
            exc, log,
        )


def _records_plugin_work(conn, plugin, spec, *, cache_dir, session, log,
                         built_at) -> int:
    plugin_id = plugin.id
    kinds = set(plugin.records)
    metrics = {metric.id: metric for metric in plugin.metrics}
    store.register_source_metrics(conn, plugin_id, metrics)
    store.delete_source_metrics_except(conn, plugin_id, metrics)
    old_row = store.get_source_row(conn, plugin_id)
    previous_good = (old_row["cves"] or 0) if old_row is not None else 0

    # a record_rows() plugin replaces all its records on each refresh
    store.delete_source_records(conn, plugin_id)
    store.delete_source_values(conn, plugin_id)  # a plugin writes one kind
    ctx = PluginContext(plugin_id, cache_dir, session=session, log=log)
    good = bad = bad_ids = 0
    batch = []
    for row in plugin.record_rows(ctx):
        if not isinstance(row, (tuple, list)) or len(row) != 4:
            bad += 1
            continue
        kind_id, cve_id, key, value = row
        if not isinstance(kind_id, str) or kind_id not in kinds:
            bad += 1  # an undeclared or unknown kind
            continue
        normalized = _normalize_id(cve_id)
        if normalized is None:
            bad_ids += 1
            continue
        kind = records_module.kind(kind_id)  # check_plugin knows every kind
        try:
            clean_key, clean_text = kind.clean(key, value)
        except ValueError:
            bad += 1
            continue
        batch.append((plugin_id, kind_id, normalized, clean_key, clean_text))
        good += 1
        if len(batch) >= INSERT_BATCH:
            store.insert_records(conn, batch)
            batch = []
    if batch:
        store.insert_records(conn, batch)

    if good + bad > 0 and bad > good:
        raise PluginRunError(
            f"more than half of the records invalid ({bad} of {good + bad})"
        )
    cves = store.count_source_records(conn, plugin_id)
    if previous_good and cves * 2 < previous_good:
        raise PluginRunError(
            f"only {cves} cves, under half of the previous {previous_good}"
        )
    store.set_source_row(
        conn, plugin_id, _plugin_manifest(plugin, spec), plugin.version,
        "ok", built_at, cves, None,
    )
    _set_skipped(conn, plugin_id, bad, bad_ids)
    _log_skips(log, plugin_id, bad, bad_ids)
    return cves


# ---------------------------------------------------------------- nvd_values() plugins


class _NvdState:
    """Per plugin, across the years of one refresh."""

    def __init__(self, plugin, spec):
        self.plugin = plugin
        self.pid = plugin.id
        self.spec = spec
        self.metrics = {metric.id: metric for metric in plugin.metrics}
        self.old_row = None  # set by the caller before first use
        self.reprocess_all = True
        self.failed = False
        self.error = None
        self.feed_error = None
        self.good = 0
        self.bad = 0
        self.bad_ids = 0


def _run_nvd_plugins(conn, plugins, spec_by_id, *, cache_dir, session, log,
                     built_at, years_built) -> dict:
    states = {}
    for plugin in plugins:
        state = _NvdState(plugin, spec_by_id[plugin.id])
        old_row = store.get_source_row(conn, plugin.id)
        state.old_row = old_row
        # a new plugin or a raised version: every year, ignoring the hashes
        state.reprocess_all = (
            old_row is None or old_row["version"] != plugin.version
        )
        if state.reprocess_all:
            # drop the old hashes, so years this build does not process
            # (a --years build) are worked out again next time
            prefix = f"plugin_{plugin.id}_sha_"
            for key in [row[0] for row in conn.execute("SELECT key FROM meta")]:
                if key.startswith(prefix):
                    conn.execute("DELETE FROM meta WHERE key = ?", (key,))
        states[plugin.id] = state

    meta = store.get_meta(conn)
    for year in years_built:
        stored = meta.get(f"nvd_sha_{year}")
        if stored is None:
            continue  # this year was not imported in this build
        # "" means the feed carries no hash; the import phase works with
        # the cached file as it is, the plugin phase does the same
        active = [
            state for state in states.values()
            if not state.failed and _year_needs_work(state, year, meta, stored)
        ]
        if not active:
            continue
        try:
            gz_path = sources.ensure_nvd_feed_gz(
                year, stored or None, cache_dir, session=session
            )
        except Exception as exc:  # noqa: BLE001 - a broken feed is no plugin's fault
            log(f"plugins: feed {year} unreadable: {exc}")
            for state in active:
                state.feed_error = f"feed {year} unreadable"
            continue

        # one pass over the file serves every plugin; a damaged cached feed
        # (EOFError from gzip, ijson errors) must never stop the refresh:
        # the year is treated as unreadable, the old values stay and the
        # hash is not stored, so it is tried again
        try:
            buffers, year_good, year_bad, year_bad_ids = _compute_nvd_year(
                gz_path, active, year, log
            )
        except Exception as exc:  # noqa: BLE001 - the year is tried again
            log(f"plugins: feed {year} unreadable: {exc}")
            for state in active:
                state.feed_error = f"feed {year} unreadable"
            continue

        for state in active:
            pid = state.pid
            if state.failed:
                continue  # nothing flushed; the old values of that year stay
            if year_good[pid] + year_bad[pid] > 0 and year_bad[pid] > year_good[pid]:
                state.failed = True
                state.error = PluginRunError(
                    f"year {year}: more than half of the values invalid "
                    f"({year_bad[pid]} of {year_good[pid] + year_bad[pid]})"
                )
                log(f"plugin {pid}: {state.error}")
                continue
            state.good += year_good[pid]
            state.bad += year_bad[pid]
            state.bad_ids += year_bad_ids[pid]
            try:
                # the guard around the whole unit: an unexpected Exception
                # marks the plugin and nothing more
                _flush_nvd_year(conn, state, buffers[pid], year, stored, log)
            except Exception as exc:  # noqa: BLE001 - one plugin, one fate
                state.failed = True
                state.error = exc
                log(f"plugin {pid}: {type(exc).__name__} in year {year}")
                _log_traceback(log, pid, exc)

    counts = {}
    for state in states.values():
        counts[state.pid] = _finalize_nvd(conn, state, built_at, log)
    return counts


def _compute_nvd_year(gz_path, active, year, log):
    """One pass over a yearly feed file for every active plugin. Returns
    (buffers, good, bad, bad_ids) per plugin id. An error inside a plugin
    marks that plugin only; a damaged file raises out to the caller's
    feed guard."""
    buffers = {state.pid: [] for state in active}
    year_good = {state.pid: 0 for state in active}
    year_bad = {state.pid: 0 for state in active}
    year_bad_ids = {state.pid: 0 for state in active}
    with gzip.open(gz_path, "rb") as handle:
        for cve in ijson.items(
            handle, "vulnerabilities.item.cve", use_float=True
        ):
            normalized = _normalize_id(
                cve.get("id") if isinstance(cve, dict) else None
            )
            if normalized is None:
                for state in active:
                    year_bad_ids[state.pid] += 1
                continue
            for state in active:
                if state.failed:
                    continue
                try:
                    values = state.plugin.nvd_values(cve)
                except Exception as exc:  # noqa: BLE001 - one plugin, one fate
                    state.failed = True
                    state.error = exc
                    log(f"plugin {state.pid}: {type(exc).__name__} "
                        f"in nvd_values, year {year}")
                    _log_traceback(log, state.pid, exc)
                    continue
                if not isinstance(values, dict):
                    values = {}
                cleaned = {}
                for metric_id, value in values.items():
                    metric = state.metrics.get(metric_id)
                    if metric is None:
                        year_bad[state.pid] += 1
                        continue
                    try:
                        clean = clean_value(metric, value)
                    except ValueError:
                        year_bad[state.pid] += 1
                        continue
                    if clean is not None:
                        cleaned[metric_id] = _stored(clean)
                if cleaned:
                    buffers[state.pid].append((normalized, cleaned))
                    year_good[state.pid] += len(cleaned)
    return buffers, year_good, year_bad, year_bad_ids


def _year_needs_work(state, year, meta, meta_sha) -> bool:
    """True when this plugin has not yet worked out that feed year. A feed
    without a hash (meta_sha empty) always needs work: its cached file can
    change without a trace, so the year is worked out again every time."""
    if state.reprocess_all:
        return True
    if not meta_sha:
        return True
    return meta.get(f"plugin_{state.pid}_sha_{year}") != meta_sha


def _flush_nvd_year(conn, state, rows, year, stored_sha, log) -> None:
    """Replace the plugin's values of that year, in its own SAVEPOINT."""
    pid = state.pid
    savepoint = f"spy_{pid}_{year}"
    conn.execute(f'SAVEPOINT "{savepoint}"')
    try:
        metrics = {m.id: m for m in state.plugin.metrics}
        numbers = store.register_source_metrics(conn, pid, metrics)
        store.delete_source_metrics_except(conn, pid, metrics)
        conn.execute(
            "DELETE FROM source_values WHERE metric IN "
            "(SELECT num FROM source_metrics WHERE source = ?) "
            "AND cve IN (SELECT id FROM cves WHERE feed_year = ?)",
            (pid, year),
        )
        batch = []
        for cve_id, cleaned in rows:
            for metric_id, stored in cleaned.items():
                batch.append((cve_id, numbers[metric_id], stored))
            if len(batch) >= INSERT_BATCH:
                conn.executemany(_INSERT_VALUE_SQL, batch)
                batch = []
        if batch:
            conn.executemany(_INSERT_VALUE_SQL, batch)
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            (f"plugin_{pid}_sha_{year}", stored_sha or ""),
        )
        conn.execute(f'RELEASE "{savepoint}"')
    except Exception:
        with suppress(sqlite3.Error):
            conn.execute(f'ROLLBACK TO "{savepoint}"')
            conn.execute(f'RELEASE "{savepoint}"')
        raise


def _finalize_nvd(conn, state, built_at, log) -> int:
    pid = state.pid
    plugin = state.plugin
    manifest = _plugin_manifest(plugin, state.spec)
    if state.failed:
        return _mark_failure(
            conn, pid, manifest, plugin.version, state.error, log,
        )
    cves = store.count_source_values(conn, pid)
    if state.feed_error is not None:
        # a feed could not be read: the old values of that year stay;
        # stale only when there are values, as everywhere else
        if cves > 0:
            conn.execute(
                "UPDATE sources SET status = 'stale', error = ? WHERE id = ?",
                (state.feed_error, pid),
            )
            log(f"source {pid}: {state.feed_error} (older data kept)")
            return cves
        return _mark_failure(
            conn, pid, manifest, plugin.version,
            PluginRunError(state.feed_error), log,
        )
    store.set_source_row(
        conn, pid, manifest, plugin.version, "ok", built_at, cves, None,
    )
    _log_skips(log, pid, state.bad, state.bad_ids)
    return cves


# ---------------------------------------------------------------- CSV sources


def _run_one_csv(conn, source_id, path, *, log, built_at, custom_dir=None) -> int:
    savepoint = f"sp_{source_id}"
    conn.execute(f'SAVEPOINT "{savepoint}"')
    manifest = None
    try:
        metrics, rows, stats = csv_source.parse_csv(path, custom_dir=custom_dir)
        manifest = json.dumps(
            {
                "id": source_id,
                "name": path.stem,
                "description": "",
                "url": None,
                "licence": "",
                "version": 1,
                # a CSV file is the operator's own data: never public, so
                # the export leaves it out (task 34)
                "public": False,
                "metrics": [
                    {
                        "id": metric.id,
                        "label": metric.label,
                        "type": metric.type,
                        "help": "",
                        "scale": "linear" if metric.type == "number" else None,
                        "values": [],
                    }
                    for metric in metrics
                ],
            },
            separators=(",", ":"),
        )
        by_id = {metric.id: metric for metric in metrics}
        numbers = store.register_source_metrics(conn, source_id, by_id)
        store.delete_source_metrics_except(conn, source_id, by_id)
        store.delete_source_values(conn, source_id)

        clean_bad = 0
        good = 0
        batch = []
        for cve_id, values in rows:
            cleaned = {}
            for metric_id, value in values.items():
                try:
                    clean = clean_value(by_id[metric_id], value)
                except (ValueError, KeyError):
                    clean_bad += 1
                    continue
                if clean is not None:
                    cleaned[numbers[metric_id]] = _stored(clean)
            good += len(cleaned)
            for metric_number, stored in cleaned.items():
                batch.append((cve_id, metric_number, stored))
            if len(batch) >= INSERT_BATCH:
                conn.executemany(_INSERT_VALUE_SQL, batch)
                batch = []
        if batch:
            conn.executemany(_INSERT_VALUE_SQL, batch)

        bad_values = stats["bad_values"] + clean_bad
        if good + bad_values > 0 and bad_values > good:
            raise csv_source.CsvError(
                f"more than half of the values invalid "
                f"({bad_values} of {good + bad_values})"
            )
        cves = store.count_source_values(conn, source_id)
        store.set_source_row(
            conn, source_id, manifest, 1, "ok", built_at, cves, None
        )
        _set_skipped(conn, source_id, bad_values, stats["bad_ids"])
        conn.execute(f'RELEASE "{savepoint}"')
        _log_skips(log, source_id, bad_values, stats["bad_ids"])
        return cves
    except KeyboardInterrupt:
        raise
    except Exception as exc:  # noqa: BLE001 - one file never stops the refresh
        with suppress(sqlite3.Error):
            conn.execute(f'ROLLBACK TO "{savepoint}"')
            conn.execute(f'RELEASE "{savepoint}"')
        return _mark_failure(conn, source_id, manifest, 1, exc, log)
