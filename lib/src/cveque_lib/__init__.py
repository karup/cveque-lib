# AGPL-3.0-or-later with an additional term, see LICENSE and NOTICE.
"""The CVE prioritization library: the front door.

    from cveque_lib import Library, Settings, LibraryError

    lib = Library(Settings(data_dir="data"))
    lib.score(cves=["CVE-2021-44228"], facts=True)

The library does all the work: it checks and converts input, applies the
limits, opens the snapshot, works out ``stale``, the counts, the ``notice``
and the wording, and runs the refresh loop. Every answer is a plain dict
ready for JSON. The HTTP API (``cveque_api``) only passes through.

Importing this package, or making a ``Library``, starts nothing, logs nothing
to the console and touches no network and no environment variable; only
``Settings.from_env()`` does. Each call opens and closes its own read
connection, so a ``Library`` is safe to use from several threads.
"""

import logging
import sqlite3
import threading
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path

from . import environment as environment_module
from . import export as export_module
from . import facts as facts_module
from . import operations, overview, service, store, versions
from .config import Settings
from .errors import LibraryError
from .service import NVD_NOTICE
from .refresh import (
    REFRESH_CHECK_SECONDS,
    REFRESH_RETRY_SECONDS,
    RefreshError,
    RefreshLocked,
    needs_refresh,
    parse_built_at,
    read_pointer,
    refresh as refresh_snapshot,
)
from .sources import SourceError

__all__ = ["Library", "Settings", "LibraryError"]

logger = logging.getLogger(__name__)

STALE_SECONDS = 48 * 3600

# A value that was not given, so a default can tell "absent" from "null".
_MISSING = object()


def _error_sentence(exc) -> str:
    """A fixed, safe sentence for /meta; details stay in the server log."""
    if isinstance(exc, RefreshLocked):
        return "Another refresh is running"
    if isinstance(exc, SourceError):
        return "Download failed"
    if isinstance(exc, RefreshError):
        return "Downloaded data failed checks"
    return "Refresh failed"


class Library:
    """The front door: one object, every operation, no HTTP."""

    def __init__(self, settings=None):
        self.settings = settings if settings is not None else Settings()
        self.refreshing = False
        self.last_refresh_error = None
        self._counts_cache = {"path": None, "counts": None}
        self._overview_cache = {"path": None, "answers": {}}
        self._joined_cache = {"path": None, "maps": None}
        self._auto_thread = None
        self._auto_stop = threading.Event()

    # ---------------------------------------------------------- snapshot access

    def _db_file(self):
        """The current build path, via the shared pointer reader."""
        return read_pointer(self.settings.data_dir)

    def _builtin_counts(self, conn):
        """Built-in source row counts, worked out once per snapshot."""
        path = self._db_file()
        cache = self._counts_cache
        if cache["path"] == path and cache["counts"] is not None:
            return cache["counts"]
        counts = (
            store.count_cves(conn),
            store.count_epss(conn),
            store.count_kev(conn),
        )
        cache["path"] = path
        cache["counts"] = counts
        return counts

    def _open_db(self):
        path = self._db_file()
        if path is None:
            return None
        try:
            conn = store.open_read(path)
        except sqlite3.Error:
            return None
        try:
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.Error:
            conn.close()
            return None
        return conn

    def _require_db(self):
        conn = self._open_db()
        if conn is None:
            raise LibraryError("no_data", "no snapshot data available")
        return conn

    def _known_metrics(self, conn, metrics):
        """LibraryError when a named plugin metric is unknown in this snapshot."""
        if not metrics:
            return
        known = store.resolve_metric_nums(conn, metrics)
        if len(known) != len(metrics):
            raise LibraryError("validation", "unknown plugin metric")

    def _joined_maps(self, conn, env_data):
        """The joined groups of the environment file and of the snapshot's
        spelling table, as the maps the lookup, the search and the overview
        use. The table is small: it is read once per snapshot and kept,
        not at every request; a snapshot without it answers with the file's
        groups alone, as today."""
        path = self._db_file()
        cache = self._joined_cache
        if cache["path"] == path and cache["maps"] is not None:
            return cache["maps"]
        maps = environment_module.joined_maps(
            env_data, store.load_spelling(conn)
        )
        cache["path"] = path
        cache["maps"] = maps
        return maps

    # ------------------------------------------------------------- operations

    def health(self):
        conn = self._open_db()
        available = conn is not None
        if conn is not None:
            conn.close()
        return {
            "status": "ok" if available else "no_data",
            "refreshing": bool(self.refreshing),
        }

    def meta(self):
        conn = self._require_db()
        try:
            snapshot = store.get_meta(conn)
            kev_count = store.count_kev(conn)
        finally:
            conn.close()
        built_at = snapshot.get("built_at")
        built = parse_built_at(built_at)
        stale = True if built is None else (
            (datetime.now(timezone.utc) - built).total_seconds() > STALE_SECONDS
        )
        return {
            "built_at": built_at,
            "epss_date": snapshot.get("epss_date") or None,
            "kev_version": snapshot.get("kev_version") or None,
            "cve_count": int(snapshot.get("cve_count") or 0),
            "kev_count": kev_count,
            "stale": stale,
            "refreshing": bool(self.refreshing),
            "last_refresh_error": self.last_refresh_error,
            "limits": {"max_cves": self.settings.max_cves},
            "defaults": {
                "cvss_threshold": self.settings.cvss_threshold,
                "epss_threshold": self.settings.epss_threshold,
                "cvss_version": self.settings.cvss_version,
            },
            "notice": NVD_NOTICE,
        }

    def sources(self):
        conn = self._require_db()
        try:
            snapshot = store.get_meta(conn)
            return service.sources_response(
                conn,
                built_at=snapshot.get("built_at"),
                counts=self._builtin_counts(conn),
            )
        finally:
            conn.close()

    def environment(self):
        """The decision table, the building blocks, the parsers and the
        layouts: the contract's keys, in order."""
        return environment_module.served(environment_module.load_environment())

    def environment_version(self):
        """A version text of the environment data; the API turns it into an
        ETag."""
        return environment_module.version(self.environment())

    def export_state(self):
        """The two stamps a fresh export's index.json carries about today:
        the snapshot's built_at and the version of the environment data.
        The server compares them with the exported index at the start and
        exports again when either differs, so /data/ never
        answers older data than the API. LibraryError("no_data") without a
        snapshot."""
        conn = self._require_db()
        try:
            snapshot = store.get_meta(conn)
        finally:
            conn.close()
        return {
            "built_at": snapshot.get("built_at"),
            "environment_version": self.environment_version(),
        }

    def overview(self, period=_MISSING):
        """The first page's data for one period: the answer stored in the
        snapshot, or computed once and kept for a snapshot that has none.
        """
        period = operations.overview_period(
            None if period is _MISSING else period
        )
        path = self._db_file()
        cache = self._overview_cache
        if cache["path"] != path:
            cache["path"] = path
            cache["answers"] = {}
        if period in cache["answers"]:
            return cache["answers"][period]
        conn = self._require_db()
        try:
            answer = store.load_overview(conn, period)
            if not overview.usable_stored(answer):
                # None, or an answer from before the product field:
                # compute it again
                env_data = environment_module.load_environment()
                places, does = overview.from_environment(env_data)
                answer = overview.compute_period(
                    conn, period, places=places, does=does,
                    plugins=self.settings.plugins,
                    same_of=self._joined_maps(conn, env_data)["same_of"],
                )
                # best effort: keep it in the snapshot for the next reader
                with suppress(sqlite3.Error):
                    store.store_overview(conn, period, answer)
                    conn.commit()
            cache["answers"][period] = answer
            return answer
        finally:
            conn.close()

    def score(self, **values):
        if "cves" not in values:
            raise LibraryError("validation", "'cves' is required")
        submitted = values["cves"]
        if not isinstance(submitted, list):
            raise LibraryError(
                "validation", "'cves' must be a list of strings"
            )
        if len(submitted) > self.settings.max_cves:
            raise LibraryError(
                "too_many_cves",
                f"at most {self.settings.max_cves} CVE ids per request",
            )
        cvss_threshold, epss_threshold, cvss_version, metrics, facts = (
            operations.score_options(values, self.settings)
        )
        conn = self._require_db()
        try:
            valid, invalid = service.normalize_ids(submitted)
            self._known_metrics(conn, metrics)
            results = service.score_ids(
                conn, valid,
                cvss_threshold=cvss_threshold,
                epss_threshold=epss_threshold,
                cvss_version=cvss_version,
                metrics=metrics,
                facts=facts,
                plugins=self.settings.plugins,
            )
            snapshot = store.get_meta(conn)
        finally:
            conn.close()
        return {
            "meta": {
                "built_at": snapshot.get("built_at"),
                "epss_date": snapshot.get("epss_date") or None,
                "cvss_threshold": cvss_threshold,
                "epss_threshold": epss_threshold,
                "cvss_version": cvss_version,
            },
            "summary": service.summarize(results),
            "invalid": invalid,
            "results": results,
        }

    def lookup(self, **values):
        if "systems" not in values:
            raise LibraryError("validation", "'systems' is required")
        systems = operations.lookup_systems(values["systems"])
        cvss_threshold, epss_threshold, cvss_version, metrics, facts = (
            operations.score_options(values, self.settings)
        )
        conn = self._require_db()
        try:
            self._known_metrics(conn, metrics)
            env_data = environment_module.load_environment()
            try:
                answer = service.lookup(
                    conn, systems,
                    cvss_threshold=cvss_threshold,
                    epss_threshold=epss_threshold,
                    cvss_version=cvss_version,
                    metrics=metrics,
                    facts=facts,
                    plugins=self.settings.plugins,
                    version_forms=environment_module.version_forms(env_data),
                    joined=self._joined_maps(conn, env_data),
                )
            except service.TooManyResults as exc:
                worst = ", ".join(
                    f"{ref} ({count})" for ref, count in exc.systems[:3]
                )
                raise LibraryError(
                    "too_many_results",
                    f"too many CVEs ({exc.total}): the systems with the most "
                    f"are {worst}; name a version or use fewer systems",
                )
            except service.TooManyRows:
                raise LibraryError(
                    "too_many_results",
                    "too much product data for one request: use fewer systems",
                )
        finally:
            conn.close()
        return answer

    def products(self, q=_MISSING, limit=_MISSING):
        q = None if q is _MISSING else q
        limit = None if limit is _MISSING else limit
        text, limit_value = operations.products_query(q, limit)
        conn = self._require_db()
        try:
            found = store.search_products(
                conn, text, limit=limit_value,
                joined=self._joined_maps(
                    conn, environment_module.load_environment()
                ),
            )
        finally:
            conn.close()
        return {"products": found}

    def cve(self, cve_id=_MISSING, *, cvss_threshold=_MISSING,
            epss_threshold=_MISSING, cvss_version=_MISSING):
        if cve_id is _MISSING or not isinstance(cve_id, str):
            raise LibraryError("validation", "malformed CVE id")
        candidate = cve_id.strip().upper()
        if not service.CVE_ID_RE.fullmatch(candidate):
            raise LibraryError("validation", "malformed CVE id")
        cvss_threshold = (
            self.settings.cvss_threshold if cvss_threshold is _MISSING
            else operations._coerce_option(
                cvss_threshold, "cvss_threshold", lo=0.0, hi=10.0
            )
        )
        epss_threshold = (
            self.settings.epss_threshold if epss_threshold is _MISSING
            else operations._coerce_option(
                epss_threshold, "epss_threshold", lo=0.0, hi=1.0
            )
        )
        cvss_version = (
            self.settings.cvss_version if cvss_version is _MISSING
            else operations._coerce_option(
                cvss_version, "cvss_version", as_int=True, allowed={3, 4}
            )
        )
        conn = self._require_db()
        try:
            detail = service.cve_detail(
                conn, candidate,
                cvss_threshold=cvss_threshold,
                epss_threshold=epss_threshold,
                cvss_version=cvss_version,
                plugins=self.settings.plugins,
            )
        finally:
            conn.close()
        if detail is None:
            raise LibraryError("not_found", "unknown CVE")
        return detail

    # ----------------------------------------------------------------- refresh

    def refresh(self, log=None):
        """Build or refresh the snapshot; returns the summary dict."""
        return refresh_snapshot(self.settings.data_dir, log=log)

    def export(self, folder, *, log=None):
        """Write the snapshot and the environment as plain static files
        into `folder`: the scores of every CVE, the product
        data a lookup needs, the details of every CVE, the answers of the
        three operations and the test cases for other implementations.
        The files always hold the default thresholds, whatever the
        settings are; nothing a user asked is ever in them. Returns the
        summary dict; the folder is built in a temporary folder beside it
        and swapped in, an old set kept for one day. A folder that is not
        ours to write in (it holds other files, or is a file, a drive
        root, the current folder or a parent of it, the home folder or a
        link) is refused with a LibraryError before anything is written."""
        return self._export(export_module.run, folder, log)

    def export_in_place(self, folder, *, log=None):
        """Write the export into `folder`, in place, for a folder that is
        served while it changes: the new files go in first with
        their content-hashed names, the previous index is kept as
        index.prev.json, index.json is replaced last, and files that
        neither index names are deleted, so a page that opened before the
        change still gets its files. A failure leaves the old set in
        place and raises. Same defaults and same public data as
        `export`, and the same refusal of a folder that is not ours to
        write in."""
        return self._export(export_module.run_in_place, folder, log)

    def _export(self, write, folder, log):
        if not isinstance(folder, (str, Path)) or not str(folder).strip():
            raise LibraryError(
                "validation", "the export folder must be a path"
            )
        path = self._db_file()
        if path is None:
            raise LibraryError("no_data", "no snapshot data available")
        conn = store.open_read(path)
        try:
            return write(
                conn, folder,
                plugins=self.settings.plugins,
                log=log,
            )
        finally:
            conn.close()

    def start_auto_refresh(self, *, sleep=None,
                           check=needs_refresh, do_refresh=refresh_snapshot,
                           interval=REFRESH_CHECK_SECONDS):
        """Refresh at startup when data is missing or over 24 h old, then
        check every hour, on a background thread. Returns the thread."""
        if sleep is None:
            sleep = self._auto_stop.wait  # interruptible by close()
        self.refreshing = bool(_safe(check, self.settings.data_dir, True))
        thread = threading.Thread(
            target=self._auto_refresh_loop,
            args=(sleep, check, do_refresh, interval),
            name="auto-refresh",
            daemon=True,
        )
        self._auto_thread = thread
        thread.start()
        return thread

    def _auto_refresh_loop(self, sleep, check=needs_refresh,
                           do_refresh=refresh_snapshot,
                           interval=REFRESH_CHECK_SECONDS):
        while not self._auto_stop.is_set():
            try:
                if check(self.settings.data_dir):
                    self.refreshing = True
                    self.last_refresh_error = None
                    try:
                        do_refresh(self.settings.data_dir, log=logger.info)
                    except Exception as exc:  # noqa: BLE001 - keep serving
                        logger.warning("refresh failed", exc_info=True)
                        self.last_refresh_error = _error_sentence(exc)
                    finally:
                        self.refreshing = False
            except Exception as exc:  # noqa: BLE001
                logger.warning("refresh check failed", exc_info=True)
                self.last_refresh_error = _error_sentence(exc)
            no_data = read_pointer(self.settings.data_dir) is None
            sleep(min(interval, REFRESH_RETRY_SECONDS) if no_data else interval)

    def close(self):
        """Stop the background refresh thread, if one is running."""
        self._auto_stop.set()
        thread = self._auto_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)

    # ------------------------------------------------------- the operations API

    def operations(self):
        """The table of what this library can do."""
        return operations.operations()

    def run(self, name, values):
        """Run one operation by name with plain values (also as text)."""
        op = operations.operation(name)
        if op is None:
            raise LibraryError("not_found", f"unknown operation {name}")
        known = op.field_names()
        kwargs = {k: v for k, v in values.items() if k in known}
        return getattr(self, op.method)(**kwargs)


def _safe(fn, arg, default):
    try:
        return fn(arg)
    except Exception:  # noqa: BLE001
        return default