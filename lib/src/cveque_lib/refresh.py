"""Snapshot refresh orchestration.

Builds a new SQLite file, validates it, then atomically swaps the
current.txt pointer. The live file is never modified. Run with:

    python -m cveque_lib refresh [--years 2024,2025] [--data-dir DIR]
"""

import argparse
import json
import os
import re
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import environment as environment_module
from . import overview as overview_module
from . import spelling as spelling_module
from . import sources, store
from .plugins import loader as plugins_loader
from .plugins import runner as plugins_runner

POINTER_NAME = "current.txt"
LOCK_NAME = "refresh.lock"
REFRESH_INTERVAL_SECONDS = 24 * 3600
REFRESH_CHECK_SECONDS = 3600  # re-check every hour; needs_refresh decides
REFRESH_RETRY_SECONDS = 300  # while there is no data to serve
MIN_RETAINED_BUILDS = 2
FULL_BUILD_START_YEAR = 2002
MIN_CVE_FRACTION = 0.95
MIN_SOURCE_FRACTION = 0.90  # KEV and EPSS may not drop below this share
BUILT_AT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# CVEs per statement while a feed year is imported; the product rows of
# those CVEs go in the same transaction, so no feed is read twice.
IMPORT_BATCH = 1000
AFFECT_BATCH = 20000


class RefreshError(Exception):
    """A refresh failed; the previous snapshot keeps serving."""


class RefreshLocked(RefreshError):
    """Another refresh holds the lock."""


def parse_built_at(value):
    """Parse a meta built_at string into an aware datetime, or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.strptime(value, BUILT_AT_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def build_filename(when: datetime) -> str:
    return f"threat-{when:%Y%m%dT%H%M%SZ}.db"


def _unique_build_path(data_dir: Path, when: datetime) -> Path:
    """A build path that does not exist yet, even within the same second."""
    path = Path(data_dir) / build_filename(when)
    n = 1
    while path.exists():
        path = Path(data_dir) / f"threat-{when:%Y%m%dT%H%M%SZ}-{n}.db"
        n += 1
    return path


POINTER_NAME_RE = re.compile(r"^threat-[0-9]{8}T[0-9]{6}Z(-[0-9]+)?\.db$")


def read_pointer(data_dir):
    """Return the build path named by current.txt, or None.

    The name counts only when it is a plain file name matching threat-*.db,
    without a separator or "..". A pointer that exists but does not resolve
    returns None too: the API answers no_data and the refresh loop retries;
    no other build is guessed, because it could be half built.
    """
    data_dir = Path(data_dir)
    try:
        name = (data_dir / POINTER_NAME).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not name or not POINTER_NAME_RE.fullmatch(name):
        return None
    path = data_dir / name
    return path if path.is_file() else None


def _remove_quietly(path):
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


PART_MAX_AGE_SECONDS = 24 * 3600


def _cleanup_stale_parts(cache_dir, log=None) -> None:
    """Remove .part temp files older than a day (killed downloads)."""
    log = log if log is not None else (lambda message: None)
    cache_dir = Path(cache_dir)
    cutoff = time.time() - PART_MAX_AGE_SECONDS
    for part in cache_dir.glob("*.part"):
        try:
            if part.stat().st_mtime < cutoff:
                _remove_quietly(part)
                log(f"removed stale temp file {part.name}")
        except OSError:
            pass


def read_built_at(path):
    """The built_at marker of one build file, or None when the build is
    not finished: the marker is the meta value a successful build writes
    last, so a half-built, marker-less or unreadable file has none."""
    try:
        conn = store.open_read(path)
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'built_at'"
            ).fetchone()
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return None
    if row is None:
        return None
    value = row[0]
    return value if value else None  # an empty marker is no marker


def _cleanup_orphan_builds(data_dir, log=None) -> None:
    """Remove half-built threat-*.db files: those whose meta table has no
    built_at. Builds named by current.txt and builds that finished their
    meta are kept; a finished build must not be deleted before the new one
    is in place. Pruning removes old builds after a successful swap."""
    log = log if log is not None else (lambda message: None)
    data_dir = Path(data_dir)
    named = None
    try:
        named = (data_dir / POINTER_NAME).read_text(encoding="utf-8").strip()
    except OSError:
        pass
    for build in data_dir.glob("threat-*.db"):
        if named and build.name == named:
            continue
        if read_built_at(build) is None:
            _remove_quietly(build)
            log(f"removed half-built {build.name}")


def _try_lock_file(handle) -> bool:
    """Non-blocking exclusive lock of an open file handle. True if acquired.

    The operating system releases the lock when the holding process ends,
    so a leftover lock file never blocks a later refresh.
    """
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl

    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def acquire_lock(data_dir):
    """Create refresh.lock if needed and lock it exclusively, non-blocking.

    Returns the open file handle; keep it open until release_lock. Raises
    RefreshLocked when another process or thread holds the lock. There is
    no age rule and no PID check; the file carries no content, so nothing
    is written or truncated while the lock is held.
    """
    lock_path = Path(data_dir) / LOCK_NAME
    handle = open(lock_path, "a+b")
    handle.seek(0)
    if not _try_lock_file(handle):
        handle.close()
        raise RefreshLocked(f"another refresh holds {lock_path.name}")
    return handle


def release_lock(handle) -> None:
    """Close the handle; closing releases the operating-system lock.

    The file itself stays behind; a leftover file is harmless.
    """
    try:
        handle.close()
    except OSError:
        pass


def needs_refresh(data_dir, max_age_seconds: int = REFRESH_INTERVAL_SECONDS) -> bool:
    """True when data is missing or the current build is older than max_age."""
    path = read_pointer(data_dir)
    if path is None:
        return True
    built = parse_built_at(read_built_at(path))
    if built is None:
        return True  # no finished build: no marker, half-built, unreadable
    age = (datetime.now(timezone.utc) - built).total_seconds()
    return age > max_age_seconds


def prune_old_builds(data_dir, keep: int = MIN_RETAINED_BUILDS, log=None) -> None:
    """Keep the newest `keep` threat-*.db builds; tolerate locked files.

    Never deletes the build current.txt names, whatever the sort order.
    """
    log = log if log is not None else (lambda message: None)
    data_dir = Path(data_dir)
    current_name = None
    try:
        current_name = (data_dir / POINTER_NAME).read_text(encoding="utf-8").strip()
    except OSError:
        pass
    builds = sorted(data_dir.glob("threat-*.db"), key=lambda path: path.name)
    for old in builds[:-keep] if len(builds) > keep else []:
        if current_name and old.name == current_name:
            continue  # this build is being served
        try:
            old.unlink()
        except OSError:
            log(f"could not delete old build {old.name} (in use?)")


def _write_pointer(data_dir, filename: str, attempts: int = 10, delay: float = 0.5):
    """Atomically replace current.txt; retry while readers hold it open."""
    data_dir = Path(data_dir)
    tmp = data_dir / (POINTER_NAME + ".tmp")
    tmp.write_text(filename, encoding="utf-8")
    target = data_dir / POINTER_NAME
    for attempt in range(attempts):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            if attempt == attempts - 1:
                _remove_quietly(tmp)
                raise RefreshError(f"cannot replace {target.name}: file in use")
            time.sleep(delay)
        except OSError as exc:
            # any other write error (ENOSPC, ...) ends as RefreshError
            _remove_quietly(tmp)
            raise RefreshError(f"cannot replace {target.name}") from exc


def _year_list(years, current_year: int):
    if years:
        return sorted({int(year) for year in years})
    return list(range(FULL_BUILD_START_YEAR, current_year + 1))


def _flush_year(conn, cves, affects):
    """Write one batch: the product rows first, then the CVEs, which commit
    both."""
    store.insert_affects(conn, affects)
    return store.insert_cves(conn, cves)


def _import_feed_year(conn, gz_path, year, numbers, cisa=None):
    """Insert one feed year's CVEs and their product rows in one pass.

    Returns (imported, unreadable, ids_skipped, values_nulled).
    `numbers` is the id -> number cache of the build under way, so every
    product is named once. `cisa` is an optional list that receives the
    KEV-shaped row of every CVE of this year whose record carries CISA's
    exploitation date, gathered in the same pass. The CVEs and their product
    rows are written in batches, never all at once. A record with a wrong id
    is skipped and counted in ids_skipped; a wrong score or date becomes null
    and is counted in values_nulled, the CVE stays.
    """
    imported = 0
    unreadable = 0
    nulled = 0
    skipped_ids = [0]
    cves = []
    affects = []
    for item in sources.iter_nvd_products(
        gz_path, year, skipped=skipped_ids, cisa_out=cisa
    ):
        cves.append(item.row)
        unreadable += item.broken
        nulled += item.nulled
        cve_id = item.row["id"]
        for product in item.products:
            affects.append(
                (
                    store.product_number(
                        conn, numbers, product["vendor"], product["product"]
                    ),
                    cve_id,
                    product["version"],
                    product["version_update"],
                    product["start"],
                    product["start_incl"],
                    product["end"],
                    product["end_incl"],
                    product["platform"],
                )
            )
        if len(cves) >= IMPORT_BATCH or len(affects) >= AFFECT_BATCH:
            imported += _flush_year(conn, cves, affects)
            cves = []
            affects = []
    if cves:
        imported += _flush_year(conn, cves, affects)
    return imported, unreadable, skipped_ids[0], nulled


def _nvd_skipped_total(meta):
    """The counts of every feed year of the snapshot, added up."""
    total = {"ids": 0, "values": 0}
    for key, raw in meta.items():
        if not key.startswith("nvd_skipped_"):
            continue
        counts = json.loads(raw)
        total["ids"] += counts["ids"]
        total["values"] += counts["values"]
    return total


def _merge_nvd_cisa(conn, kev_rows, log):
    """Add to the KEV rows the CVEs NVD's record marks as exploited (its
    CISA fields, kept per feed year in the meta) that CISA's own file does
    not list. CISA's file wins where both have the CVE; the row that comes
    from NVD has no word on ransomware. Returns (the rows, the number that
    came from NVD), and the refresh log says how many came this way."""
    meta = store.get_meta(conn)
    known = {row["id"] for row in kev_rows}
    extra = []
    for key in sorted(meta):
        if not key.startswith("nvd_cisa_"):
            continue
        try:
            rows = json.loads(meta[key])
        except ValueError:
            continue
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            cve_id = row.get("id")
            if not isinstance(cve_id, str) or cve_id in known:
                continue  # CISA's file wins where both have it
            known.add(cve_id)
            extra.append(row)
    if extra:
        log(f"kev: {len(extra)} CVEs exploited per NVD, not in CISA's file")
    return list(kev_rows) + extra, len(extra)


def refresh(data_dir, *, years=None, session=None, log=None) -> dict:
    """Build (or fast-path refresh) a snapshot and swap the pointer.

    Raises RefreshError (or RefreshLocked) on any failure; the previous build
    keeps serving and the half-built file is removed.
    """
    log = log if log is not None else (lambda message: None)
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = data_dir / "cache"

    lock = acquire_lock(data_dir)
    unfinished = None  # the new build, until current.txt names it
    try:
        # Everything after taking the lock, the clean-up included, is inside
        # this try; the finally releases the lock.
        _cleanup_stale_parts(cache_dir, log)
        _cleanup_orphan_builds(data_dir, log)
        started = datetime.now(timezone.utc)
        build_path = _unique_build_path(data_dir, started)
        unfinished = build_path
        summary = {
            "build": build_path.name,
            "partial": years is not None,
            "fast": False,
            "cves_imported": 0,
            "epss": 0,
            "kev": 0,
            "cve_count": 0,
            "products": 0,
            "cpe_skipped": 0,
            "nvd_skipped": {"ids": 0, "values": 0},
        }
        prev_path = read_pointer(data_dir)
        prev_counts = None  # (cves, epss, kev) of the previous full build
        fast = False
        if prev_path is not None and years is None:
            try:
                probe = store.open_read(prev_path)
                try:
                    prev_meta = store.get_meta(probe)
                    if (
                        prev_meta.get("partial") != "true"
                        and store.integrity_ok(probe)
                    ):
                        prev_counts = (
                            store.count_cves(probe),
                            store.count_epss(probe),
                            store.count_kev(probe),
                        )
                        if (
                            prev_meta.get("schema_version")
                            == store.SCHEMA_VERSION
                        ):
                            fast = True
                finally:
                    probe.close()
            except (sqlite3.Error, OSError):
                prev_counts = None
                fast = False

        if fast:
            shutil.copyfile(prev_path, build_path)
            conn = sqlite3.connect(str(build_path))
            conn.row_factory = sqlite3.Row
            store.init_schema(conn)
        else:
            conn = store.connect_new(build_path)
        summary["fast"] = fast

        try:
            stored_meta = store.get_meta(conn)
            numbers = {}  # product id -> number, for the build under way
            unreadable = 0
            ids_skipped = 0
            values_nulled = 0
            for year in _year_list(years, started.year):
                try:
                    meta_sha = sources.fetch_nvd_meta_sha256(
                        year, cache_dir, session=session
                    )
                    stored_sha = stored_meta.get(f"nvd_sha_{year}")
                    # a year an older library imported has no CISA fields in
                    # the meta: read its feed again, once
                    if (
                        fast
                        and meta_sha is not None
                        and stored_sha == meta_sha
                        and f"nvd_cisa_{year}" in stored_meta
                    ):
                        # unchanged: skip without any cache content check
                        log(f"feed {year}: unchanged, skipped")
                        continue
                    gz_path = sources.ensure_nvd_feed_gz(
                        year, meta_sha, cache_dir, session=session
                    )
                except sources.NotFoundError:
                    # On 1 January the new year's feed may not exist yet.
                    # Skip only the current year; anything else fails.
                    if year == started.year:
                        log(f"feed {year}: not published yet, skipped")
                        continue
                    raise
                store.delete_feed_year(conn, year)
                cisa = []
                imported, broken, year_ids, year_nulled = _import_feed_year(
                    conn, gz_path, year, numbers, cisa=cisa
                )
                unreadable += broken
                ids_skipped += year_ids
                values_nulled += year_nulled
                store.set_meta(conn, f"nvd_skipped_{year}", json.dumps(
                    {"ids": year_ids, "values": year_nulled},
                    separators=(",", ":"),
                ))
                # the CVEs this year's record marks as exploited, kept per
                # year so a fast refresh that skips an unchanged year still
                # has them for the KEV merge below
                store.set_meta(conn, f"nvd_cisa_{year}", json.dumps(
                    cisa, separators=(",", ":")
                ))
                store.set_meta(conn, f"nvd_sha_{year}", meta_sha or "")
                summary["cves_imported"] += imported
                log(f"feed {year}: {imported} cves imported")

            # What is left out of the data this build serves: records with
            # a wrong id are skipped, a wrong score or date became null and
            # the CVE stays. Counted per feed year, because a fast build
            # imports only the years that changed.
            summary["nvd_skipped"] = _nvd_skipped_total(store.get_meta(conn))
            store.set_meta(conn, "nvd_skipped", json.dumps(
                summary["nvd_skipped"], separators=(",", ":")
            ))
            if ids_skipped or values_nulled:
                log(
                    f"nvd: skipped {ids_skipped} records with wrong ids, "
                    f"nulled {values_nulled} scores or dates"
                )

            # Every year is in: the releases the exact-version rows name
            # are filed under the release products, then products nothing
            # points to are gone and the CVEs a lookup cannot find are
            # counted for the API.
            store.add_release_rows(conn)
            store.finish_products(conn)
            # One product under two spellings: the groups the spelling
            # rule makes from the products and the joined.json file are
            # worked out here and kept in the snapshot's spelling table,
            # so the lookup, the search, the overview and the export merge
            # them with the file's groups. Rebuilt every time, on the full
            # and on the fast path; a snapshot without the table answers
            # as today.
            spelling_groups = spelling_module.spelling_groups(
                (
                    (product_id, cves)
                    for _num, product_id, cves in store.iter_products(conn)
                ),
                environment_module.load_environment().get("joined"),
            )
            spelling_names = store.store_spelling(conn, spelling_groups)
            log(f"spelling: {len(spelling_groups)} groups, {spelling_names} names")
            summary["products"] = store.count_products(conn)
            summary["cpe_skipped"] = unreadable
            if unreadable:
                log(
                    f"cpe: {unreadable} entries skipped, unreadable or "
                    "without vendor and product"
                )

            epss_path = sources.download(
                sources.EPSS_URL, cache_dir, session=session,
                check=sources.check_epss,
            )
            epss_date, epss_rows, epss_skipped = sources.iter_epss(epss_path)
            if epss_skipped:
                log(f"epss: skipped {epss_skipped} rows with invalid scores")
            store.replace_epss(conn, epss_rows)
            store.set_meta(conn, "epss_date", epss_date or "")
            summary["epss"] = len(epss_rows)

            kev_path = sources.download(
                sources.KEV_URL, cache_dir, session=session,
                check=sources.check_kev,
            )
            kev_version, kev_rows = sources.parse_kev(kev_path)
            kev_rows, nvd_kev = _merge_nvd_cisa(conn, kev_rows, log)
            store.replace_kev(conn, kev_rows)
            if years is None:  # a partial build lacks most of NVD on purpose
                kev_only = store.add_kev_only(conn, kev_rows)
                if kev_only:
                    log(f"kev: {kev_only} CVEs not in NVD's files yet")
            store.set_meta(conn, "kev_version", kev_version or "")
            summary["kev"] = len(kev_rows)
            summary["kev_from_nvd"] = nvd_kev

            store.set_meta_many(
                conn,
                {
                    "built_at": started.strftime(BUILT_AT_FORMAT),
                    "schema_version": store.SCHEMA_VERSION,
                    "partial": "true" if years is not None else "false",
                    "cve_count": store.count_cves(conn),
                    "without_products": store.count_without_products(conn),
                },
            )

            # plugins run here: after the bulk import and before the final
            # checks; a single plugin's failure never stops the refresh (the
            # runner marks it stale and goes on)
            summary["plugin_cves"] = plugins_runner.run_plugin_phase(
                conn,
                cache_dir=cache_dir,
                prev_path=None if fast else prev_path,
                years_built=_year_list(years, started.year),
                session=session,
                log=log,
                built_at=started.strftime(BUILT_AT_FORMAT),
            )

            # the first page's data: computed here for all four periods
            # and stored in the snapshot; the overview module owns it. It
            # reads the records and the values the plugins just wrote.
            # The joined groups are the file's and the snapshot's spelling
            # table's, merged, so a product filed under two spellings is
            # one product here too.
            env_data = environment_module.load_environment()
            places, does = overview_module.from_environment(env_data)
            overview_module.build_overviews(
                conn,
                places=places,
                does=does,
                plugins=plugins_loader.read_specs_env(),
                log=log,
                same_of=environment_module.joined_maps(
                    env_data, store.load_spelling(conn)
                )["same_of"],
            )

            # validation before the pointer swap
            if not store.integrity_ok(conn):
                raise RefreshError("integrity_check failed on the new build")
            if store.count_epss(conn) == 0:
                raise RefreshError("epss table is empty")
            if store.count_kev(conn) == 0:
                raise RefreshError("kev table is empty")
            cve_count = store.count_cves(conn)
            epss_count = store.count_epss(conn)
            kev_count = store.count_kev(conn)
            summary["cve_count"] = cve_count
            # A file that is cut short but still parses would silently
            # lower priorities; refuse the build when the counts drop far
            # below the previous full build's.
            if years is None and prev_counts is not None:
                prev_cves, prev_epss, prev_kev = prev_counts
                if prev_cves and cve_count < MIN_CVE_FRACTION * prev_cves:
                    raise RefreshError(
                        f"cve count {cve_count} is below 95% of the previous build ({prev_cves})"
                    )
                if prev_epss and epss_count < MIN_SOURCE_FRACTION * prev_epss:
                    raise RefreshError(
                        f"epss count {epss_count} is below 90% of the previous build ({prev_epss})"
                    )
                if prev_kev and kev_count < MIN_SOURCE_FRACTION * prev_kev:
                    raise RefreshError(
                        f"kev count {kev_count} is below 90% of the previous build ({prev_kev})"
                    )
        finally:
            conn.close()

        _write_pointer(data_dir, build_path.name)
        unfinished = None
        prune_old_builds(data_dir, log=log)
        summary["seconds"] = round(
            (datetime.now(timezone.utc) - started).total_seconds(), 1
        )
        log(f"refresh complete: {summary['cve_count']} cves in {summary['seconds']}s")
        return summary
    except BaseException as exc:
        if unfinished is not None:
            _remove_quietly(unfinished)
        if isinstance(exc, (RefreshError, sources.SourceError)):
            raise
        if isinstance(exc, Exception):
            # Every other failure ends as a RefreshError with short safe
            # text; the original exception stays chained for the log.
            raise RefreshError(f"{type(exc).__name__} during build") from exc
        raise  # KeyboardInterrupt and friends pass through unchanged
    finally:
        release_lock(lock)


def main(argv=None) -> int:
    from .config import ConfigError, load_settings

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib refresh",
        description="Build or refresh the local CVE snapshot.",
    )
    parser.add_argument(
        "--years",
        help="comma-separated feed years for development builds, e.g. 2024,2025",
    )
    parser.add_argument(
        "--data-dir", default=None, help="snapshot directory (default: THREAT_DATA_DIR)"
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2

    data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir

    years = None
    if args.years:
        try:
            years = sorted({int(part) for part in args.years.split(",") if part.strip()})
        except ValueError:
            parser.error("--years must be comma-separated integers, e.g. 2024,2025")
        if not years:
            parser.error("--years must not be empty")

    def log(message):
        print(message, flush=True)

    try:
        summary = refresh(data_dir, years=years, log=log)
    except (RefreshError, sources.SourceError) as exc:
        print(f"refresh failed: {exc}", file=sys.stderr, flush=True)
        return 1
    except Exception as exc:  # noqa: BLE001 - report any failure, exit non-zero
        print(f"refresh failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    print(json.dumps(summary), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
