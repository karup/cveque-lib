"""SQLite snapshot build and read.

One database file per build. Readers open the file read-only through the
current.txt pointer; writers only ever build a new file and then swap the
pointer, because Windows cannot replace an open database.

The plugin tables (sources, source_metrics, source_values,
source_records) and the overview table are created with IF NOT EXISTS and
SCHEMA_VERSION was not raised: an API must also work with a snapshot that
has none of them. The write functions below do not commit; the refresh's
plugin phase owns their transaction (one SAVEPOINT per plugin), so a
failed plugin rolls back to the old values.

The release_rows table is created the same way, by the release step
(`add_release_rows`), which runs once at the end of a refresh, before
`finish_products`: it holds the shapes of the rows that step adds under
the release products, so a fast refresh reads the rows a build before
added as its own rows and not as the record's, and so the overview names
a CVE with the products it had before the step.

The product tables (products, affects) came with SCHEMA_VERSION 3, so an
old snapshot is rebuilt instead of served without them; the read side still
tolerates a file that has none.

SCHEMA_VERSION 5: the affects rows now also come from the
reporter's `affected` field, for the CVEs whose configurations hold no
cpeMatch. An old snapshot cannot hold those rows, so the version is raised
and the next refresh rebuilds every year once; the old snapshot stays a
readable file until the new one is swapped in. The schema itself (the
tables and their columns) is unchanged.

SCHEMA_VERSION 6: the reporter's rows are read again
(pre-releases, the rpm versions that are product versions, the release in
the CPE, the hand names), so the values of the rows change although the
columns do not. The version is raised so the next refresh rebuilds every
year once instead of fast-pathing the old rows; an old snapshot stays a
readable file. The schema itself is unchanged.

SCHEMA_VERSION 7: an affected range whose start
equals its exclusive end reads as "everything before it", so rows change
again.

SCHEMA_VERSION 8: an old record (a CVE id below 2018) that names no
versions - a CPE match with "*" as its version, no range and no update -
becomes a "-" row ("check by hand") instead of an "every version" row,
so the values of the rows change although the columns do not. The
version is raised so the next refresh rebuilds every year once, from the
feeds it already has; an old snapshot stays a readable file until the new
one is swapped in. The schema itself is unchanged.

SCHEMA_VERSION 9: a release-line product (redhat:enterprise_linux and its
kinds, debian:debian_linux) whose CPE match names the exact version "N.0"
with no update and no range becomes a row of version "N" ("7.0" is the
release line 7, not the one release 7.0), so the values of the rows
change although the columns do not. The version is raised so the next
refresh rebuilds every year once, from the feeds it already has; an old
snapshot stays a readable file until the new one is swapped in. The
schema itself is unchanged.
"""

import json
import re
import sqlite3
from functools import lru_cache
from pathlib import Path

SCHEMA_VERSION = "9"

# Lookups are chunked to at most this many bound parameters per statement.
LOOKUP_CHUNK = 500

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    feed_year INTEGER,
    status TEXT,
    published TEXT,
    modified TEXT,
    vendor TEXT,
    product TEXT,
    description TEXT,
    metrics TEXT,
    kev_added TEXT
);
CREATE INDEX IF NOT EXISTS idx_cves_feed_year ON cves(feed_year);
CREATE TABLE IF NOT EXISTS epss (
    id TEXT PRIMARY KEY,
    score REAL,
    percentile REAL
);
CREATE TABLE IF NOT EXISTS kev (
    id TEXT PRIMARY KEY,
    added TEXT,
    due TEXT,
    ransomware INTEGER,
    name TEXT,
    vendor_project TEXT,
    product TEXT
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    manifest TEXT,
    version INTEGER,
    status TEXT,
    updated_at TEXT,
    cves INTEGER,
    error TEXT
);
CREATE TABLE IF NOT EXISTS source_metrics (
    num INTEGER PRIMARY KEY,
    source TEXT,
    metric TEXT,
    UNIQUE(source, metric)
);
CREATE TABLE IF NOT EXISTS source_values (
    cve TEXT,
    metric INTEGER,
    value,
    PRIMARY KEY(cve, metric)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS source_records (
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    cve TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (source, kind, cve, key, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_source_records_kind_cve
    ON source_records (kind, cve);
CREATE TABLE IF NOT EXISTS overview (
    period TEXT PRIMARY KEY,
    data TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS products (
    num INTEGER PRIMARY KEY,
    id TEXT UNIQUE,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    vkey TEXT NOT NULL,
    pkey TEXT NOT NULL,
    cves INTEGER,
    nrows INTEGER
);
CREATE TABLE IF NOT EXISTS affects (
    product INTEGER NOT NULL,
    cve TEXT NOT NULL,
    version TEXT NOT NULL,
    version_update TEXT NOT NULL,
    start TEXT NOT NULL,
    start_incl INTEGER NOT NULL,
    end TEXT NOT NULL,
    end_incl INTEGER NOT NULL,
    platform INTEGER NOT NULL,
    PRIMARY KEY (product, cve, version, version_update, start,
                 start_incl, end, end_incl, platform)
) WITHOUT ROWID;
"""

KEV_ONLY_YEAR = 0  # the feed year of the rows `add_kev_only` makes

_CVE_COLUMNS = (
    "id",
    "feed_year",
    "status",
    "published",
    "modified",
    "vendor",
    "product",
    "description",
    "metrics",
    "kev_added",
)


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)


def connect_new(path) -> sqlite3.Connection:
    """Create (or open) a build database and ensure the schema exists."""
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    init_schema(conn)
    conn.commit()
    return conn


def open_read(path) -> sqlite3.Connection:
    """Open an existing build strictly read-only (file:...?mode=ro, uri=True)."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------- write side


def insert_cves(conn: sqlite3.Connection, rows) -> int:
    """Insert cve row dicts. Accepts any iterable (streamed from a feed)."""
    sql = (
        "INSERT OR REPLACE INTO cves ("
        + ",".join(_CVE_COLUMNS)
        + ") VALUES ("
        + ",".join("?" for _ in _CVE_COLUMNS)
        + ")"
    )
    tuples = (
        tuple(row.get(col) for col in _CVE_COLUMNS) for row in rows
    )
    cursor = conn.executemany(sql, tuples)
    conn.commit()
    return cursor.rowcount if cursor.rowcount is not None else 0


def delete_feed_year(conn: sqlite3.Connection, feed_year: int) -> None:
    """Drop one feed year's CVEs and the product rows that name them.

    The affects rows go first: once the CVEs are gone, their feed year is
    unknown. Products nothing points to are removed at the end of the
    refresh, not here, because another year may still name them.
    """
    if product_tables_present(conn):
        conn.execute(
            "DELETE FROM affects WHERE cve IN "
            "(SELECT id FROM cves WHERE feed_year = ?)",
            (feed_year,),
        )
    conn.execute("DELETE FROM cves WHERE feed_year = ?", (feed_year,))
    conn.commit()


def replace_epss(conn: sqlite3.Connection, rows) -> None:
    """Replace the whole epss table. rows: iterable of (id, score, percentile)."""
    conn.execute("DELETE FROM epss")
    conn.executemany("INSERT OR REPLACE INTO epss (id, score, percentile) VALUES (?,?,?)", rows)
    conn.commit()


def replace_kev(conn: sqlite3.Connection, rows) -> None:
    """Replace the whole kev table and resync cves.kev_added.

    rows: iterable of dicts with id, added, due, ransomware, name.
    """
    conn.execute("DELETE FROM kev")
    conn.executemany(
        "INSERT OR REPLACE INTO kev (id, added, due, ransomware, name,"
        " vendor_project, product) VALUES (?,?,?,?,?,?,?)",
        (
            (
                r["id"],
                r["added"],
                r["due"],
                r["ransomware"],
                r["name"],
                r.get("vendor_project"),
                r.get("product"),
            )
            for r in rows
        ),
    )
    conn.execute("UPDATE cves SET kev_added = NULL")
    conn.execute(
        "UPDATE cves SET kev_added = (SELECT kev.added FROM kev WHERE kev.id = cves.id)"
    )
    conn.commit()


def add_kev_only(conn: sqlite3.Connection, rows) -> int:
    """Give every CVE of these KEV rows that no NVD feed holds yet a row of
    its own, with CISA's words: CISA can list a CVE days before NVD
    publishes it. Made anew each time, so it goes when the feed brings the
    record. Call it after `replace_kev`. Returns how many there are."""
    delete_feed_year(conn, KEV_ONLY_YEAR)
    known = {row[0] for row in conn.execute(
        "SELECT c.id FROM cves c JOIN kev k ON k.id = c.id"
    )}
    return insert_cves(conn, [
        {
            "id": row["id"],
            "feed_year": KEV_ONLY_YEAR,
            "status": "awaiting analysis",
            "description": row.get("description"),
            "kev_added": row["added"],
        }
        for row in rows
        if row["id"] not in known
    ])


def set_meta(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, "" if value is None else str(value))
    )
    conn.commit()


def set_meta_many(conn: sqlite3.Connection, mapping: dict) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        ((k, "" if v is None else str(v)) for k, v in mapping.items()),
    )
    conn.commit()


def get_meta(conn: sqlite3.Connection) -> dict:
    return {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM meta")}


# ---------------------------------------------------------------- read side


def _chunks(items):
    """The items in slices of at most LOOKUP_CHUNK, for IN (...) queries."""
    items = list(items)
    for i in range(0, len(items), LOOKUP_CHUNK):
        yield items[i : i + LOOKUP_CHUNK]


def _chunked_lookup(conn: sqlite3.Connection, ids, table: str, columns: str, where: str):
    out = {}
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = f"SELECT {columns} FROM {table} WHERE {where} ({placeholders})"
        for row in conn.execute(sql, chunk):
            out[row[0]] = tuple(row)
    return out


def lookup_cves(conn: sqlite3.Connection, ids) -> dict:
    """id -> row dict for known ids, looked up in chunks of at most 500."""
    columns = ",".join(_CVE_COLUMNS)
    found = _chunked_lookup(conn, ids, "cves", columns, "id IN")
    return {
        cve_id: dict(zip(_CVE_COLUMNS, values)) for cve_id, values in found.items()
    }


def fetch_cve(conn: sqlite3.Connection, cve_id: str):
    columns = ",".join(_CVE_COLUMNS)
    row = conn.execute(f"SELECT {columns} FROM cves WHERE id = ?", (cve_id,)).fetchone()
    return dict(zip(_CVE_COLUMNS, tuple(row))) if row is not None else None


def lookup_epss(conn: sqlite3.Connection, ids) -> dict:
    """id -> (score, percentile) for known ids, chunked."""
    found = _chunked_lookup(conn, ids, "epss", "id,score,percentile", "id IN")
    return {cve_id: (values[1], values[2]) for cve_id, values in found.items()}


def lookup_kev(conn: sqlite3.Connection, ids) -> dict:
    """id -> row dict for known KEV ids, chunked."""
    columns = "id,added,due,ransomware,name,vendor_project,product"
    found = _chunked_lookup(conn, ids, "kev", columns, "id IN")
    return {
        cve_id: {
            "id": values[0],
            "added": values[1],
            "due": values[2],
            "ransomware": values[3],
            "name": values[4],
            "vendor_project": values[5],
            "product": values[6],
        }
        for cve_id, values in found.items()
    }


def count_cves(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]


def count_epss(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0]


def count_kev(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]


def count_products(conn: sqlite3.Connection) -> int:
    """Products this snapshot knows; 0 when it has no product tables."""
    if not product_tables_present(conn):
        return 0
    return conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]


def integrity_ok(conn: sqlite3.Connection) -> bool:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    return row is not None and row[0] == "ok"


def has_table(conn: sqlite3.Connection, name: str) -> bool:
    """True when the snapshot has a table of this name."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


# ---------------------------------------------------------------- plugin side
#
# Write side: no function here commits. The refresh's plugin phase runs
# inside one transaction with a SAVEPOINT per plugin, so a failing plugin
# rolls back to the values the previous build wrote.


def plugin_tables_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the plugin tables (old ones do not)."""
    return has_table(conn, "sources")


_SOURCE_COLUMNS = "id, manifest, version, status, updated_at, cves, error"


def register_source_metrics(conn: sqlite3.Connection, source: str,
                            metric_ids) -> dict:
    """metric id -> number for one source; existing numbers are reused."""
    metric_ids = list(metric_ids)
    conn.executemany(
        "INSERT OR IGNORE INTO source_metrics (source, metric) VALUES (?, ?)",
        ((source, metric) for metric in metric_ids),
    )
    numbers = {}
    for metric in metric_ids:
        row = conn.execute(
            "SELECT num FROM source_metrics WHERE source = ? AND metric = ?",
            (source, metric),
        ).fetchone()
        numbers[metric] = row[0]
    return numbers


def delete_source_metrics_except(conn: sqlite3.Connection, source: str,
                                 keep) -> None:
    """Drop this source's metric rows for metrics it no longer defines, and
    the values that reference those numbers: a number may be given to
    another metric later, so the old rows must not survive."""
    keep = list(keep)
    if keep:
        placeholders = ",".join("?" for _ in keep)
        conn.execute(
            f"DELETE FROM source_values WHERE metric IN "
            f"(SELECT num FROM source_metrics WHERE source = ? "
            f"AND metric NOT IN ({placeholders}))",
            (source, *keep),
        )
        conn.execute(
            f"DELETE FROM source_metrics WHERE source = ? AND metric NOT IN "
            f"({placeholders})",
            (source, *keep),
        )
    else:
        conn.execute(
            "DELETE FROM source_values WHERE metric IN "
            "(SELECT num FROM source_metrics WHERE source = ?)",
            (source,),
        )
        conn.execute("DELETE FROM source_metrics WHERE source = ?", (source,))


def delete_source_values(conn: sqlite3.Connection, source: str) -> None:
    """Drop every value of one source (its metrics' numbers)."""
    conn.execute(
        "DELETE FROM source_values WHERE metric IN "
        "(SELECT num FROM source_metrics WHERE source = ?)",
        (source,),
    )


def set_source_row(conn: sqlite3.Connection, source_id: str, manifest,
                   version, status, updated_at, cves, error) -> None:
    conn.execute(
        f"INSERT OR REPLACE INTO sources ({_SOURCE_COLUMNS}) "
        "VALUES (?,?,?,?,?,?,?)",
        (source_id, manifest, version, status, updated_at, cves, error),
    )


def get_source_row(conn: sqlite3.Connection, source_id: str):
    row = conn.execute(
        f"SELECT {_SOURCE_COLUMNS} FROM sources WHERE id = ?", (source_id,)
    ).fetchone()
    return dict(zip(("id", "manifest", "version", "status", "updated_at",
                     "cves", "error"), tuple(row))) if row is not None else None


def count_source_values(conn: sqlite3.Connection, source: str) -> int:
    """Distinct CVEs this source holds values for."""
    row = conn.execute(
        "SELECT COUNT(DISTINCT cve) FROM source_values WHERE metric IN "
        "(SELECT num FROM source_metrics WHERE source = ?)",
        (source,),
    ).fetchone()
    return row[0]


def seed_source_from(conn_source: sqlite3.Connection,
                     conn_dest: sqlite3.Connection, source_id: str) -> None:
    """Copy one source's rows from a previous build into the new one.

    The metric numbers come over unchanged, so the old values still
    resolve. Nothing is committed; the caller owns the transaction.
    """
    row = conn_source.execute(
        f"SELECT manifest, version, status, updated_at, cves, error "
        f"FROM sources WHERE id = ?",
        (source_id,),
    ).fetchone()
    if row is None:
        return
    conn_dest.execute(
        f"INSERT OR REPLACE INTO sources ({_SOURCE_COLUMNS}) "
        "VALUES (?,?,?,?,?,?,?)",
        (source_id, *tuple(row)),
    )
    conn_dest.executemany(
        "INSERT OR REPLACE INTO source_metrics (num, source, metric) "
        "VALUES (?,?,?)",
        (
            (num, source_id, metric)
            for num, metric in conn_source.execute(
                "SELECT num, metric FROM source_metrics WHERE source = ?",
                (source_id,),
            )
        ),
    )
    conn_dest.executemany(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        (
            (cve, metric, value)
            for cve, metric, value in conn_source.execute(
                "SELECT sv.cve, sv.metric, sv.value FROM source_values sv "
                "JOIN source_metrics sm ON sm.num = sv.metric "
                "WHERE sm.source = ?",
                (source_id,),
            )
        ),
    )


def load_sources(conn: sqlite3.Connection) -> list:
    """All plugin source rows ordered by id; [] when the table is absent."""
    if not plugin_tables_present(conn):
        return []
    return [
        dict(zip(("id", "manifest", "version", "status", "updated_at",
                  "cves", "error"), tuple(row)))
        for row in conn.execute(f"SELECT {_SOURCE_COLUMNS} FROM sources ORDER BY id")
    ]


def manifest_is_public(manifest) -> bool:
    """True when a stored manifest declares its source public: the
    plugins that ship do, the plugins from others do not. A manifest
    without the property (an older snapshot wrote none) or one that
    cannot be read is not public."""
    if not manifest:
        return False
    try:
        data = json.loads(manifest)
    except (ValueError, TypeError):
        return False
    return isinstance(data, dict) and data.get("public") is True


def manifest_spec(manifest):
    """The THREAT_PLUGINS spec stored in a manifest, or None: the one
    reader of that field, for the facts' decision order and the runner's
    search of a source whose plugin cannot be imported."""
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


def public_source_ids(conn: sqlite3.Connection) -> frozenset:
    """The ids of the sources whose manifest is public; the export takes
    only these, in every file it writes."""
    if not plugin_tables_present(conn):
        return frozenset()
    return frozenset(
        row[0]
        for row in conn.execute("SELECT id, manifest FROM sources")
        if manifest_is_public(row[1])
    )


# ---------------------------------------------------------------- records
# One table for every record kind (plugins/records.py); a plugin writes
# (source, kind, cve, key, value) rows during a refresh, and readers ask
# for one kind without knowing which plugin delivered it.

_RECORD_SQL = (
    "INSERT OR REPLACE INTO source_records (source, kind, cve, key, value) "
    "VALUES (?,?,?,?,?)"
)


def records_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the source_records table (old ones do
    not); the read side works without it, with fewer records."""
    return has_table(conn, "source_records")


def insert_records(conn: sqlite3.Connection, rows) -> None:
    """Insert (source, kind, cve, key, value) rows. Not committed; the
    caller owns the transaction, like the value writes."""
    conn.executemany(_RECORD_SQL, rows)


def delete_source_records(conn: sqlite3.Connection, source: str) -> None:
    """Drop every record of one source."""
    conn.execute("DELETE FROM source_records WHERE source = ?", (source,))


def count_source_records(conn: sqlite3.Connection, source: str) -> int:
    """Distinct CVEs this source holds records for; 0 without the table
    (a snapshot from before records)."""
    if not records_present(conn):
        return 0
    row = conn.execute(
        "SELECT COUNT(DISTINCT cve) FROM source_records WHERE source = ?",
        (source,),
    ).fetchone()
    return row[0]


def source_has_data(conn: sqlite3.Connection, source: str) -> bool:
    """True when the source holds any value or record: a failed update is
    then stale, not no_data."""
    return (
        count_source_values(conn, source) > 0
        or count_source_records(conn, source) > 0
    )


def seed_source_records_from(conn_source: sqlite3.Connection,
                             conn_dest: sqlite3.Connection,
                             source_id: str) -> None:
    """Copy one source's records from a previous build into the new one.
    Nothing is committed; the caller owns the transaction."""
    conn_dest.executemany(
        _RECORD_SQL,
        conn_source.execute(
            "SELECT source, kind, cve, key, value FROM source_records "
            "WHERE source = ?",
            (source_id,),
        ),
    )


def records(conn: sqlite3.Connection, kind: str, ids) -> dict:
    """{cve: [(key, value), ...]} for these ids, one record kind, from any
    source; {} when the table is absent. Chunked like the other lookups."""
    if not records_present(conn):
        return {}
    out = {}
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = (
            f"SELECT cve, key, value FROM source_records WHERE kind = ? "
            f"AND cve IN ({placeholders})"
        )
        for row in conn.execute(sql, (kind, *chunk)):
            out.setdefault(row[0], []).append((row[1], row[2]))
    return out


def records_for_cves(conn: sqlite3.Connection, ids, *, only_sources=None) -> dict:
    """{cve: {kind: [(key, value), ...]}} for these CVEs, every record
    kind, from any source; {} when the table is absent. The export reads
    all kinds without naming one. `only_sources` restricts the rows to
    these source ids (the export passes the public ones); None takes
    every source. Chunked like the other lookups."""
    if not records_present(conn):
        return {}
    if only_sources is not None:
        only_sources = sorted(only_sources)
        if not only_sources:
            return {}
    out = {}
    source_sql = ""
    if only_sources is not None:
        source_sql = (
            " AND source IN ("
            + ",".join("?" for _ in only_sources) + ")"
        )
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = (
            f"SELECT cve, kind, key, value FROM source_records "
            f"WHERE cve IN ({placeholders}){source_sql}"
        )
        params = list(chunk)
        if only_sources is not None:
            params.extend(only_sources)
        for row in conn.execute(sql, params):
            out.setdefault(row[0], {}).setdefault(row[1], []).append(
                (row[2], row[3])
            )
    return out


# ---------------------------------------------------------------- overview
# One row per period: the first page's data, computed at the end of a
# refresh and stored. An older snapshot has no table (or no row); the
# read side computes once and keeps the answer instead.

def overview_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the overview table (old ones do not)."""
    return has_table(conn, "overview")


def store_overview(conn: sqlite3.Connection, period: str, data: dict) -> None:
    """Store one period's overview answer. Not committed; the caller owns
    the transaction (the refresh owns it at the end of the build)."""
    conn.execute(
        "INSERT OR REPLACE INTO overview (period, data) VALUES (?, ?)",
        (period, json.dumps(data, separators=(",", ":"), ensure_ascii=False)),
    )


def load_overview(conn: sqlite3.Connection, period: str):
    """One period's stored answer, or None: no table, no row, or a row
    that cannot be read."""
    if not overview_present(conn):
        return None
    row = conn.execute(
        "SELECT data FROM overview WHERE period = ?", (period,)
    ).fetchone()
    if row is None:
        return None
    try:
        data = json.loads(row[0])
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def snapshot_anchor(conn: sqlite3.Connection):
    """The newest date of the snapshot: the newest published or KEV-added
    date, "YYYY-MM-DD", or None when the snapshot names neither."""
    published = conn.execute("SELECT MAX(published) FROM cves").fetchone()[0]
    added = conn.execute("SELECT MAX(added) FROM kev").fetchone()[0]
    dates = [
        value[:10] for value in (published, added)
        if isinstance(value, str) and len(value) >= 10
    ]
    return max(dates) if dates else None


def newest_published(conn: sqlite3.Connection):
    """The newest publication time of the snapshot as the record gives it,
    "YYYY-MM-DDTHH:MM:SS.mmm", or None."""
    return conn.execute("SELECT MAX(published) FROM cves").fetchone()[0]


def window_rows(conn: sqlite3.Connection, since: str):
    """The CVEs published on or after `since`, a day or a time, or added to
    KEV on or after its day (CISA gives no time), and not rejected: the rows
    the overview computes from. One pass, ordered by id for a stable
    computation. The KEV columns are aliased apart from the
    CPE ones; `published` is not needed by the answer."""
    return conn.execute(
        "SELECT c.id, c.metrics, c.description, "
        "c.vendor AS cve_vendor, c.product AS cve_product, "
        "e.score AS epss, k.added AS kev_added, "
        "k.vendor_project AS kev_vendor, k.product AS kev_product "
        "FROM cves c "
        "LEFT JOIN epss e ON e.id = c.id "
        "LEFT JOIN kev k ON k.id = c.id "
        "WHERE c.status != 'rejected' "
        "AND (c.published >= ? OR k.added >= ?) "
        "ORDER BY c.id",
        (since, since[:10]),
    )


def source_metric_types(conn: sqlite3.Connection) -> dict:
    """Map "<source>.<metric>" to its type, from the stored manifests.

    A manifest that cannot be read is skipped; the API only needs the
    database, never the plugin code.
    """
    types = {}
    for row in load_sources(conn):
        manifest = row["manifest"]
        if not manifest:
            continue
        try:
            data = json.loads(manifest)
        except (ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        for metric in data.get("metrics") or []:
            if not isinstance(metric, dict):
                continue
            metric_id = metric.get("id")
            metric_type = metric.get("type")
            if metric_id and metric_type:
                types[f"{row['id']}.{metric_id}"] = metric_type
    return types


def resolve_metric_nums(conn: sqlite3.Connection, full_ids) -> dict:
    """Map "<source>.<metric>" to its number for the ones this snapshot
    knows; unknown names are dropped. A snapshot without the plugin tables
    knows none, and a name SQLite cannot encode (an unpaired surrogate)
    can never be stored, so it is unknown too."""
    if not plugin_tables_present(conn):
        return {}
    numbers = {}
    for full in full_ids:
        source, _, metric = str(full).partition(".")
        try:
            row = conn.execute(
                "SELECT num FROM source_metrics WHERE source = ? AND metric = ?",
                (source, metric),
            ).fetchone()
        except UnicodeEncodeError:
            continue
        if row is not None:
            numbers[full] = row[0]
    return numbers


def lookup_extra_values(conn: sqlite3.Connection, ids, numbers) -> dict:
    """cve -> {number: value} for the given metric numbers, chunked."""
    numbers = list(numbers)
    out = {}
    if not numbers or not plugin_tables_present(conn):
        return out
    num_placeholders = ",".join("?" for _ in numbers)
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = (
            "SELECT cve, metric, value FROM source_values "
            f"WHERE cve IN ({placeholders}) AND metric IN ({num_placeholders})"
        )
        for row in conn.execute(sql, (*chunk, *numbers)):
            out.setdefault(row[0], {})[row[1]] = row[2]
    return out


def lookup_all_extra_values(conn: sqlite3.Connection, cve_id: str) -> dict:
    """Map "<source>.<metric>" to the value for every plugin value of one
    CVE."""
    if not plugin_tables_present(conn):
        return {}
    return {
        f"{row[0]}.{row[1]}": row[2]
        for row in conn.execute(
            "SELECT sm.source, sm.metric, sv.value FROM source_values sv "
            "JOIN source_metrics sm ON sm.num = sv.metric WHERE sv.cve = ?",
            (cve_id,),
        )
    }


# ---------------------------------------------------------------- product side
#
# products and affects answer "which CVEs affect the product I run". The
# refresh fills both in the same pass that imports a feed year; a year that
# is imported again loses its old rows first.
#
# products keeps the vendor and the product apart, and a search text for
# each, so SQLite does the searching, the sorting and the limiting. The id
# ("vendor:product") is the key of the answer, and either name may hold a
# colon, so the two are never read back out of it.


_SEARCH_SEPARATORS_RE = re.compile(r"[\s_\-]+")

# The columns a lookup needs; a snapshot without them is rebuilt.
_PRODUCT_COLUMNS = frozenset({"vendor", "product", "vkey", "pkey", "nrows"})


def search_key(text):
    """Lower case, with space, "_" and "-" all one space.

    The search text of a product and of a query are made the same way, so
    "big box", "big_box" and "BIG-BOX" all find "big_box".
    """
    if not isinstance(text, str):
        return ""
    return _SEARCH_SEPARATORS_RE.sub(" ", text.lower()).strip()


def _like_escape(text):
    """A LIKE text where "%", "_" and "\\" are plain characters."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def product_tables_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the product tables as this code reads them.

    A snapshot built with the first version 3 has products without the
    vendor, product and search columns. It is rebuilt (the schema version
    moved on), and until then the API answers as if it had no product data
    instead of raising.
    """
    if not has_table(conn, "products"):
        return False
    columns = {item[1] for item in conn.execute("PRAGMA table_info(products)")}
    return _PRODUCT_COLUMNS <= columns


_AFFECTS_COLUMNS = (
    "product",
    "cve",
    "version",
    "version_update",
    "start",
    "start_incl",
    "end",
    "end_incl",
    "platform",
)


def product_number(conn: sqlite3.Connection, numbers: dict, vendor: str,
                   product: str) -> int:
    """The number of one product, giving it a new one when unknown.

    `numbers` is the (vendor, product) -> number cache of the build under
    way, so each product is looked up and inserted once.
    """
    key = (vendor, product)
    num = numbers.get(key)
    if num is not None:
        return num
    product_id = f"{vendor}:{product}"
    conn.execute(
        "INSERT OR IGNORE INTO products (id, vendor, product, vkey, pkey) "
        "VALUES (?, ?, ?, ?, ?)",
        (product_id, vendor, product, search_key(vendor), search_key(product)),
    )
    row = conn.execute(
        "SELECT num FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    num = row[0]
    numbers[key] = num
    return num


def insert_affects(conn: sqlite3.Connection, rows) -> int:
    """Insert affects rows; a row that is already there is ignored.

    rows: iterable of tuples in _AFFECTS_COLUMNS order, the product number
    already assigned. Does not commit; the caller owns the transaction.
    """
    cursor = conn.executemany(
        "INSERT OR IGNORE INTO affects (" + ",".join(_AFFECTS_COLUMNS) + ") "
        "VALUES (" + ",".join("?" for _ in _AFFECTS_COLUMNS) + ")",
        rows,
    )
    return cursor.rowcount if cursor.rowcount is not None else 0


def finish_products(conn: sqlite3.Connection) -> None:
    """Remove the products nothing points to and count the rows of the rest.

    Runs once at the end of a refresh, when every year is in: a product of
    one year may still be named by another. `cves` is the number of CVEs a
    product names; `nrows` is the number of affects rows behind it, which is
    the work a lookup of that product would do.
    """
    if not product_tables_present(conn):
        return
    conn.execute("DELETE FROM products WHERE num NOT IN (SELECT product FROM affects)")
    conn.execute(
        "UPDATE products SET "
        "cves = (SELECT COUNT(DISTINCT cve) FROM affects "
        "WHERE affects.product = products.num), "
        "nrows = (SELECT COUNT(*) FROM affects "
        "WHERE affects.product = products.num)"
    )
    conn.commit()


# ------------------------------------------------------------- release rows
#
# NVD files a release two ways: the product itself ("microsoft:
# windows_server_2012_r2") and the general product with the release as its
# exact version ("microsoft:windows_server_2012", version "r2"). The rows
# of the second way name the release too, but under the general product, so
# a lookup of the release product misses them. `add_release_rows`, the one
# step at the end of a refresh before `finish_products`, files those rows
# under the release product; `release_rows` keeps the shapes the step adds,
# so a fast refresh reads the rows a build before added as its own rows and
# not as the record's, and the overview names a CVE as it did before.

_RELEASE_KEY_SIGNS_RE = re.compile(r"[^a-z0-9.]+")

_RELEASE_ROWS_SCHEMA = """
CREATE TABLE IF NOT EXISTS release_rows (
    product INTEGER NOT NULL,
    cve TEXT NOT NULL,
    version_update TEXT NOT NULL,
    platform INTEGER NOT NULL,
    PRIMARY KEY (product, cve, version_update, platform)
) WITHOUT ROWID
"""

# A row a release is made from: an exact version (not empty, "*" or "-")
# and no start and no end. The vendor and the product come from the
# products table; the columns are aliased apart, for a row holds no names.
_RELEASE_SOURCE_SQL = (
    "SELECT p.vendor AS vendor, p.product AS product, a.cve AS cve, "
    "a.version AS version, a.version_update AS version_update, "
    "a.platform AS platform "
    "FROM affects a JOIN products p ON p.num = a.product "
    "WHERE TRIM(a.version) NOT IN ('', '*', '-') "
    "AND TRIM(a.start) = '' AND TRIM(a.end) = ''"
)


@lru_cache(maxsize=131072)
def release_key(text):
    """The key of a version or update text in a release product name:
    lower case, every run of signs other than a-z, 0-9 and "." becomes one
    "_", and none at the ends. "R2" gives "r2"; "se2021" stays.

    The step asks the same version and update texts over and over, so the
    key is memoised; the function is pure, a lost entry only costs one more
    computation."""
    if not isinstance(text, str):
        return ""
    return _RELEASE_KEY_SIGNS_RE.sub("_", text.lower()).strip("_")


def _release_candidates(vendor, product, version, update):
    """((product id, the update its row carries), ...) the release product
    ids one eligible row names: the release of the version, and the
    release of version and update when the row names one. The update of
    the row stays on the release of the version; the release of version
    and update names the update, so its row carries none."""
    base = f"{vendor}:{product}_{release_key(version)}"
    update_text = (update or "").strip()
    if update_text in ("", "*", "-"):
        return ((base, ""),)
    return ((base, update), (f"{base}_{release_key(update)}", ""))


def add_release_rows(conn: sqlite3.Connection) -> int:
    """File under the release product the CVEs the exact-version rows name.

    One step at the end of a refresh, before `finish_products`, on every
    path that builds a snapshot. For every row of `affects` with an exact
    version (not empty, "*" or "-") and no start and no end, the release
    product is "<vendor>:<product>_<key(version)>", and, when the row names
    an update, also "<vendor>:<product>_<key(version)>_<key(update)>", the
    key being `release_key`. It must exist already as a product of its own;
    no new product is ever made. The release product gets a row for this
    CVE with version "-" (the record names the release and no build, so the
    answer is "check by hand"), no range, the same platform, and the update
    of the row, or no update when the update was part of the name - but
    only when the release product has no row of its own for this CVE: its
    own rows are more precise, and an uncertain row beside them would bring
    back repaired CVEs. The rows of the general product stay.

    Every row is added from what stood there before the step, so nothing
    depends on an order. The shapes of the rows the step puts under the
    release products are kept in `release_rows`: a fast refresh carries
    them over with the rows they belong to and reads them as this step's
    rows, so the step gives the same result as a full build, and
    `products_of_cves` leaves them out, so the overview names a CVE with
    the products it had before the step.

    Returns the number of rows added.
    """
    if not product_tables_present(conn):
        return 0
    conn.execute(_RELEASE_ROWS_SCHEMA)
    # The shapes the step added in the build before: a fast refresh carries
    # the table over, and the rows they belong to are still the step's.
    recorded = {
        (product, cve, version_update, platform)
        for product, cve, version_update, platform in conn.execute(
            "SELECT product, cve, version_update, platform FROM release_rows"
        )
    }
    # One pass: the release product ids the eligible rows name. The
    # distinct (vendor, product, version, update) combinations are far
    # fewer than the rows they come from, and the ids depend only on them.
    candidate_ids = set()
    for vendor, product, version, update in conn.execute(
        "SELECT DISTINCT p.vendor, p.product, a.version, a.version_update "
        "FROM affects a JOIN products p ON p.num = a.product "
        "WHERE TRIM(a.version) NOT IN ('', '*', '-') "
        "AND TRIM(a.start) = '' AND TRIM(a.end) = ''"
    ):
        for candidate_id, _update in _release_candidates(
            vendor, product, version, update
        ):
            candidate_ids.add(candidate_id)
    # The numbers of the ids that are products of their own.
    numbers = {}
    for chunk in _chunks(candidate_ids):
        placeholders = ",".join("?" for _ in chunk)
        for product_id, num in conn.execute(
            f"SELECT id, num FROM products WHERE id IN ({placeholders})",
            chunk,
        ):
            numbers[product_id] = num
    # The (product, CVE) pairs the record itself names under the release
    # products: a row whose shape is not one the step added in the build
    # before.
    own_pairs = set()
    for chunk in _chunks(sorted(set(numbers.values()))):
        placeholders = ",".join("?" for _ in chunk)
        for num, cve, update, platform in conn.execute(
            "SELECT product, cve, version_update, platform FROM affects "
            f"WHERE product IN ({placeholders})",
            chunk,
        ):
            if (num, cve, update, platform) not in recorded:
                own_pairs.add((num, cve))
    # One more pass: the rows to add, every one decided from what stood
    # there before the step.
    additions = []
    wanted = set()
    seen = set()
    for vendor, product, cve, version, update, platform in conn.execute(
        _RELEASE_SOURCE_SQL
    ):
        for candidate_id, candidate_update in _release_candidates(
            vendor, product, version, update
        ):
            candidate_num = numbers.get(candidate_id)
            if candidate_num is None:
                continue  # no product of its own: none is made
            if (candidate_num, cve) in own_pairs:
                continue  # the release names this CVE itself: more precise
            shape = (candidate_num, cve, candidate_update, platform)
            if shape in seen:
                continue
            seen.add(shape)
            wanted.add(shape)
            additions.append((
                candidate_num, cve, "-", candidate_update, "", 0, "", 0,
                platform,
            ))
    # The table of this step's rows is rebuilt from what the step puts
    # under the release products: the rows it adds and the rows a build
    # before added that still hold.
    conn.execute("DELETE FROM release_rows")
    conn.executemany(
        "INSERT INTO release_rows (product, cve, version_update, platform) "
        "VALUES (?, ?, ?, ?)",
        sorted(wanted),
    )
    cursor = conn.executemany(
        "INSERT OR IGNORE INTO affects (" + ",".join(_AFFECTS_COLUMNS) + ") "
        "VALUES (" + ",".join("?" for _ in _AFFECTS_COLUMNS) + ")",
        additions,
    )
    conn.commit()
    return cursor.rowcount if cursor.rowcount is not None else 0


def count_without_products(conn: sqlite3.Connection) -> int:
    """CVEs that are not rejected and have no product data at all.

    A lookup cannot find such a CVE, so the answer says how many there are.
    A snapshot without the product tables names no CVE at all.
    """
    if not product_tables_present(conn):
        return count_unrejected(conn)
    row = conn.execute(
        "SELECT COUNT(*) FROM cves WHERE COALESCE(status, '') <> 'rejected' "
        "AND id NOT IN (SELECT cve FROM affects GROUP BY cve)"
    ).fetchone()
    return row[0]


def count_unrejected(conn: sqlite3.Connection) -> int:
    """CVEs whose status is not rejected."""
    row = conn.execute(
        "SELECT COUNT(*) FROM cves WHERE COALESCE(status, '') <> 'rejected'"
    ).fetchone()
    return row[0]


def lookup_product_numbers(conn: sqlite3.Connection, ids) -> dict:
    """product id -> number for the ids this snapshot knows, chunked.

    A name SQLite cannot encode (an unpaired surrogate) can never be stored,
    so it is unknown here too, as in `resolve_metric_nums`.
    """
    encodable = []
    for product_id in ids:
        try:
            product_id.encode("utf-8")
        except UnicodeError:
            continue
        encodable.append(product_id)
    found = {}
    if not encodable or not product_tables_present(conn):
        return found
    for chunk in _chunks(encodable):
        placeholders = ",".join("?" for _ in chunk)
        sql = f"SELECT id, num FROM products WHERE id IN ({placeholders})"
        for row in conn.execute(sql, chunk):
            found[row[0]] = row[1]
    return found


def products_of_cves(conn: sqlite3.Connection, ids) -> dict:
    """{cve: [(product id, vendor, product), ...]} the products the
    snapshot's affects rows name for these CVEs, without the rows the
    release step added: the tables the lookup reads, so every id is one
    POST /lookup can ask for, and hardware is never among them (the build
    leaves it out). One batch query per chunk of ids, never one per CVE;
    {} when the tables are absent. A product several rows of one CVE name
    is listed once. The rows `add_release_rows` added are not named here:
    the release product is not the product a CVE is shown with, and the
    overview keeps the answer it had before the step."""
    ids = list(ids)
    out = {}
    if not ids or not product_tables_present(conn):
        return out
    skip_added = has_table(conn, "release_rows")
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = (
            "SELECT DISTINCT a.cve, p.id, p.vendor, p.product "
            "FROM affects a JOIN products p ON p.num = a.product "
            f"WHERE a.cve IN ({placeholders})"
        )
        if skip_added:
            sql += (
                " AND NOT EXISTS (SELECT 1 FROM release_rows rr "
                "WHERE rr.product = a.product AND rr.cve = a.cve "
                "AND rr.version_update = a.version_update "
                "AND rr.platform = a.platform)"
            )
        for row in conn.execute(sql, chunk):
            out.setdefault(row[0], []).append((row[1], row[2], row[3]))
    return out


# The search order: a maker's own products lead the maker's name only when
# they are big enough to be what the person meant (at least
# MAKER_LEAD_MIN_CVES CVEs) and among the biggest few of them
# (MAKER_LEAD_COUNT), so a small product of somebody else under the maker's
# name, and a fourth big product, wait their turn. A maker is found by the
# way the data spells its name too ("red hat" finds "redhat"), and a query
# of maker and product ("oracle virtualbox") finds the product under the
# maker even when no key holds the whole query.
MAKER_LEAD_MIN_CVES = 10
MAKER_LEAD_COUNT = 3

# The company words: the kind of business a vendor is, not a part of its
# name. They fall off the end of a vendor's words and off the front of the
# rest of a query, so "juniper", "juniper networks" and "juniper inc" all
# mean the same maker, and "php group php" reads as the maker "php" and
# the product "php".
_COMPANY_WORDS = frozenset({
    "inc", "incorporated", "corp", "corporation", "co", "company", "ltd",
    "limited", "llc", "gmbh", "ag", "ab", "plc", "software", "networks",
    "network", "systems", "technologies", "technology", "labs",
    "communications", "foundation", "group", "project",
})

# The signs a word loses at both ends: "Inc." is "inc", "(HQ)" is "hq".
_WORD_SIGNS = ". , ( ) \\"


def _own_cves(row):
    """The row's own CVE count; a row that holds none counts zero."""
    cves = row["cves"]
    return cves if isinstance(cves, int) else 0


def _search_words(text):
    """The words of a search text: `search_key` split at spaces, "&" as
    "and", the other words with the signs . , ( ) \\ stripped from both
    ends, and the empty words left out."""
    words = []
    for word in search_key(text).split(" "):
        if word == "&":
            word = "and"
        else:
            word = word.strip(_WORD_SIGNS)
        if word:
            words.append(word)
    return words


def _glue(words):
    """The words joined without anything between them."""
    return "".join(words)


def _base(words):
    """The list without its company words at the end; at least one word
    stays, so a list of nothing but company words keeps itself."""
    end = len(words)
    while end > 1 and words[end - 1] in _COMPANY_WORDS:
        end -= 1
    return words[:end]


def _forms(words):
    """{glue(words), glue(base(words))}: the two texts a maker's name is
    met by, however the data spells it."""
    return {_glue(words), _glue(_base(words))}


def _maker_and_product(cuts, v_forms, products, product):
    """What a row's product is to a query of maker and product: "exact",
    "part", or None.

    `cuts` holds, per cut of the query, the glued words before the cut
    (the head), the words after it without their company words at the
    front (the rest), and the glued rest. A cut is met when its head is
    one of the vendor's forms. Then the product is exact when its glued
    words are the glued rest ("juniper" "junos" under "juniper"), and
    part when every word of the rest begins a word of the product
    ("virtualbox" under "vm virtualbox"). One exact cut is enough for
    exact; else one part cut is enough for part. The product's words are
    worked out once per product, and only when a cut is met.
    """
    part = False
    p_info = None
    for head, rest, rest_glue in cuts:
        if head not in v_forms:
            continue
        if p_info is None:
            p_info = products.get(product)
            if p_info is None:
                p_words = _search_words(product)
                p_info = (p_words, _glue(p_words))
                products[product] = p_info
        p_words, p_glue = p_info
        if p_glue == rest_glue:
            return "exact"
        if rest and all(
            any(pw.startswith(word) for pw in p_words) for word in rest
        ):
            part = True
    return "part" if part else None


def _search_rows(conn, needle, q_words):
    """The candidate rows of a query, by CVE count and id.

    SQL fetches the rows of today (the vendor or product key holds the
    whole query) plus the rows whose vendor, without spaces and dots,
    begins with one of the glued heads of the query. Every glued head is
    an extension of the first word's glue (the heads are the query's
    words glued up to each cut, and the glued base is one of them), so a
    vendor that begins with any of them begins with the first: one
    condition on the first word fetches exactly those rows. Python below
    decides the rule, so a head that only looks like a maker adds nothing;
    "%" and "_" in a query stay plain characters, never wildcards.
    """
    plain = _like_escape(needle)
    sql = (
        "SELECT id, vendor, product, cves, pkey, vkey FROM products "
        "WHERE pkey LIKE ? ESCAPE '\\' OR vkey LIKE ? ESCAPE '\\'"
    )
    params = ["%" + plain + "%", "%" + plain + "%"]
    if q_words:
        sql += (
            " OR REPLACE(REPLACE(vkey, ' ', ''), '.', '') "
            "LIKE ? ESCAPE '\\'"
        )
        # no dots here either: a vendor may be called "probe.cgi"
        params.append(_like_escape(q_words[0].replace(".", "")) + "%")
    names = ("id", "vendor", "product", "cves", "pkey", "vkey")
    return [
        dict(zip(names, row))  # any connection, with named rows or without
        for row in conn.execute(sql + " ORDER BY cves DESC, id", params)
    ]


def _search_group(row, needle, leading):
    """The first of the six groups of `search_products` the row fits."""
    big = _own_cves(row) >= MAKER_LEAD_MIN_CVES
    exact = row["match"] == "exact"
    part = row["match"] == "part"
    if big and (row["pkey"] == needle or exact):
        return 0
    if big and row["maker"] and row["id"] in leading:
        return 1
    if big and part:
        return 2
    if not big and (row["pkey"] == needle or exact):
        return 3
    if row["pkey"].startswith(needle) or (part and not big):
        return 4
    return 5


def _search_ordered(rows, needle):
    """The matching rows in the search order: SQLite gives them by CVE
    count and id (the order inside a group), and each moves to its first
    group, stable within a group. The maker's rows that lead (group 1) are
    the biggest MAKER_LEAD_COUNT rows that are big and makers; equal
    counts: the lower id first."""
    leading = {
        row["id"]
        for row in sorted(
            (
                row for row in rows
                if row["maker"] and _own_cves(row) >= MAKER_LEAD_MIN_CVES
            ),
            key=lambda row: (-_own_cves(row), row["id"]),
        )[:MAKER_LEAD_COUNT]
    }
    return sorted(
        rows, key=lambda row: _search_group(row, needle, leading)
    )


def search_products(conn: sqlite3.Connection, query, *, limit, joined=None):
    """The products whose vendor or product holds the query, best first.

    A row is found when its product or vendor key holds the whole query
    (as today), or when it is a maker, or when it is a maker and product:

    - maker: the forms of the query and the forms of the vendor's words
      have a text in common. The forms of a list of words are the words
      glued ("juniper networks" is "junipernetworks") and the words glued
      without their company words at the end ("juniper networks" is also
      "juniper"); the company words are inc, incorporated, corp,
      corporation, co, company, ltd, limited, llc, gmbh, ag, ab, plc,
      software, networks, network, systems, technologies, technology,
      labs, communications, foundation, group and project. So "red hat"
      finds "redhat" and "juniper networks" finds "juniper".

    - maker and product: a cut of the query whose glued words before the
      cut are one of the vendor's forms, and the words after the cut,
      without their company words at the front (when only company words
      stand there: all of them, and only exact counts); then the
      product is exact when its glued words are the glued rest, and part
      when every word of the rest begins a word of the product. So
      "oracle virtualbox" finds "vm virtualbox" (part) and "mikrotik
      routeros" finds "routeros" (exact).

    Each matching row gets the first group that fits ("big" is the row's
    own `cves` at least MAKER_LEAD_MIN_CVES):

    0. big, and its product key equals the query, or maker and product is
       exact;
    1. big, a maker, and one of the MAKER_LEAD_COUNT such rows with the
       most CVEs (equal counts: the lower id first);
    2. big, and maker and product is part;
    3. not big, and its product key equals the query, or maker and
       product is exact;
    4. its product key starts with the query, or maker and product is
       part and not big;
    5. the rest.

    Inside a group: most CVEs first, then the id. "Its own `cves`" is the
    number of the row, never the number of a joined group. The order is
    worked out before `limit` cuts, so a maker's products are never cut
    off by many products that start with the word. SQL fetches the rows
    of today plus the rows whose vendor, without spaces and dots, begins
    with one of the glued heads of the query; Python decides the rule, so
    "%" and "_" in the query are plain characters, never wildcards.

    The names of one `same` group of `joined` are one hit: the group id, at
    the best place any of its names would have, with `cves` the number of
    different CVEs of the whole group and `also` the other names, only when
    there are some. So a search for a name of the group finds the group too.
    """
    if not product_tables_present(conn):
        return []
    needle = search_key(query)
    if not needle:
        return []
    q_words = _search_words(query)
    q_forms = _forms(q_words) if q_words else frozenset()
    # The cuts of the query: per cut, the head glued before it, the rest
    # of the query without its company words at the front, and the glued
    # rest. Behind a cut may stand nothing but company words: then all of
    # them are the rest, and only a product of just that name counts
    # ("microsoft project" is Microsoft Project, "juniper networks" is no
    # product and stays the maker).
    cuts = []
    for k in range(1, len(q_words)):
        rest = q_words[k:]
        while rest and rest[0] in _COMPANY_WORDS:
            rest = rest[1:]
        cuts.append((
            _glue(q_words[:k]), rest, _glue(rest or q_words[k:])
        ))
    rows = []
    vendors = {}  # vendor text -> (forms, is a maker), once per vendor
    products = {}  # product text -> (words, glue), once per product
    for row in _search_rows(conn, needle, q_words):
        vendor = row["vendor"]
        v_info = vendors.get(vendor)
        if v_info is None:
            v_forms = _forms(_search_words(vendor))
            v_info = (v_forms, bool(q_forms & v_forms))
            vendors[vendor] = v_info
        v_forms, maker = v_info
        match = (
            _maker_and_product(cuts, v_forms, products, row["product"])
            if cuts else None
        )
        if not (
            maker or match
            or needle in row["pkey"] or needle in row["vkey"]
        ):
            continue  # a fetched head that only looks like a maker
        row["maker"] = maker
        row["match"] = match
        rows.append(row)
    rows = _search_ordered(rows, needle)

    same_of = (joined or {}).get("same_of", {})
    members_of = (joined or {}).get("members", {})
    out = []
    emitted = set()
    grouped = []  # (index in out, the group's names), counted after the walk
    for row in rows:
        product_id = row["id"]
        group = same_of.get(product_id)
        if group is None:
            out.append({
                "id": product_id,
                "vendor": row["vendor"],
                "product": row["product"],
                "cves": _own_cves(row),
            })
            continue
        if group in emitted:
            continue  # the group is one hit, at its best place
        emitted.add(group)
        names = members_of.get(group, [group])
        group_vendor, _, group_product = group.partition(":")
        hit = {
            "id": group,
            "vendor": group_vendor,
            "product": group_product,
            "cves": 0,  # the distinct CVEs of the whole group, below
        }
        others = [name for name in names if name != group]
        if others:
            hit["also"] = others
        out.append(hit)
        grouped.append((len(out) - 1, names))
    for index, names in grouped:
        out[index]["cves"] = distinct_cves_for_products(conn, names)
    return out[:limit]


def distinct_cves_for_products(conn: sqlite3.Connection, ids) -> int:
    """The number of different CVEs named under these product ids; a CVE
    under two names is one CVE."""
    numbers = lookup_product_numbers(conn, ids)
    if not numbers:
        return 0
    placeholders = ",".join("?" for _ in numbers)
    row = conn.execute(
        f"SELECT COUNT(DISTINCT cve) FROM affects "
        f"WHERE product IN ({placeholders})",
        list(numbers.values()),
    ).fetchone()
    return row[0] if row and isinstance(row[0], int) else 0


def product_row_counts(conn: sqlite3.Connection, nums) -> dict:
    """product number -> its affects rows, for the work limit of a request."""
    nums = list(nums)
    found = {}
    if not nums or not product_tables_present(conn):
        return found
    for chunk in _chunks(nums):
        placeholders = ",".join("?" for _ in chunk)
        sql = f"SELECT num, nrows FROM products WHERE num IN ({placeholders})"
        for row in conn.execute(sql, chunk):
            found[row[0]] = row[1] if isinstance(row[1], int) else 0
    return found


def lookup_statuses(conn: sqlite3.Connection, ids) -> dict:
    """cve -> its status for the ids this snapshot knows, chunked.

    Only the status: a lookup must not read the descriptions of CVEs it
    does not answer with.
    """
    ids = list(ids)
    found = {}
    if not ids:
        return found
    for chunk in _chunks(ids):
        placeholders = ",".join("?" for _ in chunk)
        sql = f"SELECT id, status FROM cves WHERE id IN ({placeholders})"
        for row in conn.execute(sql, chunk):
            found[row[0]] = row[1]
    return found


def iter_affects(conn: sqlite3.Connection, nums):
    """Yield the rows of these products one at a time, in key order.

    The key starts with the product number and then the CVE id, so the rows
    of one product come by CVE; the caller merges them into one answer per
    CVE and lets the rows go, so a product with many rows costs one row of
    memory, not a list of them.
    """
    nums = list(nums)
    if not nums or not product_tables_present(conn):
        return
    columns = ",".join(_AFFECTS_COLUMNS)
    for chunk in _chunks(nums):
        placeholders = ",".join("?" for _ in chunk)
        sql = f"SELECT {columns} FROM affects WHERE product IN ({placeholders})"
        cursor = conn.execute(sql, chunk)
        try:
            for row in cursor:
                yield dict(zip(_AFFECTS_COLUMNS, tuple(row)))
        finally:
            cursor.close()


_JUDGE_COLUMNS = (
    "version", "version_update", "start", "start_incl",
    "end", "end_incl", "platform",
)


def affects_by_cve(conn: sqlite3.Connection, nums, cve_ids):
    """{cve: [row, ...]} for these CVEs under these product numbers.

    The repair rule of the lookup judges every row of an affected CVE at
    the candidate versions, so it needs the rows back, grouped by CVE. The
    CVE ids are read in chunks; a row carries the columns `judge` reads,
    and its product number, so the per-product exact-version sets of the
    lookup apply to them too."""
    nums = list(nums)
    cve_ids = list(cve_ids)
    out = {}
    if not nums or not cve_ids or not product_tables_present(conn):
        return out
    columns = "product," + ",".join(_JUDGE_COLUMNS)
    num_ph = ",".join("?" for _ in nums)
    for chunk in _chunks(cve_ids):
        cve_ph = ",".join("?" for _ in chunk)
        sql = (
            f"SELECT cve, {columns} FROM affects "
            f"WHERE product IN ({num_ph}) AND cve IN ({cve_ph})"
        )
        cursor = conn.execute(sql, nums + chunk)
        try:
            for row in cursor:
                out.setdefault(row[0], []).append(
                    dict(zip(("product",) + _JUDGE_COLUMNS,
                              tuple(row[1:])))
                )
        finally:
            cursor.close()
    return out


def iter_products(conn: sqlite3.Connection):
    """Yield (number, id, CVE count) of every product this snapshot knows,
    by id. The export needs every product once; a snapshot without the
    product tables has none.
    """
    if not product_tables_present(conn):
        return
    cursor = conn.execute(
        "SELECT num, id, cves FROM products ORDER BY id"
    )
    try:
        for row in cursor:
            yield row[0], row[1], row[2]
    finally:
        cursor.close()


def iter_all_affects(conn: sqlite3.Connection):
    """Yield every affects row one at a time, by product and then CVE.

    The export writes the rows into per-bucket files in one pass; the key
    order keeps the rows of one product together, so a product with many
    rows costs one row of memory, not a list of them.
    """
    if not product_tables_present(conn):
        return
    columns = ",".join(_AFFECTS_COLUMNS)
    cursor = conn.execute(
        f"SELECT {columns} FROM affects ORDER BY product, cve"
    )
    try:
        for row in cursor:
            yield dict(zip(_AFFECTS_COLUMNS, tuple(row)))
    finally:
        cursor.close()


# ---------------------------------------------------------------- spelling
#
# One product under two spellings: the groups the spelling rule makes at
# the end of a refresh (cveque_lib.spelling), kept here so a reader merges
# them with the file's groups without recomputing. One small table, (name,
# group id), every name of every group the rule makes or extends, the
# group id included; a name stands once, in one group only. The table is
# created with IF NOT EXISTS and SCHEMA_VERSION was not raised: a snapshot
# without it (an older build) answers as today, with the file's groups
# alone.

_SPELLING_SCHEMA = """
CREATE TABLE IF NOT EXISTS spelling (
    name TEXT PRIMARY KEY,
    group_id TEXT NOT NULL
) WITHOUT ROWID
"""


def spelling_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the spelling table (old ones do not)."""
    return has_table(conn, "spelling")


def store_spelling(conn: sqlite3.Connection, groups) -> int:
    """Rebuild the spelling table from the groups the spelling rule made.

    `groups` is the list `spelling.spelling_groups` returns: [{"id": group
    id, "same": [the other names]}]. Every name of every group goes in,
    the group id included; the table is emptied first, so it is rebuilt
    every time, on the full and on the fast path. Returns the number of
    rows. Not committed; the caller (the refresh) owns the transaction.
    """
    conn.execute(_SPELLING_SCHEMA)
    conn.execute("DELETE FROM spelling")
    rows = []
    for group in groups or ():
        if not isinstance(group, dict):
            continue
        gid = group.get("id")
        if not (isinstance(gid, str) and gid):
            continue
        rows.append((gid, gid))
        for name in group.get("same") or ():
            if isinstance(name, str) and name and name != gid:
                rows.append((name, gid))
    conn.executemany(
        "INSERT OR REPLACE INTO spelling (name, group_id) VALUES (?, ?)",
        rows,
    )
    conn.commit()
    return len(rows)


def load_spelling(conn: sqlite3.Connection) -> dict:
    """{name: group id} from the spelling table, ordered by name so a
    reader merges the groups the same way every time; {} when the snapshot
    has no table (an older build) or it holds none."""
    if not spelling_present(conn):
        return {}
    return {
        row[0]: row[1]
        for row in conn.execute(
            "SELECT name, group_id FROM spelling ORDER BY name"
        )
    }

