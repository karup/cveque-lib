"""SQLite snapshot build and read.

One database file per build. Readers open the file read-only through the
current.txt pointer; writers only ever build a new file and then swap the
pointer, because Windows cannot replace an open database.

The plugin tables (sources, source_metrics, source_values) are created with
IF NOT EXISTS and SCHEMA_VERSION was not raised: an API must also work with
a snapshot that has none of them. The write functions below do not commit;
the refresh's plugin phase owns their transaction (one SAVEPOINT per
plugin), so a failed plugin rolls back to the old values.
"""

import json
import sqlite3
from pathlib import Path

SCHEMA_VERSION = "2"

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
"""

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


def _chunked_lookup(conn: sqlite3.Connection, ids, table: str, columns: str, where: str):
    ids = list(ids)
    out = {}
    for i in range(0, len(ids), LOOKUP_CHUNK):
        chunk = ids[i : i + LOOKUP_CHUNK]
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


def integrity_ok(conn: sqlite3.Connection) -> bool:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    return row is not None and row[0] == "ok"


# ---------------------------------------------------------------- plugin side
#
# Write side: no function here commits. The refresh's plugin phase runs
# inside one transaction with a SAVEPOINT per plugin, so a failing plugin
# rolls back to the values the previous build wrote.


def plugin_tables_present(conn: sqlite3.Connection) -> bool:
    """True when this snapshot has the plugin tables (old ones do not)."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sources'"
    ).fetchone()
    return row is not None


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
    ids = list(ids)
    num_placeholders = ",".join("?" for _ in numbers)
    for i in range(0, len(ids), LOOKUP_CHUNK):
        chunk = ids[i : i + LOOKUP_CHUNK]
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
