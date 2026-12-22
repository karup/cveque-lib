"""SQLite snapshot build and read.

One database file per build. Readers open the file read-only through the
current.txt pointer; writers only ever build a new file and then swap the
pointer, because Windows cannot replace an open database.
"""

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
