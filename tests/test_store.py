"""Tests for store.py: schema, writes, chunked read-only lookups."""

import sqlite3

import pytest

from cve_prioritizer_serve import store


def make_row(cve_id, feed_year=2024, **over):
    row = {
        "id": cve_id,
        "feed_year": feed_year,
        "status": "ok",
        "published": "2024-01-01T00:00Z",
        "modified": "2024-02-01T00:00Z",
        "vendor": "apache",
        "product": "log4j",
        "description": "desc",
        "metrics": "{}",
        "kev_added": None,
    }
    row.update(over)
    return row


def test_schema_and_roundtrip(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [make_row("CVE-2024-0001"), make_row("CVE-2024-0002")])
    store.replace_epss(conn, [("CVE-2024-0001", 0.9, 0.95)])
    store.replace_kev(conn, [
        {"id": "CVE-2024-0002", "added": "2024-03-01", "due": "2024-03-15",
         "ransomware": 1, "name": "Thing"}
    ])
    store.set_meta_many(conn, {"built_at": "2026-12-22T00:00:00Z", "nvd_sha_2024": "abc"})
    assert store.count_cves(conn) == 2
    assert store.count_epss(conn) == 1
    assert store.count_kev(conn) == 1
    assert store.integrity_ok(conn)
    meta = store.get_meta(conn)
    assert meta["built_at"] == "2026-12-22T00:00:00Z"
    assert meta["nvd_sha_2024"] == "abc"
    conn.close()

    # read-only open of the finished file
    ro = store.open_read(db)
    cve = store.fetch_cve(ro, "CVE-2024-0001")
    assert cve["vendor"] == "apache"
    assert store.lookup_epss(ro, ["CVE-2024-0001"]) == {"CVE-2024-0001": (0.9, 0.95)}
    kev = store.lookup_kev(ro, ["CVE-2024-0002"])["CVE-2024-0002"]
    assert kev["ransomware"] == 1
    # kev_added synced onto cves
    assert store.fetch_cve(ro, "CVE-2024-0002")["kev_added"] == "2024-03-01"
    assert store.fetch_cve(ro, "CVE-2024-0001")["kev_added"] is None
    # read-only connection refuses writes
    with pytest.raises(sqlite3.OperationalError):
        ro.execute("DELETE FROM cves")
    ro.close()


def test_lookup_chunks_of_500(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    ids = [f"CVE-2024-{i:05d}" for i in range(1, 1201)]  # 1200 ids
    store.insert_cves(conn, (make_row(c) for c in ids))
    conn.close()

    ro = store.open_read(db)
    found = store.lookup_cves(ro, ids)
    assert len(found) == 1200
    assert set(found) == set(ids)
    # unknown ids simply absent
    found = store.lookup_cves(ro, ids + ["CVE-9999-00001"])
    assert "CVE-9999-00001" not in found
    ro.close()


def test_kev_vendor_project_and_product_columns(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "x",
        "vendor_project": "Apache", "product": "Log4J",
    }])
    row = store.lookup_kev(conn, ["CVE-2021-44228"])["CVE-2021-44228"]
    assert row["vendor_project"] == "Apache"
    assert row["product"] == "Log4J"
    # rows without the new keys still work (None)
    store.replace_kev(conn, [{
        "id": "CVE-2024-00001", "added": None, "due": None,
        "ransomware": 0, "name": None,
    }])
    row = store.lookup_kev(conn, ["CVE-2024-00001"])["CVE-2024-00001"]
    assert row["vendor_project"] is None
    assert row["product"] is None
    conn.close()


def test_delete_feed_year(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [make_row("CVE-2024-0001", 2024), make_row("CVE-2023-0001", 2023)])
    store.delete_feed_year(conn, 2024)
    assert store.count_cves(conn) == 1
    assert store.fetch_cve(conn, "CVE-2023-0001") is not None
    conn.close()


def test_replace_epss_and_kev_full_replacement(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [make_row("CVE-2024-0001")])
    store.replace_epss(conn, [("CVE-2024-0001", 0.5, 0.5)])
    store.replace_epss(conn, [("CVE-2024-0002", 0.9, 0.9)])  # always replaced
    assert store.count_epss(conn) == 1
    assert store.lookup_epss(conn, ["CVE-2024-0001"]) == {}
    conn.close()


def test_lookup_kev_empty_ids(tmp_path):
    db = tmp_path / "build.db"
    conn = store.connect_new(db)
    assert store.lookup_cves(conn, []) == {}
    assert store.lookup_epss(conn, []) == {}
    assert store.lookup_kev(conn, []) == {}
    conn.close()
