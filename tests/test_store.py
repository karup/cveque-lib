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


# ---------------------------------------------------------------- plugin storage


PLUGIN_MANIFEST = (
    '{"id": "p1", "name": "P", "description": "d", "url": null, '
    '"licence": "", "version": 2, "metrics": ['
    '{"id": "score", "label": "Score", "type": "number", "help": "", '
    '"scale": "linear", "values": []}, '
    '{"id": "flag", "label": "Flag", "type": "flag", "help": "", '
    '"scale": null, "values": []}]}'
)


def test_plugin_tables_created_by_schema(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        assert store.plugin_tables_present(conn)
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"sources", "source_metrics", "source_values"} <= names
        # source_values is WITHOUT ROWID with the (cve, metric) key
        sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'source_values'"
        ).fetchone()[0]
        assert "WITHOUT ROWID" in sql.upper()
    finally:
        conn.close()


def test_old_snapshot_without_the_tables(tmp_path):
    # a build from before plugins: no sources/source_metrics/source_values
    conn = sqlite3.connect(str(tmp_path / "old.db"))
    try:
        conn.executescript(
            "CREATE TABLE cves (id TEXT PRIMARY KEY, feed_year INTEGER);"
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
        )
        assert store.plugin_tables_present(conn) is False
        assert store.load_sources(conn) == []
        assert store.source_metric_types(conn) == {}
    finally:
        conn.close()


def test_register_source_metrics_reuses_numbers(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        nums = store.register_source_metrics(conn, "p1", ["score", "flag"])
        assert set(nums) == {"score", "flag"}
        again = store.register_source_metrics(conn, "p1", ["score", "flag", "extra"])
        assert again["score"] == nums["score"]  # kept, not renumbered
        assert again["flag"] == nums["flag"]
        assert again["extra"] not in nums.values()
        # another source, the same metric name: its own number
        other = store.register_source_metrics(conn, "p2", ["score"])
        assert other["score"] not in nums.values()
    finally:
        conn.close()


def test_source_row_roundtrip_counts_and_metric_removal(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        nums = store.register_source_metrics(conn, "p1", ["score", "flag"])
        conn.executemany(
            "INSERT OR REPLACE INTO source_values (cve, metric, value) "
            "VALUES (?,?,?)",
            [
                ("CVE-2024-0001", nums["score"], 3),
                ("CVE-2024-0001", nums["flag"], 1),
                ("CVE-2024-0002", nums["score"], 5),
            ],
        )
        store.set_source_row(
            conn, "p1", PLUGIN_MANIFEST, 2, "ok", "2026-12-22T00:00:00Z", 2, None
        )
        row = store.get_source_row(conn, "p1")
        assert row["id"] == "p1"
        assert row["version"] == 2
        assert row["status"] == "ok"
        assert row["updated_at"] == "2026-12-22T00:00:00Z"
        assert row["cves"] == 2
        assert row["error"] is None
        assert store.count_source_values(conn, "p1") == 2  # distinct CVEs
        assert store.get_source_row(conn, "nosuch") is None

        store.delete_source_metrics_except(conn, "p1", ["score"])
        nums_after = store.register_source_metrics(conn, "p1", ["score"])
        assert nums_after == {"score": nums["score"]}
        # the values of the dropped metric go with it: its number may be
        # reused later, so no row may reference it
        leftover = conn.execute(
            "SELECT COUNT(*) FROM source_values WHERE metric = ?",
            (nums["flag"],),
        ).fetchone()[0]
        assert leftover == 0
        assert store.count_source_values(conn, "p1") == 2  # score values stay
    finally:
        conn.close()


def test_delete_source_metrics_except_empty_keep_removes_all(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        nums = store.register_source_metrics(conn, "p1", ["a", "b"])
        conn.executemany(
            "INSERT OR REPLACE INTO source_values (cve, metric, value) "
            "VALUES (?,?,?)",
            [("CVE-2024-0001", nums["a"], 1), ("CVE-2024-0001", nums["b"], 2)],
        )
        store.delete_source_metrics_except(conn, "p1", [])
        assert conn.execute(
            "SELECT COUNT(*) FROM source_metrics WHERE source = 'p1'"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM source_values"
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_seed_source_from_copies_row_metrics_and_values(tmp_path):
    old = store.connect_new(tmp_path / "old.db")
    new = store.connect_new(tmp_path / "new.db")
    try:
        nums = store.register_source_metrics(old, "p1", ["score"])
        old.executemany(
            "INSERT OR REPLACE INTO source_values (cve, metric, value) "
            "VALUES (?,?,?)",
            [("CVE-2024-0001", nums["score"], 3)],
        )
        store.set_source_row(
            old, "p1", PLUGIN_MANIFEST, 2, "stale", "2026-12-01T00:00:00Z", 1, "oops"
        )
        store.seed_source_from(old, new, "p1")

        row = store.get_source_row(new, "p1")
        assert row["status"] == "stale" and row["error"] == "oops"
        assert row["cves"] == 1
        # the metric number comes over, so old values still resolve
        nums_new = store.register_source_metrics(new, "p1", ["score"])
        assert nums_new["score"] == nums["score"]
        found = store.lookup_extra_values(new, ["CVE-2024-0001"], nums_new.values())
        assert found == {"CVE-2024-0001": {nums["score"]: 3}}
        # a source the old build does not know: nothing copied
        store.seed_source_from(old, new, "nosuch")
        assert store.get_source_row(new, "nosuch") is None
    finally:
        old.close()
        new.close()


def test_read_side_manifest_types_and_lookups(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        nums = store.register_source_metrics(conn, "p1", ["score", "flag"])
        conn.executemany(
            "INSERT OR REPLACE INTO source_values (cve, metric, value) "
            "VALUES (?,?,?)",
            [
                ("CVE-2024-0001", nums["score"], 3),
                ("CVE-2024-0001", nums["flag"], 1),
                ("CVE-2024-0002", nums["score"], 5),
            ],
        )
        store.set_source_row(
            conn, "p1", PLUGIN_MANIFEST, 2, "ok", "2026-12-22T00:00:00Z", 2, None
        )
        # a damaged manifest must not break the readers
        store.set_source_row(conn, "broken", "{not json", 1, "ok", None, 0, None)

        types = store.source_metric_types(conn)
        assert types == {"p1.score": "number", "p1.flag": "flag"}
        nums_found = store.resolve_metric_nums(
            conn, ["p1.score", "p1.flag", "p1.nope", "p2.score"]
        )
        assert set(nums_found) == {"p1.score", "p1.flag"}

        found = store.lookup_extra_values(
            conn, ["CVE-2024-0001", "CVE-2024-9999"], nums_found.values()
        )
        assert found == {"CVE-2024-0001": {nums["score"]: 3, nums["flag"]: 1}}

        everything = store.lookup_all_extra_values(conn, "CVE-2024-0001")
        assert everything == {"p1.score": 3, "p1.flag": 1}
        assert store.lookup_all_extra_values(conn, "CVE-2024-9999") == {}
    finally:
        conn.close()


def test_lookup_extra_values_chunks_over_500_ids(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        nums = store.register_source_metrics(conn, "p1", ["score"])
        ids = [f"CVE-2024-{i:05d}" for i in range(1, 1201)]
        conn.executemany(
            "INSERT OR REPLACE INTO source_values (cve, metric, value) "
            "VALUES (?,?,?)",
            [(c, nums["score"], i) for i, c in enumerate(ids, start=1)],
        )
        found = store.lookup_extra_values(conn, ids, nums.values())
        assert len(found) == 1200
        assert found[ids[0]] == {nums["score"]: 1}
        assert found[ids[-1]] == {nums["score"]: 1200}
    finally:
        conn.close()

