"""Tests for store.py: schema, writes, chunked read-only lookups."""

import sqlite3

import pytest

from cveque_lib import store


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



# ---------------------------------------------------------------- product storage


def affect_row(product, cve, **over):
    """One affects tuple in _AFFECTS_COLUMNS order."""
    row = {
        "product": product,
        "cve": cve,
        "version": "",
        "version_update": "",
        "start": "",
        "start_incl": 0,
        "end": "",
        "end_incl": 0,
        "platform": 0,
    }
    row.update(over)
    return tuple(row[column] for column in store._AFFECTS_COLUMNS)


def add_product(conn, numbers, vendor, product, cves, tag):
    """One product with `cves` CVEs, each id of its own under `tag`."""
    num = store.product_number(conn, numbers, vendor, product)
    store.insert_affects(conn, [
        affect_row(num, f"CVE-2024-{tag}-{i:04d}") for i in range(cves)
    ])


def test_product_tables_created_by_schema(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        assert store.product_tables_present(conn)
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"products", "affects"} <= names
        sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'affects'"
        ).fetchone()[0].upper()
        # the lookup is by product number, so the key starts with it and the
        # table has no rowid of its own
        assert "WITHOUT ROWID" in sql
        assert sql.index("PRODUCT") < sql.index("CVE")
    finally:
        conn.close()


def test_product_number_assigns_and_reuses(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        first = store.product_number(conn, numbers, "f5", "nginx")
        second = store.product_number(conn, numbers, "apache", "log4j")
        assert isinstance(first, int) and isinstance(second, int)
        assert first != second
        # the cache answers the second time, and the table keeps one row
        assert store.product_number(conn, numbers, "f5", "nginx") == first
        assert store.count_products(conn) == 2
        row = conn.execute(
            "SELECT id, vendor, product, vkey, pkey, cves, nrows"
            " FROM products WHERE num = ?", (first,)
        ).fetchone()
        assert tuple(row) == ("f5:nginx", "f5", "nginx", "f5", "nginx",
                              None, None)
        # the search texts fold case and separators
        store.product_number(conn, numbers, "Big", "Box_Store")
        row = conn.execute(
            "SELECT vkey, pkey FROM products WHERE id = 'Big:Box_Store'"
        ).fetchone()
        assert tuple(row) == ("big", "box store")
    finally:
        conn.close()


def test_affects_same_row_only_once(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        num = store.product_number(conn, numbers, "f5", "nginx")
        row = affect_row(num, "CVE-2024-0001", version="1.25.3")
        assert store.insert_affects(conn, [row, row, row]) == 1
        assert conn.execute("SELECT COUNT(*) FROM affects").fetchone()[0] == 1
        # a different version of the same product is another row
        other = affect_row(num, "CVE-2024-0001", version="1.26.3")
        store.insert_affects(conn, [other])
        assert conn.execute("SELECT COUNT(*) FROM affects").fetchone()[0] == 2
    finally:
        conn.close()


def test_delete_feed_year_removes_the_product_rows_of_that_year(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [
            make_row("CVE-2024-0001", 2024), make_row("CVE-2023-0001", 2023)
        ])
        numbers = {}
        nginx = store.product_number(conn, numbers, "f5", "nginx")
        log4j = store.product_number(conn, numbers, "apache", "log4j")
        store.insert_affects(conn, [
            affect_row(nginx, "CVE-2024-0001", version="1.25.3"),
            affect_row(log4j, "CVE-2023-0001", version="2.14.1"),
        ])
        store.delete_feed_year(conn, 2024)
        assert store.count_cves(conn) == 1
        rows = list(store.iter_affects(conn, [nginx, log4j]))
        assert [r["cve"] for r in rows] == ["CVE-2023-0001"]
        # the product stays until the refresh ends and finds nothing there
        assert store.count_products(conn) == 2
        store.finish_products(conn)
        assert store.count_products(conn) == 1
        assert store.lookup_product_numbers(conn, ["f5:nginx"]) == {}
        assert store.lookup_product_numbers(conn, ["apache:log4j"]) == {
            "apache:log4j": log4j
        }
    finally:
        conn.close()


def test_finish_products_counts_the_rows_and_cves_of_each(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [
            make_row("CVE-2024-0001"), make_row("CVE-2024-0002"),
            make_row("CVE-2024-0003", status="rejected"),
        ])
        numbers = {}
        nginx = store.product_number(conn, numbers, "f5", "nginx")
        log4j = store.product_number(conn, numbers, "apache", "log4j")
        orphan = store.product_number(conn, numbers, "nobody", "runs_me")
        store.insert_affects(conn, [
            affect_row(nginx, "CVE-2024-0001", version="1.25.3"),
            affect_row(nginx, "CVE-2024-0001", version="1.26.3"),
            affect_row(nginx, "CVE-2024-0002", version="1.25.3"),
            affect_row(log4j, "CVE-2024-0003"),
        ])
        store.finish_products(conn)
        assert store.count_products(conn) == 2
        counts = {
            row[0]: (row[1], row[2])
            for row in conn.execute("SELECT id, cves, nrows FROM products")
        }
        # cves counts distinct CVEs, nrows every row behind them
        assert counts == {"f5:nginx": (2, 3), "apache:log4j": (1, 1)}
        assert orphan not in counts
        assert store.product_row_counts(conn, [nginx, log4j]) == {
            nginx: 3, log4j: 1
        }
    finally:
        conn.close()


def test_count_without_products(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [
            make_row("CVE-2024-0001"), make_row("CVE-2024-0002"),
            make_row("CVE-2024-0003", status="rejected"),
            make_row("CVE-2024-0004", status="rejected"),
        ])
        numbers = {}
        nginx = store.product_number(conn, numbers, "f5", "nginx")
        store.insert_affects(conn, [affect_row(nginx, "CVE-2024-0001")])
        # 0002 has no product data, 0003 has some but is rejected, 0004 is
        # rejected without data and does not count either
        assert store.count_without_products(conn) == 1
        assert store.count_unrejected(conn) == 2
    finally:
        conn.close()


def test_lookup_statuses_reads_only_the_status(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [
            make_row("CVE-2024-0001"),
            make_row("CVE-2024-0002", status="rejected"),
        ])
        found = store.lookup_statuses(conn, ["CVE-2024-0001", "CVE-2024-0002",
                                             "CVE-2024-9999"])
        assert found == {"CVE-2024-0001": "ok", "CVE-2024-0002": "rejected"}
        assert store.lookup_statuses(conn, []) == {}
    finally:
        conn.close()


def test_iter_affects_streams_in_key_order(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        for i in range(1, 12):  # 11 products, over the chunk limit
            numbers[f"v{i}:p"] = store.product_number(
                conn, numbers, f"v{i}", f"p{i}"
            )
        rows = []
        for num in sorted(numbers.values()):
            for cve in (f"CVE-2024-{num:05d}", f"CVE-2023-{num:05d}"):
                rows.append(affect_row(num, cve))
        store.insert_affects(conn, rows)
        stream = store.iter_affects(conn, numbers.values())
        seen = list(stream)
        assert len(seen) == 22
        assert set(seen[0]) == set(store._AFFECTS_COLUMNS)
        # by CVE within a product, so the answers do not depend on the pass
        by_product = {}
        for row in seen:
            by_product.setdefault(row["product"], []).append(row["cve"])
        assert len(by_product) == 11
        for cves in by_product.values():
            assert len(cves) == 2
        assert list(store.iter_affects(conn, [])) == []
        assert list(store.iter_affects(conn, [9999])) == []
    finally:
        conn.close()


def test_search_products_matches_sorts_and_limits(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        for vendor, product, cves in [
            ("f5", "nginx", 7), ("nginx", "nginx", 1),
            ("acme", "xngin", 3), ("acme", "big_box", 3),
            ("ruby-lang", "net::imap", 2),
        ]:
            num = store.product_number(conn, numbers, vendor, product)
            for i in range(cves):
                store.insert_affects(conn, [affect_row(num, f"CVE-2024-{i:05d}")])
        store.finish_products(conn)

        # the product equal to the query first, then the ones it starts,
        # inside each group the most CVEs first, then the id
        found = store.search_products(conn, "ngin", limit=20)
        assert [entry["id"] for entry in found] == [
            "f5:nginx", "nginx:nginx", "acme:xngin"
        ]
        # a connection without named rows gives the same answer
        conn.row_factory = None
        assert store.search_products(conn, "ngin", limit=20) == found
        conn.row_factory = sqlite3.Row
        assert found[0] == {"id": "f5:nginx", "vendor": "f5",
                            "product": "nginx", "cves": 7}
        # an exact product name beats a longer one that holds it
        found = store.search_products(conn, "nginx", limit=20)
        assert [entry["id"] for entry in found] == ["f5:nginx", "nginx:nginx"]
        # case and separators are the same, and the vendor is searched too
        for query in ("BIG BOX", "big-box", "big_box", "Big Box"):
            assert [entry["id"] for entry in
                    store.search_products(conn, query, limit=20)] == [
                "acme:big_box"
            ], query
        assert [entry["id"] for entry in
                store.search_products(conn, "imap", limit=20)] == [
            "ruby-lang:net::imap"
        ]
        # % and _ are plain characters, never wildcards
        for query in ("%%", "%_", "big%", "%box"):
            assert store.search_products(conn, query, limit=20) == [], query
        # the limit is kept
        assert len(store.search_products(conn, "ngin", limit=2)) == 2
        assert store.search_products(conn, "nothing", limit=20) == []
        assert store.search_products(conn, "", limit=20) == []
    finally:
        conn.close()


def test_search_products_the_five_groups_in_order(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # the maker's four big products: the three biggest lead (group 1),
        # the fourth waits in its old place among the rest (group 4)
        add_product(conn, numbers, "acme", "alpha", 30, "A")
        add_product(conn, numbers, "acme", "beta", 20, "B")
        add_product(conn, numbers, "acme", "gamma", 15, "C")
        add_product(conn, numbers, "acme", "delta", 10, "D")
        # a product that starts with the name (group 3), and a small
        # product of somebody else under the maker's name (group 2)
        add_product(conn, numbers, "acme", "acme_tools", 5, "T")
        add_product(conn, numbers, "other", "acme", 1, "O")
        store.finish_products(conn)

        # each group before the next; inside a group the most CVEs first
        found = store.search_products(conn, "acme", limit=20)
        assert [entry["id"] for entry in found] == [
            "acme:alpha", "acme:beta", "acme:gamma",
            "other:acme",
            "acme:acme_tools",
            "acme:delta",
        ]
        # the fields are as before
        assert found[0] == {"id": "acme:alpha", "vendor": "acme",
                            "product": "alpha", "cves": 30}
    finally:
        conn.close()


def test_search_products_exact_product_of_ten_leads_and_nine_does_not(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # "ten" is the product key of two products and the vendor key of
        # one: exactly 10 CVEs makes a product the maker's own (group 0),
        # 9 does not (group 2); the maker's big product leads both (group 1)
        add_product(conn, numbers, "exact", "ten", 10, "X")
        add_product(conn, numbers, "small", "ten", 9, "S")
        add_product(conn, numbers, "ten", "tools", 50, "L")
        store.finish_products(conn)

        found = store.search_products(conn, "ten", limit=20)
        assert [entry["id"] for entry in found] == [
            "exact:ten",   # group 0: the product key, 10 CVEs
            "ten:tools",   # group 1: the maker's big product
            "small:ten",   # group 2: the product key, 9 CVEs
        ]
    finally:
        conn.close()


def test_search_products_maker_leaders_with_equal_counts_take_the_lower_ids(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # four products of the maker, two of them equal at 30 CVEs: the
        # three leaders are the 40 and the two 30s by id; the fourth waits
        add_product(conn, numbers, "maker", "b", 40, "B")
        add_product(conn, numbers, "maker", "a", 30, "A")
        add_product(conn, numbers, "maker", "a1", 30, "A1")
        add_product(conn, numbers, "maker", "c", 20, "C")
        store.finish_products(conn)

        found = store.search_products(conn, "maker", limit=20)
        assert [entry["id"] for entry in found] == [
            "maker:b", "maker:a", "maker:a1", "maker:c",
        ]
    finally:
        conn.close()


def test_search_products_the_limit_keeps_the_makers_products(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # the maker's two products lead, and many products that start with
        # the word crowd them: the order is worked out before the cut, so a
        # small limit still shows the maker's
        add_product(conn, numbers, "maker", "one", 12, "O")
        add_product(conn, numbers, "maker", "two", 11, "T")
        for tag, name, cves in [("G", "maker goods", 500),
                                ("K", "maker kits", 400),
                                ("L", "maker tools", 300),
                                ("P", "maker parts", 200)]:
            add_product(conn, numbers, "shop", name, cves, tag)
        store.finish_products(conn)

        found = store.search_products(conn, "maker", limit=4)
        assert [entry["id"] for entry in found] == [
            "maker:one", "maker:two",
            "shop:maker goods", "shop:maker kits",
        ]
    finally:
        conn.close()


def test_search_products_joined_group_sits_at_the_makers_place(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # one joined group whose other name is the maker's product: the
        # group id is the product key of 12 CVEs (group 0), the other name
        # is small (group 2); the one hit sits at the best place, and its
        # CVEs are the different CVEs of the whole group
        num = store.product_number(conn, numbers, "routeware", "routeros")
        store.insert_affects(conn, [
            affect_row(num, f"CVE-2024-J{i:04d}") for i in range(12)
        ])
        num = store.product_number(conn, numbers, "othermaker", "routeros")
        store.insert_affects(conn, [
            affect_row(num, f"CVE-2024-J{i:04d}") for i in range(8, 13)
        ])
        store.finish_products(conn)
        joined = {
            "same_of": {"routeware:routeros": "routeware:routeros",
                        "othermaker:routeros": "routeware:routeros"},
            "members": {"routeware:routeros": ["routeware:routeros",
                                               "othermaker:routeros"]},
        }

        found = store.search_products(
            conn, "routeros", limit=20, joined=joined
        )
        # 12 CVEs under one name, 5 under the other, 4 under both: 13
        assert found == [{
            "id": "routeware:routeros", "vendor": "routeware",
            "product": "routeros", "cves": 13,
            "also": ["othermaker:routeros"],
        }]
    finally:
        conn.close()


def test_search_products_percent_and_underscore_stay_plain(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "odd", "100%_deal", 1, "D")
        add_product(conn, numbers, "plain", "thing", 1, "T")
        store.finish_products(conn)

        # the query folds "_" to a space like every name does, and the "%"
        # matches the same character in a name, never every name
        found = store.search_products(conn, "100%_deal", limit=20)
        assert [entry["id"] for entry in found] == ["odd:100%_deal"]
        found = store.search_products(conn, "%", limit=20)
        assert [entry["id"] for entry in found] == ["odd:100%_deal"]
        assert store.search_products(conn, "thing%", limit=20) == []
    finally:
        conn.close()


# The maker and product rule of the search order: a query of a maker and a
# product finds the product under the maker even when no key holds the
# whole query. The tests below go through search_products only.


def test_search_products_the_six_groups_in_order(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # group 0: the product key equal to the query (big) and the exact
        # product of a big row
        add_product(conn, numbers, "acme", "acme tools", 12, "AT")
        add_product(conn, numbers, "acme", "tools", 10, "T")
        # group 1: the maker's big product, the only big maker here
        add_product(conn, numbers, "acme tools inc", "wrench", 30, "W")
        # group 2: the part product of a big row
        add_product(conn, numbers, "acme", "tools box", 15, "TB")
        # group 3: the exact product of a small row (the vendor "acme inc"
        # folds to the same maker)
        add_product(conn, numbers, "acme inc", "tools", 5, "IT")
        # group 4: the big product that only starts with the query, and
        # the small part product
        add_product(conn, numbers, "shop", "acme tools galaxy", 500, "G")
        add_product(conn, numbers, "acme", "tools junior", 3, "TJ")
        # group 5: the row that only holds the query inside a longer name
        add_product(conn, numbers, "shop", "the acme tools shop", 7, "TS")
        store.finish_products(conn)

        # each group before the next; inside a group the most CVEs first
        found = store.search_products(conn, "acme tools", limit=20)
        assert [entry["id"] for entry in found] == [
            "acme:acme tools",
            "acme:tools",
            "acme tools inc:wrench",
            "acme:tools box",
            "acme inc:tools",
            "shop:acme tools galaxy",
            "acme:tools junior",
            "shop:the acme tools shop",
        ]
    finally:
        conn.close()


def test_search_products_maker_and_product_at_ten_and_nine_cves(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # exact at 10 CVEs is big (group 0), at 9 it is not (group 3);
        # part at 10 is big (group 2), at 9 it is not (group 4)
        add_product(conn, numbers, "acme", "tools", 10, "T")
        add_product(conn, numbers, "acme inc", "tools", 9, "IT")
        add_product(conn, numbers, "acme", "tools box", 10, "TB")
        add_product(conn, numbers, "acme inc", "tools box", 9, "ITB")
        store.finish_products(conn)

        found = store.search_products(conn, "acme tools", limit=20)
        assert [entry["id"] for entry in found] == [
            "acme:tools",        # group 0: exact, 10 CVEs
            "acme:tools box",    # group 2: part, 10 CVEs
            "acme inc:tools",    # group 3: exact, 9 CVEs
            "acme inc:tools box",  # group 4: part, 9 CVEs
        ]
    finally:
        conn.close()


def test_search_products_the_maker_at_ten_and_nine_cves(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # a maker at 10 CVEs leads (group 1); at 9 it is not big and
        # waits with the rest (group 5)
        add_product(conn, numbers, "acme", "wrench", 10, "W")
        add_product(conn, numbers, "acme inc", "wrench", 9, "IW")
        store.finish_products(conn)

        found = store.search_products(conn, "acme", limit=20)
        assert [entry["id"] for entry in found] == [
            "acme:wrench",       # group 1: the maker, 10 CVEs
            "acme inc:wrench",   # the maker's other spelling, 9 CVEs
        ]
    finally:
        conn.close()


def test_search_products_the_cut_after_a_two_word_maker_base(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # "palo alto networks" folds to "paloalto" (two words at the
        # base), so the cut of "palo alto networks pan-os" lands after
        # "alto", not after "palo"; the company word "networks" falls off
        # the front of the rest
        add_product(conn, numbers, "Palo Alto Networks", "PAN-OS", 12, "P")
        add_product(conn, numbers, "Palo Alto Networks", "PAN-OS Extra", 11, "PE")
        add_product(conn, numbers, "Palo Alto Networks", "OS", 5, "O")
        store.finish_products(conn)

        found = store.search_products(conn, "palo alto networks pan-os",
                                      limit=20)
        # exact first, then the part; the product "OS" is not found: the
        # rest is "pan os", and no word of "os" begins "pan"
        assert [entry["id"] for entry in found] == [
            "Palo Alto Networks:PAN-OS",
            "Palo Alto Networks:PAN-OS Extra",
        ]
    finally:
        conn.close()


def test_search_products_a_maker_with_a_dot_inside_its_name(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "probe.cgi", "sensor", 3, "S")
        add_product(conn, numbers, ".hidden", "sensor", 2, "H")
        store.finish_products(conn)
        for query, wanted in (("probe.cgi sensor", "probe.cgi:sensor"),
                              (".hidden sensor", ".hidden:sensor")):
            found = store.search_products(conn, query, limit=20)
            assert [entry["id"] for entry in found] == [wanted]
    finally:
        conn.close()


def test_search_products_the_cut_over_company_words_in_between(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # "apache software foundation" folds to "apache"; the query keeps
        # its company words, and they fall off the front of the rest, so
        # the cut after "apache" leaves "tomcat"
        add_product(conn, numbers, "Apache Software Foundation", "Tomcat",
                    11, "T")
        add_product(conn, numbers, "Apache Software Foundation",
                    "Foundation Tomcat", 10, "FT")
        store.finish_products(conn)

        found = store.search_products(conn, "apache software foundation tomcat",
                                      limit=20)
        assert [entry["id"] for entry in found] == [
            "Apache Software Foundation:Tomcat",
            "Apache Software Foundation:Foundation Tomcat",
        ]
    finally:
        conn.close()


def test_search_products_a_query_of_company_words_only_is_plain_text(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "acme", "software things", 5, "S")
        add_product(conn, numbers, "acme", "group project plans", 4, "G")
        add_product(conn, numbers, "acme group", "plans", 3, "P")
        store.finish_products(conn)

        # no maker of these queries exists here, so a query of company
        # words only answers the plain text rows and never crashes: the
        # rest of "group project" would be empty, so there is no cut
        found = store.search_products(conn, "software", limit=20)
        assert [entry["id"] for entry in found] == ["acme:software things"]
        found = store.search_products(conn, "group project", limit=20)
        assert [entry["id"] for entry in found] == ["acme:group project plans"]
        # a company word in a vendor does not make a maker of a query of
        # company words only: "acme group" is not "group"
        assert store.search_products(conn, "group", limit=20) == [
            {"id": "acme:group project plans", "vendor": "acme",
             "product": "group project plans", "cves": 4},
            {"id": "acme group:plans", "vendor": "acme group",
             "product": "plans", "cves": 3},
        ]
    finally:
        conn.close()


def test_search_products_ampersand_reads_as_and(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "acme", "backup & stuff", 11, "A")
        add_product(conn, numbers, "acme", "backup and stuff", 12, "N")
        store.finish_products(conn)

        # "&" and "and" are the same word, in the product and in the
        # query: both products are exact for both spellings of the query
        by_and = store.search_products(conn, "acme backup and stuff",
                                       limit=20)
        by_amp = store.search_products(conn, "acme backup & stuff", limit=20)
        assert [entry["id"] for entry in by_and] == [
            "acme:backup and stuff",  # 12 CVEs, then the id
            "acme:backup & stuff",
        ]
        assert by_amp == by_and
    finally:
        conn.close()


def test_search_products_percent_and_underscore_stay_plain_in_a_cut(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "acme", "50%_off", 11, "D")
        store.finish_products(conn)

        # the rest of the query keeps "%" and "_" as plain characters:
        # the product matches by its own characters, and a query with
        # another character in the same place finds nothing
        found = store.search_products(conn, "acme 50% off", limit=20)
        assert [entry["id"] for entry in found] == ["acme:50%_off"]
        assert store.search_products(conn, "acme 50x off", limit=20) == []
    finally:
        conn.close()


def test_search_products_the_order_is_worked_out_before_the_limit_cuts(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        # the exact product has 11 CVEs and the two products that only
        # start with the query have 500 and 400: the order is worked out
        # before the limit cuts, so the small exact product is not cut
        add_product(conn, numbers, "acme", "gadget", 11, "G")
        add_product(conn, numbers, "acme", "gadget box", 300, "B")
        add_product(conn, numbers, "shop", "acme gadget pro", 500, "P")
        add_product(conn, numbers, "shop", "acme gadget max", 400, "M")
        store.finish_products(conn)

        found = store.search_products(conn, "acme gadget", limit=20)
        assert [entry["id"] for entry in found] == [
            "acme:gadget",         # group 0: exact
            "acme:gadget box",     # group 2: part, big
            "shop:acme gadget pro",  # group 4: starts with the query
            "shop:acme gadget max",
        ]
        assert [entry["id"] for entry in
                store.search_products(conn, "acme gadget", limit=2)] == [
            "acme:gadget", "acme:gadget box",
        ]
    finally:
        conn.close()


def test_search_products_a_joined_group_found_by_the_rule_is_one_hit(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        num = store.product_number(conn, numbers, "routeware", "routeros")
        store.insert_affects(conn, [
            affect_row(num, f"CVE-2024-J{i:04d}") for i in range(12)
        ])
        num = store.product_number(conn, numbers, "othermaker", "routeros")
        store.insert_affects(conn, [
            affect_row(num, f"CVE-2024-J{i:04d}") for i in range(8, 13)
        ])
        store.finish_products(conn)
        joined = {
            "same_of": {"routeware:routeros": "routeware:routeros",
                        "othermaker:routeros": "routeware:routeros"},
            "members": {"routeware:routeros": ["routeware:routeros",
                                               "othermaker:routeros"]},
        }

        # the rule finds "routeware:routeros" (exact under the maker
        # "routeware"); the other name is not found on its own, but the
        # group is one hit at the found name's place, with its CVEs
        found = store.search_products(
            conn, "routeware routeros", limit=20, joined=joined
        )
        # 12 CVEs under one name, 5 under the other, 4 under both: 13
        assert found == [{
            "id": "routeware:routeros", "vendor": "routeware",
            "product": "routeros", "cves": 13,
            "also": ["othermaker:routeros"],
        }]
    finally:
        conn.close()


def test_search_products_two_hundred_characters_of_text(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        long_product = "a" * 98
        add_product(conn, numbers, "acme", long_product, 11, "L")
        store.finish_products(conn)

        # a query of exactly 200 characters: the maker "acme" and 98
        # one-letter words, which glue to the long product's name
        query = "acme " + "a " * 97 + "a"
        assert len(query) == 200
        found = store.search_products(conn, query, limit=20)
        assert found == [{
            "id": f"acme:{long_product}", "vendor": "acme",
            "product": long_product, "cves": 11,
        }]
        # a 200-character query that matches nothing answers nothing and
        # does not crash
        assert store.search_products(conn, "a" * 200, limit=20) == []
    finally:
        conn.close()


def test_old_snapshot_without_the_product_tables(tmp_path):
    # a build from before products: the read side must not raise
    conn = sqlite3.connect(str(tmp_path / "old.db"))
    try:
        conn.executescript(
            "CREATE TABLE cves (id TEXT PRIMARY KEY, feed_year INTEGER, status TEXT);"
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
        )
        conn.execute("INSERT INTO cves (id, feed_year, status) VALUES ('CVE-2024-0001', 2024, 'ok')")
        conn.execute("INSERT INTO cves (id, feed_year, status) VALUES ('CVE-2024-0002', 2024, 'rejected')")
        conn.commit()
        assert store.product_tables_present(conn) is False
        assert store.search_products(conn, "ngin", limit=20) == []
        assert store.lookup_product_numbers(conn, ["f5:nginx"]) == {}
        assert store.product_row_counts(conn, [1, 2]) == {}
        assert list(store.iter_affects(conn, [1, 2])) == []
        assert store.count_products(conn) == 0
        assert store.count_without_products(conn) == 1
        store.finish_products(conn)  # nothing to do, and no error
        store.delete_feed_year(conn, 2024)  # works without the tables too
        assert store.count_cves(conn) == 0
    finally:
        conn.close()


def test_snapshot_built_with_the_first_version_3(tmp_path):
    # products without the vendor, product and search columns: rebuilt, and
    # until then answered as if there were no product data, never a 500
    conn = store.connect_new(tmp_path / "old.db")
    try:
        conn.execute("DROP TABLE products")
        conn.execute(
            "CREATE TABLE products (num INTEGER PRIMARY KEY, id TEXT UNIQUE, "
            "cves INTEGER)"
        )
        conn.execute("INSERT INTO products (id, cves) VALUES ('f5:nginx', 7)")
        conn.commit()
        assert store.product_tables_present(conn) is False
        assert store.search_products(conn, "ngin", limit=20) == []
        assert store.lookup_product_numbers(conn, ["f5:nginx"]) == {}
        assert store.product_row_counts(conn, [1]) == {}
        assert list(store.iter_affects(conn, [1])) == []
        # the table is there but this code cannot read it, so it counts none
        assert store.count_products(conn) == 0
    finally:
        conn.close()


def test_search_products_a_product_named_by_a_company_word(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        numbers = {}
        add_product(conn, numbers, "microsoft", "windows", 30, "W")
        add_product(conn, numbers, "microsoft", "project", 12, "P")
        add_product(conn, numbers, "microsoft", "project server", 11, "PS")
        store.finish_products(conn)

        # "project" is a company word, and here it is the product
        found = store.search_products(conn, "microsoft project", limit=20)
        assert found[0]["id"] == "microsoft:project"
        # without a product of that name the text stays the maker's name
        found = store.search_products(conn, "microsoft software", limit=20)
        assert found[0]["id"] == "microsoft:windows"
    finally:
        conn.close()
