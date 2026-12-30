"""Tests for the release step: `store.add_release_rows` and what it must
not change. A release filed two ways - the product itself and the general
product with the release as its exact version - becomes one product in the
lookup. Small made-up snapshots, no network.
"""

import gzip
import hashlib
import io
from datetime import datetime, timezone

from .support import FakeSession, cve_payload, kev_bytes, make_gz

from cveque_lib import operations, refresh, service, sources, store


# ---------------------------------------------------------------- helpers


def _snapshot(tmp_path, products, rows):
    """One small snapshot: these product ids, these affects rows.

    `rows` are (product id, cve, version, version_update, start, end,
    platform) tuples. Returns the open connection and {product id: number}.
    """
    conn = store.connect_new(tmp_path / "build.db")
    cache = {}
    numbers = {}
    for product_id in products:
        vendor, _, product = product_id.partition(":")
        numbers[product_id] = store.product_number(
            conn, cache, vendor, product)
    entries = []
    for product_id, cve, version, update, start, end, platform in rows:
        entries.append((
            numbers[product_id], cve, version, update, start,
            1 if start else 0, end, 1 if end else 0, platform,
        ))
    store.insert_affects(conn, entries)
    return conn, numbers


def _rows_of(conn, num):
    """The affects rows of one product number, as sorted tuples."""
    return sorted(
        (row["cve"], row["version"], row["version_update"], row["start"],
         row["end"], row["platform"])
        for row in store.iter_affects(conn, [num])
    )


def _all_rows(conn):
    """The whole affects table and the release_rows table, sorted."""
    return (
        sorted(
            tuple(row) for row in conn.execute(
                "SELECT product, cve, version, version_update, start, "
                "start_incl, end, end_incl, platform FROM affects"
            )
        ),
        sorted(
            tuple(row) for row in conn.execute(
                "SELECT product, cve, version_update, platform "
                "FROM release_rows"
            )
        ),
    )


def _cve(cve_id, *criteria):
    """One NVD 2.0 CVE object with one vulnerable software match per
    criteria."""
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": f"{cve_id[4:8]}-01-01T00:00:00Z",
        "lastModified": f"{cve_id[4:8]}-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": c, "vulnerable": True} for c in criteria
        ]}]},
    }


def _import(conn, cve, feed_year=2024):
    """One CVE through the import path, the way a refresh fills it."""
    store.insert_cves(conn, [sources.cve_row(cve, feed_year)])
    rows, broken = sources.affects_rows(cve)
    assert broken == 0
    numbers = {}
    entries = []
    for row in rows:
        num = store.product_number(
            conn, numbers, row["vendor"], row["product"])
        entries.append((
            num, cve["id"], row["version"], row["version_update"],
            row["start"], row["start_incl"], row["end"], row["end_incl"],
            row["platform"],
        ))
    store.insert_affects(conn, entries)


def _lookup_product(conn, product, version=None):
    """The public lookup of one product at one version."""
    systems = operations.lookup_systems([
        {"ref": "t", "products": [product], "version": version},
    ])
    return service.lookup(
        conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
        cvss_version=3,
    )


def current_db(tmp_path):
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    return tmp_path / name


def feeds_session(years):
    """A FakeSession serving `years` (year -> CVE objects), EPSS and KEV.

    Every year up to today is covered with an empty feed.
    """
    routes = {}
    covered = dict(years)
    for year in range(min(covered), datetime.now(timezone.utc).year + 1):
        covered.setdefault(year, [])
    for year, cves in covered.items():
        payload = cve_payload(*cves)
        digest = hashlib.sha256(payload).hexdigest()
        routes[sources.NVD_META_URL.format(year=year)] = (
            f"sha256:{digest}\n".encode()
        )
        routes[sources.NVD_FEED_URL.format(year=year)] = make_gz(payload)
    epss_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=epss_buf, mode="wb") as handle:
        handle.write(
            b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n"
        )
        handle.write(b"CVE-2024-0001,0.5,0.5\n")
    routes[sources.EPSS_URL] = epss_buf.getvalue()
    routes[sources.KEV_URL] = kev_bytes()
    return FakeSession(routes)


def _named_rows(db_path):
    """The affects rows by product id, sorted: the step's result, however
    the product numbers fell."""
    conn = store.open_read(db_path)
    try:
        return sorted(
            tuple(row)
            for row in conn.execute(
                "SELECT p.id, a.cve, a.version, a.version_update, a.start, "
                "a.start_incl, a.end, a.end_incl, a.platform "
                "FROM affects a JOIN products p ON p.num = a.product"
            )
        )
    finally:
        conn.close()


# ---------------------------------------------------------------- the key


def test_release_key_folds_the_signs():
    assert store.release_key("R2") == "r2"
    assert store.release_key("se2021") == "se2021"
    assert store.release_key("1.0") == "1.0"
    assert store.release_key("2012 R2") == "2012_r2"
    assert store.release_key("-rc1") == "rc1"
    assert store.release_key("1.0-rc1") == "1.0_rc1"
    assert store.release_key("SP1") == "sp1"
    assert store.release_key("__x__") == "x"
    assert store.release_key("") == ""


# ---------------------------------------------------------------- the step


def test_a_release_under_both_names_gets_its_row(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "microsoft:windows_server_2012",
        "microsoft:windows_server_2012_r2",
    ], [
        # the record names the release as a version of the general product
        ("microsoft:windows_server_2012", "CVE-2024-0001", "r2", "", "", "", 0),
        # the release product has its own row for another CVE
        ("microsoft:windows_server_2012_r2", "CVE-2024-0002", "", "", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 1
        # the release product gets the CVE as "check by hand": version "-",
        # no range, the same platform, no update
        assert _rows_of(conn, numbers["microsoft:windows_server_2012_r2"]) == [
            ("CVE-2024-0001", "-", "", "", "", 0),
            ("CVE-2024-0002", "", "", "", "", 0),
        ]
        # the rows of the general product stay
        assert _rows_of(conn, numbers["microsoft:windows_server_2012"]) == [
            ("CVE-2024-0001", "r2", "", "", "", 0),
        ]
        # no new product is made
        assert sorted(
            row[0] for row in conn.execute("SELECT id FROM products")
        ) == ["microsoft:windows_server_2012",
              "microsoft:windows_server_2012_r2"]
        # the counts behind the release product include the added row
        store.finish_products(conn)
        counts = {
            row[0]: (row[1], row[2])
            for row in conn.execute("SELECT id, cves, nrows FROM products")
        }
        assert counts["microsoft:windows_server_2012_r2"] == (2, 2)
        assert counts["microsoft:windows_server_2012"] == (1, 1)
    finally:
        conn.close()


def test_a_release_product_with_its_own_row_adds_nothing(tmp_path):
    # the release product names the CVE itself, and its own rows are more
    # precise: no uncertain row comes beside them
    conn, numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "", "", "", 0),
        ("app:server_2012", "CVE-2024-0001", "12.1", "", "", "", 0),
        ("app:server", "CVE-2024-0002", "2012", "", "", "", 0),
        ("app:server_2012", "CVE-2024-0002", "", "", "1.0", "2.0", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 0
        assert _rows_of(conn, numbers["app:server_2012"]) == [
            ("CVE-2024-0001", "12.1", "", "", "", 0),
            ("CVE-2024-0002", "", "", "1.0", "2.0", 0),
        ]
        assert _rows_of(conn, numbers["app:server"]) == [
            ("CVE-2024-0001", "2012", "", "", "", 0),
            ("CVE-2024-0002", "2012", "", "", "", 0),
        ]
    finally:
        conn.close()


def test_a_version_with_an_update_files_both_releases(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012", "app:server_2012_r2",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "r2", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 2
        # the release of the version keeps the update of the row
        assert _rows_of(conn, numbers["app:server_2012"]) == [
            ("CVE-2024-0001", "-", "r2", "", "", 0),
        ]
        # the release of version and update names the update: its row has
        # no update
        assert _rows_of(conn, numbers["app:server_2012_r2"]) == [
            ("CVE-2024-0001", "-", "", "", "", 0),
        ]
        # the general product keeps its row
        assert _rows_of(conn, numbers["app:server"]) == [
            ("CVE-2024-0001", "2012", "r2", "", "", 0),
        ]
    finally:
        conn.close()


def test_only_the_release_that_exists_gets_a_row(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "r2", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 1
        assert _rows_of(conn, numbers["app:server_2012"]) == [
            ("CVE-2024-0001", "-", "r2", "", "", 0),
        ]
        assert sorted(
            row[0] for row in conn.execute("SELECT id FROM products")
        ) == ["app:server", "app:server_2012"]
    finally:
        conn.close()


def test_no_release_product_nothing_is_made(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "app:server",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 0
        assert sorted(
            row[0] for row in conn.execute("SELECT id FROM products")
        ) == ["app:server"]
        assert store.count_products(conn) == 1
        assert _rows_of(conn, numbers["app:server"]) == [
            ("CVE-2024-0001", "2012", "", "", "", 0),
        ]
    finally:
        conn.close()


def test_a_range_or_no_version_adds_nothing(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012",
    ], [
        # a range on the general product: not an exact version row
        ("app:server", "CVE-2024-0001", "2012", "", "1.0", "2.0", 0),
        # every version, "no version" and "-" are not exact versions
        ("app:server", "CVE-2024-0002", "", "", "", "", 0),
        ("app:server", "CVE-2024-0003", "*", "", "", "", 0),
        ("app:server", "CVE-2024-0004", "-", "", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 0
        assert _rows_of(conn, numbers["app:server_2012"]) == []
        assert _rows_of(conn, numbers["app:server"]) == [
            ("CVE-2024-0001", "2012", "", "1.0", "2.0", 0),
            ("CVE-2024-0002", "", "", "", "", 0),
            ("CVE-2024-0003", "*", "", "", "", 0),
            ("CVE-2024-0004", "-", "", "", "", 0),
        ]
    finally:
        conn.close()


def test_the_platform_is_carried(tmp_path):
    conn, numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "", "", "", 1),
    ])
    try:
        assert store.add_release_rows(conn) == 1
        rows = list(store.iter_affects(conn, [numbers["app:server_2012"]]))
        assert len(rows) == 1
        assert rows[0]["platform"] == 1
        assert rows[0]["version"] == "-"
    finally:
        conn.close()


def test_running_the_step_twice_gives_the_same(tmp_path):
    conn, _numbers = _snapshot(tmp_path, [
        "app:server", "app:server_2012",
    ], [
        ("app:server", "CVE-2024-0001", "2012", "r2", "", "", 0),
    ])
    try:
        first = store.add_release_rows(conn)
        before = _all_rows(conn)
        second = store.add_release_rows(conn)
        assert first == 1
        assert second == 0
        assert _all_rows(conn) == before
    finally:
        conn.close()


def test_products_of_cves_leaves_out_the_added_rows(tmp_path):
    # the overview names a CVE with the products it had before the step:
    # the added rows are the step's, not the record's
    conn, numbers = _snapshot(tmp_path, [
        "microsoft:windows_server_2012",
        "microsoft:windows_server_2012_r2",
    ], [
        ("microsoft:windows_server_2012", "CVE-2024-0001", "r2", "", "", "", 0),
    ])
    try:
        assert store.add_release_rows(conn) == 1
        listed = store.products_of_cves(conn, ["CVE-2024-0001"])
        assert [entry[0] for entry in listed["CVE-2024-0001"]] == [
            "microsoft:windows_server_2012"
        ]
    finally:
        conn.close()


# ---------------------------------------------------------------- the lookup


def test_lookup_gives_the_release_cve_as_maybe(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        # CVE-2024-0001 names the general product with the release as its
        # exact version; CVE-2024-0002 names the release product itself, so
        # the product exists
        _import(conn, _cve(
            "CVE-2024-0001",
            "cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*",
        ))
        _import(conn, _cve(
            "CVE-2024-0002",
            "cpe:2.3:o:microsoft:windows_server_2012_r2:*:*:*:*:*:*:*:*",
        ))
        assert store.add_release_rows(conn) == 1
        # the CVE the general product names is "check by hand" under the
        # release product, with a version typed and without
        for version in ("6.3", None):
            answer = _lookup_product(
                conn, "microsoft:windows_server_2012_r2", version)
            sysans = answer["systems"][0]
            assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2024-0001"]
            assert sysans["maybe"][0]["why"] == "version"
            # the release product's own CVE stays affected
            assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-0002"]
            assert sysans["not_affected"] == 0
        # the general product's own answer is unchanged
        answer = _lookup_product(
            conn, "microsoft:windows_server_2012", "r2")
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-0001"]
        assert sysans["maybe"] == []
    finally:
        conn.close()


# ------------------------------------------------------------- the refresh


def test_full_and_fast_paths_give_the_same_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    generic = _cve(
        "CVE-2024-0001",
        "cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*",
    )
    release = _cve(
        "CVE-2024-0002",
        "cpe:2.3:o:microsoft:windows_server_2012_r2:*:*:*:*:*:*:*:*",
    )
    feed1 = {2024: [generic, release]}
    refresh.refresh(tmp_path, session=feeds_session(feed1))
    rows_full = _named_rows(current_db(tmp_path))
    # the release product holds the CVE the general product names
    assert (
        "microsoft:windows_server_2012_r2", "CVE-2024-0001", "-", "", "", 0,
        "", 0, 0,
    ) in rows_full

    # a fast refresh with nothing changed gives the same rows
    summary = refresh.refresh(tmp_path, session=feeds_session(feed1))
    assert summary["fast"] is True
    assert _named_rows(current_db(tmp_path)) == rows_full

    # a record lost its version: the added row must not be kept, and the
    # fast build gives what a full build gives
    lost = _cve(
        "CVE-2024-0001",
        "cpe:2.3:o:microsoft:windows_server_2012:*:*:*:*:*:*:*:*",
    )
    feed2 = {2024: [lost, release]}
    summary = refresh.refresh(tmp_path, session=feeds_session(feed2))
    assert summary["fast"] is True
    fast_rows = _named_rows(current_db(tmp_path))
    assert not any(
        row[0] == "microsoft:windows_server_2012_r2"
        and row[1] == "CVE-2024-0001"
        for row in fast_rows
    )
    other = tmp_path / "full"
    refresh.refresh(other, session=feeds_session(feed2))
    assert fast_rows == _named_rows(current_db(other))

    # a record got a precise row under the release product: no uncertain
    # row beside it, and the fast build again gives what a full build gives
    precise = _cve(
        "CVE-2024-0003",
        "cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*",
        "cpe:2.3:o:microsoft:windows_server_2012_r2:6.3:*:*:*:*:*:*:*",
    )
    feed3 = {2024: [generic, release, precise]}
    summary = refresh.refresh(tmp_path, session=feeds_session(feed3))
    assert summary["fast"] is True
    fast_rows = _named_rows(current_db(tmp_path))
    assert (
        "microsoft:windows_server_2012_r2", "CVE-2024-0003", "6.3", "", "",
        0, "", 0, 0,
    ) in fast_rows
    assert not any(
        row[0] == "microsoft:windows_server_2012_r2"
        and row[1] == "CVE-2024-0003"
        and row[2] == "-"
        for row in fast_rows
    )
    other2 = tmp_path / "full2"
    refresh.refresh(other2, session=feeds_session(feed3))
    assert fast_rows == _named_rows(current_db(other2))
