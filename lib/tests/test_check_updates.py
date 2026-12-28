"""Tests for check_updates.py: the repair check and the advice-age rule.

The general rule of the check: the advised update or near must never be
older than the version the answer judges (the version the product forms
complete the given one to, when they complete it). The crafted answers
below show the guard reading the completed version, not the short text a
person typed. No network.
"""

import sqlite3

from cveque_lib import check_updates, service, store


def snapshot_with_product():
    """A snapshot with one product and nothing else; enough for the guard
    tests, which craft the answer the lookup would give. The affects table
    is there and empty: a real snapshot has both tables, and the check
    reads the rows of the product for the next real version."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE products ("
        "num INTEGER PRIMARY KEY, id TEXT UNIQUE,"
        "vendor TEXT NOT NULL, product TEXT NOT NULL,"
        "vkey TEXT NOT NULL, pkey TEXT NOT NULL,"
        "cves INTEGER, nrows INTEGER)"
    )
    conn.execute(
        "CREATE TABLE affects ("
        "product INTEGER NOT NULL, cve TEXT NOT NULL,"
        "version TEXT NOT NULL, version_update TEXT NOT NULL,"
        "start TEXT NOT NULL, start_incl INTEGER NOT NULL,"
        "end TEXT NOT NULL, end_incl INTEGER NOT NULL,"
        "platform INTEGER NOT NULL,"
        "PRIMARY KEY (product, cve, version, version_update, start,"
        "start_incl, end, end_incl, platform)) WITHOUT ROWID"
    )
    conn.execute(
        "INSERT INTO products (num, id, vendor, product, vkey, pkey, cves,"
        " nrows) VALUES (0, 'acme:widget', 'acme', 'widget', 'acme',"
        " 'widget', 1, 1)"
    )
    conn.commit()
    return conn


def answer_of(update, version, version_used):
    """One crafted lookup answer with a single system."""
    return {
        "systems": [{
            "ref": "t",
            "unknown_products": [],
            "not_affected": 0,
            "version_form": "ok",
            "version_example": None,
            "version_where": None,
            "version_used": version_used,
            "update": update,
            "near": None,
            "affected": [],
            "maybe": [],
        }],
    }


def test_check_one_fails_when_the_advice_is_older_than_the_version_given(monkeypatch):
    conn = snapshot_with_product()
    try:
        monkeypatch.setattr(
            service, "lookup",
            lambda *a, **k: answer_of(
                {"version": "8", "later_than": True, "repairs": 1,
                 "maybe": 0, "of": 1},
                "11.0.2", None,
            ),
        )
        ok, detail = check_updates.check_one(conn, "acme:widget", "11.0.2")
        assert ok is False
        assert "older than the version given" in detail
        assert "11.0.2" in detail
    finally:
        conn.close()


def test_check_one_judges_the_advice_against_the_completed_version(monkeypatch):
    # two crafted answers at the same system: the form completes "20348.1000"
    # to "10.0.20348.1000"; an advised "9.0.1" is below the completed
    # version and fails, naming it; an advised "10.0.20348.6019" is above
    # it and passes, although it compares below the short text a person
    # typed, which a guard on the short text would fail
    conn = snapshot_with_product()
    try:
        monkeypatch.setattr(
            service, "lookup",
            lambda *a, **k: answer_of(
                {"version": "9.0.1", "later_than": False, "repairs": 0,
                 "maybe": 0, "of": 1},
                "20348.1000", "10.0.20348.1000",
            ),
        )
        ok, detail = check_updates.check_one(
            conn, "acme:widget", "20348.1000"
        )
        assert ok is False
        assert "older than the version given" in detail
        assert "10.0.20348.1000" in detail

        monkeypatch.setattr(
            service, "lookup",
            lambda *a, **k: answer_of(
                {"version": "10.0.20348.6019", "later_than": False,
                 "repairs": 0, "maybe": 0, "of": 1},
                "20348.1000", "10.0.20348.1000",
            ),
        )
        ok, detail = check_updates.check_one(
            conn, "acme:widget", "20348.1000"
        )
        assert ok is True
        assert detail is None
    finally:
        conn.close()


def test_check_one_passes_on_a_small_snapshot(tmp_path):
    # the real path: a product with one range, looked up inside it, the
    # update at the end of the range re-derives to the same counts
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [{
            "id": "CVE-2025-00001", "feed_year": 2025, "status": "ok",
            "published": "2025-01-01T00:00Z", "modified": "2025-02-01T00:00Z",
            "vendor": None, "product": None, "description": "d",
            "metrics": None, "kev_added": None,
        }])
        num = store.product_number(conn, {}, "acme", "widget")
        store.insert_affects(conn, [
            (num, "CVE-2025-00001", "", "", "1.0", 1, "2.0", 0, 0),
        ])
        store.finish_products(conn)
        ok, detail = check_updates.check_one(conn, "acme:widget", "1.5")
        assert ok is True
        assert detail is None
    finally:
        conn.close()


def test_check_runs_every_version_of_the_rows(tmp_path):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [{
            "id": "CVE-2025-00001", "feed_year": 2025, "status": "ok",
            "published": "2025-01-01T00:00Z", "modified": "2025-02-01T00:00Z",
            "vendor": None, "product": None, "description": "d",
            "metrics": None, "kev_added": None,
        }])
        num = store.product_number(conn, {}, "acme", "widget")
        store.insert_affects(conn, [
            (num, "CVE-2025-00001", "", "", "1.0", 1, "2.0", 0, 0),
        ])
        store.finish_products(conn)
        checked, failures = check_updates.check(conn, ["acme:widget"], 3)
        assert checked >= 1
        assert failures == []
    finally:
        conn.close()


def test_check_runs_on_a_two_name_snapshot(tmp_path):
    # a CVE with 7 on the server and 7.6 on the long-support edition, and
    # a range CVE beside it: the lookup's advice and the check's plain
    # re-derivation agree under the per-product exact-version sets
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [
            {
                "id": "CVE-2025-00001", "feed_year": 2025, "status": "ok",
                "published": "2025-01-01T00:00Z",
                "modified": "2025-02-01T00:00Z",
                "vendor": None, "product": None, "description": "d",
                "metrics": None, "kev_added": None,
            },
            {
                "id": "CVE-2025-00002", "feed_year": 2025, "status": "ok",
                "published": "2025-01-01T00:00Z",
                "modified": "2025-02-01T00:00Z",
                "vendor": None, "product": None, "description": "d",
                "metrics": None, "kev_added": None,
            },
        ])
        numbers = {}
        server = store.product_number(
            conn, numbers, "redhat", "enterprise_linux_server"
        )
        aus = store.product_number(
            conn, numbers, "redhat", "enterprise_linux_server_aus"
        )
        store.insert_affects(conn, [
            (server, "CVE-2025-00001", "7", "", "", 0, "", 0, 0),
            (aus, "CVE-2025-00001", "7.6", "", "", 0, "", 0, 0),
            (server, "CVE-2025-00002", "", "", "1.0", 1, "7.9", 0, 0),
        ])
        store.finish_products(conn)
        checked, failures = check_updates.check(conn, [
            "redhat:enterprise_linux_server",
            "redhat:enterprise_linux_server_aus",
        ], 3)
        assert checked >= 1
        assert failures == []
    finally:
        conn.close()


# --------------------------------------- the check's own plain helpers (57b)


def _crow(start="", start_incl=1, end="", end_incl=0):
    """One affects row for the own-count tests."""
    return {"cve": "x", "version": "", "version_update": "",
            "start": start, "start_incl": start_incl, "end": end,
            "end_incl": end_incl, "platform": 0}


def test_count_own_counts_the_cves_affecting_the_version():
    # CVE-1 [1.0, 2.0), CVE-2 [2.0, 3.0): at 2.5 only CVE-2 is affected
    rows = {"CVE-1": [_crow(start="1.0", end="2.0")],
            "CVE-2": [_crow(start="2.0", end="3.0")]}
    assert check_updates._count_own(rows, "2.5", False, None) == 1
    # a "later than" answer without a next real version has own null
    assert check_updates._count_own(rows, "2.0", True, None) is None
    # with a next real version it is counted at that version
    assert check_updates._count_own(rows, "2.0", True, "2.5") == 1


def test_next_real_reads_anywhere_or_in_the_line():
    texts = {"9.20.24", "9.20.25", "9.21.0"}
    # the update reads the next real version from anywhere: 9.20.25
    assert check_updates._next_real(
        texts, "9.20.24", "9.20.0", False) == "9.20.25"
    # the near reads it in the 9.20 line: 9.20.25 (9.21.0 is another line)
    assert check_updates._next_real(
        texts, "9.20.24", "9.20.0", True) == "9.20.25"
    # above 9.20.25 nothing in the 9.20 line is left, so the near has none
    assert check_updates._next_real(
        texts, "9.20.25", "9.20.0", True) is None
    # but the update still reads 9.21.0 from anywhere
    assert check_updates._next_real(
        texts, "9.20.25", "9.20.0", False) == "9.21.0"


def test_worse_takes_the_fewest_repairs_with_its_maybes():
    assert check_updates._worse((2, 0), (1, 0)) == (1, 0)  # fewer repairs
    assert check_updates._worse((1, 0), (1, 2)) == (1, 2)  # same, more maybes
    assert check_updates._worse((1, 2), (1, 0)) == (1, 2)  # order does not matter


def test_check_one_fails_when_the_own_count_is_wrong(monkeypatch):
    # the answer claims 5 own CVEs; the check's plain loop over all rows
    # finds none, so the own-count check fails
    conn = snapshot_with_product()
    try:
        monkeypatch.setattr(
            service, "lookup",
            lambda *a, **k: answer_of(
                {"version": "8", "later_than": False, "repairs": 0,
                 "maybe": 0, "of": 0, "own": 5, "own_urgent": None},
                None, None,
            ),
        )
        monkeypatch.setattr(check_updates, "_count_own", lambda *a, **k: 0)
        ok, detail = check_updates.check_one(
            conn, "acme:widget", "1.0", check_own=True
        )
        assert ok is False
        assert "own" in detail
        assert "5" in detail
    finally:
        conn.close()