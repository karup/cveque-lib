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
    tests, which craft the answer the lookup would give."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE products ("
        "num INTEGER PRIMARY KEY, id TEXT UNIQUE,"
        "vendor TEXT NOT NULL, product TEXT NOT NULL,"
        "vkey TEXT NOT NULL, pkey TEXT NOT NULL,"
        "cves INTEGER, nrows INTEGER)"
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