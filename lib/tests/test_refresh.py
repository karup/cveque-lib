"""Tests for refresh.py: full build, fast path, failure safety, locking.

All downloads go through FakeSession; no network.
"""

import gzip
import hashlib
import io
import json
import sqlite3
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from .support import (
    FakeFeeds,
    FakeResponse,
    FakeSession,
    cve_payload,
    kev_bytes,
    make_gz,
    simple_cve,
)

from cveque_lib import refresh, sources, store


def current_db(tmp_path):
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    return tmp_path / name


def kev_with_count(n: int) -> bytes:
    vulns = [
        {
            "cveID": f"CVE-2020-{i:05d}",
            "dateAdded": "2020-01-01",
            "knownRansomwareCampaignUse": "Unknown",
        }
        for i in range(n)
    ]
    return json.dumps(
        {"catalogVersion": "2026.12.18", "vulnerabilities": vulns}
    ).encode()


def test_truncated_kev_build_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    session = feeds.build()
    session.routes[sources.KEV_URL] = kev_with_count(10)
    refresh.refresh(tmp_path, session=session)
    db_before = current_db(tmp_path)

    # next build: KEV cut to 1 row, 10% of the previous one
    session2 = feeds.build()
    session2.routes[sources.KEV_URL] = kev_with_count(1)
    with pytest.raises(refresh.RefreshError):
        refresh.refresh(tmp_path, session=session2)

    # old data keeps serving, half-built file removed
    assert current_db(tmp_path) == db_before
    assert sorted(p.name for p in tmp_path.glob("threat-*.db")) == [db_before.name]


def test_truncated_epss_build_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    feeds.epss_ids = [f"CVE-2020-{i:05d}" for i in range(10)]
    refresh.refresh(tmp_path, session=feeds.build())
    db_before = current_db(tmp_path)

    feeds.epss_ids = ["CVE-2020-00000"]  # 1 of 10 = 10% of the previous
    with pytest.raises(refresh.RefreshError):
        refresh.refresh(tmp_path, session=feeds.build())
    assert current_db(tmp_path) == db_before


def test_single_row_first_build_is_not_refused(tmp_path, monkeypatch):
    # no previous full build: no percentage check
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    session = feeds.build()
    session.routes[sources.KEV_URL] = kev_with_count(1)
    summary = refresh.refresh(tmp_path, session=session)
    assert summary["kev"] == 1


# ---------------------------------------------------------------- tests


def test_full_refresh_builds_and_points(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001", "CVE-2025-0002"]}
    session = feeds.build()

    summary = refresh.refresh(tmp_path, session=session)

    assert summary["cve_count"] == 4  # one of them only on CISA's list
    assert summary["epss"] == 1
    assert summary["kev"] == 1
    assert summary["partial"] is False
    db_path = current_db(tmp_path)
    assert db_path.name == summary["build"]
    conn = store.open_read(db_path)
    try:
        meta = store.get_meta(conn)
        assert meta["partial"] == "false"
        assert meta["epss_date"] == "2026-12-21"
        assert meta["kev_version"] == "2026.12.18"
        assert meta["cve_count"] == "4"
        assert store.fetch_cve(conn, "CVE-2025-0001")["vendor"] == "vendor2025"
        assert store.integrity_ok(conn)
    finally:
        conn.close()
    # the lock file stays behind; the next refresh takes it over (tested below)


def test_error_after_the_swap_keeps_the_live_build(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001"]}

    def closed_pipe(message):
        if message.startswith("refresh complete"):
            raise BrokenPipeError("output closed")

    with pytest.raises(refresh.RefreshError):
        refresh.refresh(tmp_path, session=feeds.build(), log=closed_pipe)
    assert current_db(tmp_path).is_file()


def test_failed_refresh_keeps_old_data(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    session = feeds.build()
    refresh.refresh(tmp_path, session=session)

    db_before = current_db(tmp_path)
    before = sorted(p.name for p in tmp_path.glob("threat-*.db"))

    del session.routes[sources.EPSS_URL]  # epss download will fail
    with pytest.raises(sources.SourceError):
        refresh.refresh(tmp_path, session=session)

    # pointer untouched, old data still readable, half-built file removed
    assert current_db(tmp_path) == db_before
    assert sorted(p.name for p in tmp_path.glob("threat-*.db")) == before
    conn = store.open_read(db_before)
    try:
        assert store.fetch_cve(conn, "CVE-2024-0001") is not None
    finally:
        conn.close()


def test_import_parse_failure_ends_as_refresh_error(tmp_path, monkeypatch):
    # A feed that is hash-correct but unparseable must end as
    # RefreshError with short safe text, not a raw parser exception
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", datetime.now(timezone.utc).year)
    current_year = datetime.now(timezone.utc).year
    feeds = FakeFeeds()
    feeds.years = {current_year: [f"CVE-{current_year}-0001"]}
    session = feeds.build()

    truncated = cve_payload(simple_cve(f"CVE-{current_year}-0001", current_year))[:-120]
    digest = hashlib.sha256(truncated).hexdigest()
    session.routes[sources.NVD_META_URL.format(year=current_year)] = (
        f"sha256:{digest}\n".encode()
    )
    session.routes[sources.NVD_FEED_URL.format(year=current_year)] = make_gz(truncated)

    with pytest.raises(refresh.RefreshError) as exc_info:
        refresh.refresh(tmp_path, session=session)
    assert "IncompleteJSON" in str(exc_info.value)
    assert not (tmp_path / "current.txt").exists()  # nothing swapped
    assert not list(tmp_path.glob("threat-*.db"))   # half-built removed


def test_pointer_swap_oserror_ends_as_refresh_error(tmp_path, monkeypatch):
    # A write error during the pointer swap must end as RefreshError
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())
    db_before = current_db(tmp_path)

    real_replace = os.replace

    def fail_replace(src, dst):
        if str(dst).endswith("current.txt"):
            raise OSError(28, "No space left on device")
        return real_replace(src, dst)

    monkeypatch.setattr(refresh.os, "replace", fail_replace)
    with pytest.raises(refresh.RefreshError):
        refresh.refresh(tmp_path, session=feeds.build())

    # old data keeps serving
    assert current_db(tmp_path) == db_before


def test_fast_path_rereads_only_changed_years(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())

    # nothing changed: gz files come from cache, nothing re-imported
    session2 = feeds.build()
    summary2 = refresh.refresh(tmp_path, session=session2)
    assert summary2["fast"] is True
    assert summary2["cves_imported"] == 0
    assert session2.url_calls(".json.gz") == []

    # 2024 changes: only that feed is downloaded and re-imported
    feeds.years[2024] = ["CVE-2024-0002"]
    session3 = feeds.build()
    summary3 = refresh.refresh(tmp_path, session=session3)
    assert summary3["fast"] is True
    assert summary3["cves_imported"] == 1
    gz_urls = [call[0] for call in session3.url_calls(".json.gz")]
    assert len(gz_urls) == 1 and "2024" in gz_urls[0]

    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.fetch_cve(conn, "CVE-2024-0001") is None
        assert store.fetch_cve(conn, "CVE-2024-0002") is not None
        assert store.fetch_cve(conn, "CVE-2025-0001") is not None
    finally:
        conn.close()


def test_fast_path_skip_does_not_check_cache_content(tmp_path, monkeypatch):
    # Feeds the fast path skips as unchanged are never content-checked
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())

    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(b"corrupted")  # sidecar untouched

    summary = refresh.refresh(tmp_path, session=feeds.build())
    assert summary["fast"] is True
    assert summary["cves_imported"] == 0  # skipped without reading the gz


def test_a_year_without_the_cisa_fields_is_read_again_once(tmp_path,
                                                           monkeypatch):
    # a snapshot of an older library: the feed did not change, but what the
    # library reads from it did
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())
    conn = sqlite3.connect(str(current_db(tmp_path)))
    conn.execute("DELETE FROM meta WHERE key = 'nvd_cisa_2024'")
    conn.commit()
    conn.close()

    session = feeds.build()
    summary = refresh.refresh(tmp_path, session=session)
    assert summary["fast"] is True
    assert summary["cves_imported"] == 1  # 2024 alone
    assert session.url_calls(".json.gz") == []  # from the cache
    assert refresh.refresh(
        tmp_path, session=feeds.build())["cves_imported"] == 0


def test_changed_year_redownloads_corrupt_cache(tmp_path, monkeypatch):
    # When the feed changed, the corrupt cache is caught by the content
    # check and the feed is downloaded once more
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())

    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(b"corrupted")
    feeds.years[2024] = ["CVE-2024-0002"]  # the feed changed

    session2 = feeds.build()
    summary = refresh.refresh(tmp_path, session=session2)
    assert summary["cves_imported"] == 1
    assert len(session2.url_calls(".json.gz")) == 1  # downloaded once more
    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.fetch_cve(conn, "CVE-2024-0002") is not None
        assert store.fetch_cve(conn, "CVE-2024-0001") is None
    finally:
        conn.close()


def test_pointer_swap_while_reader_open(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())
    old_db = current_db(tmp_path)

    reader = store.open_read(old_db)  # a request holds the old file open
    assert store.fetch_cve(reader, "CVE-2024-0001") is not None

    feeds.years[2024] = ["CVE-2024-0002"]
    refresh.refresh(tmp_path, session=feeds.build())
    new_db = current_db(tmp_path)
    assert new_db != old_db

    # the open reader keeps seeing the old build
    assert store.fetch_cve(reader, "CVE-2024-0001") is not None
    assert store.fetch_cve(reader, "CVE-2024-0002") is None
    reader.close()

    conn = store.open_read(new_db)
    try:
        assert store.fetch_cve(conn, "CVE-2024-0002") is not None
    finally:
        conn.close()


def test_current_year_404_is_skipped(tmp_path, monkeypatch):
    current_year = datetime.now(timezone.utc).year
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", current_year)
    feeds = FakeFeeds()
    feeds.years = {current_year: [f"CVE-{current_year}-00001"]}
    session = feeds.build()
    # the new year's feed and .meta do not exist yet on 1 January
    session.routes[sources.NVD_META_URL.format(year=current_year)] = FakeResponse(
        b"nope", status_code=404
    )
    session.routes[sources.NVD_FEED_URL.format(year=current_year)] = FakeResponse(
        b"nope", status_code=404
    )

    summary = refresh.refresh(tmp_path, session=session)

    assert summary["cve_count"] == 1  # only CISA's
    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.integrity_ok(conn)
    finally:
        conn.close()


def test_other_year_404_still_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    session = feeds.build()
    session.routes[sources.NVD_META_URL.format(year=2024)] = FakeResponse(
        b"nope", status_code=404
    )
    with pytest.raises(sources.NotFoundError):
        refresh.refresh(tmp_path, session=session)
    assert not (tmp_path / "current.txt").exists()


def test_old_schema_version_forces_full_rebuild(tmp_path, monkeypatch):
    import sqlite3

    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())

    # pretend the previous build used the old schema
    db = current_db(tmp_path)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()

    summary = refresh.refresh(tmp_path, session=feeds.build())
    assert summary["fast"] is False
    assert summary["cves_imported"] == 1  # rebuilt fully, not fast-pathed


def test_schema_version_7_snapshot_is_rebuilt_from_the_cached_feeds(tmp_path, monkeypatch):
    # task 109: a snapshot of schema version 7 holds the rows the old
    # import wrote (a pre-2018 CVE with "*" and no range kept ""); the
    # next refresh must rebuild it from the feeds it already has, not
    # fast-path it and not download the feeds again
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = product_cve("CVE-2004-0399", "exim", "exim", "*")
    session = feeds_session({2024: [cve]})
    refresh.refresh(tmp_path, session=session)

    # make it a version 7 snapshot: the old schema and the rows the old
    # import wrote
    db = current_db(tmp_path)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE meta SET value = '7' WHERE key = 'schema_version'")
    conn.execute("UPDATE affects SET version = '' WHERE cve = 'CVE-2004-0399'")
    conn.commit()
    conn.close()

    # only .meta, EPSS and KEV are served: a feed download would fail
    meta_only = FakeSession({
        url: body for url, body in session.routes.items()
        if url.endswith(".meta") or url in (sources.EPSS_URL, sources.KEV_URL)
    })
    summary = refresh.refresh(tmp_path, session=meta_only)
    assert summary["fast"] is False
    assert summary["cves_imported"] == 1  # the year imported again

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert meta["schema_version"] == store.SCHEMA_VERSION
        numbers = store.lookup_product_numbers(conn, ["exim:exim"])
        rows = rows_by_product(conn, numbers.values())
        assert rows[numbers["exim:exim"]][0]["version"] == "-"
    finally:
        conn.close()

    # the old snapshot is untouched and still readable, as before
    old_conn = store.open_read(db)
    try:
        numbers = store.lookup_product_numbers(old_conn, ["exim:exim"])
        old_rows = rows_by_product(old_conn, numbers.values())
        assert old_rows[numbers["exim:exim"]][0]["version"] == ""
    finally:
        old_conn.close()


def test_schema_version_8_snapshot_is_rebuilt_from_the_cached_feeds(tmp_path, monkeypatch):
    # task 121: a snapshot of schema version 8 holds the rows the old
    # import wrote (a redhat:enterprise_linux "7.0" match kept "7.0"); the
    # next refresh must rebuild it from the feeds it already has, not
    # fast-path it and not download the feeds again
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = {
        "id": "CVE-2024-0001",
        "vulnStatus": "Analyzed",
        "published": "2024-01-01T00:00:00Z",
        "lastModified": "2024-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": "about CVE-2024-0001"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
             "vulnerable": True}
        ]}]},
    }
    session = feeds_session({2024: [cve]})
    refresh.refresh(tmp_path, session=session)

    # make it a version 8 snapshot: the old schema and the rows the old
    # import wrote
    db = current_db(tmp_path)
    conn = sqlite3.connect(db)
    conn.execute("UPDATE meta SET value = '8' WHERE key = 'schema_version'")
    conn.execute("UPDATE affects SET version = '7.0' WHERE cve = 'CVE-2024-0001'")
    conn.commit()
    conn.close()

    # only .meta, EPSS and KEV are served: a feed download would fail
    meta_only = FakeSession({
        url: body for url, body in session.routes.items()
        if url.endswith(".meta") or url in (sources.EPSS_URL, sources.KEV_URL)
    })
    summary = refresh.refresh(tmp_path, session=meta_only)
    assert summary["fast"] is False
    assert summary["cves_imported"] == 1  # the year imported again

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert meta["schema_version"] == store.SCHEMA_VERSION
        numbers = store.lookup_product_numbers(
            conn, ["redhat:enterprise_linux"])
        rows = rows_by_product(conn, numbers.values())
        assert rows[numbers["redhat:enterprise_linux"]][0]["version"] == "7"
    finally:
        conn.close()

    # the old snapshot is untouched and still readable, as before
    old_conn = store.open_read(db)
    try:
        numbers = store.lookup_product_numbers(
            old_conn, ["redhat:enterprise_linux"])
        old_rows = rows_by_product(old_conn, numbers.values())
        assert old_rows[numbers["redhat:enterprise_linux"]][0]["version"] == "7.0"
    finally:
        old_conn.close()


def test_release_line_seven_and_seven_zero_stay_one_row(tmp_path, monkeypatch):
    # task 121: a CVE whose matches name "7" and "7.0" for
    # redhat:enterprise_linux both become version "7"; the equal row is
    # ignored by the store's key (INSERT OR IGNORE), so the table keeps one
    # row, as before
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = {
        "id": "CVE-2024-0001",
        "vulnStatus": "Analyzed",
        "published": "2024-01-01T00:00:00Z",
        "lastModified": "2024-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": "about CVE-2024-0001"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": "cpe:2.3:o:redhat:enterprise_linux:7:*:*:*:*:*:*:*",
             "vulnerable": True},
            {"criteria": "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
             "vulnerable": True},
        ]}]},
    }
    refresh.refresh(tmp_path, session=feeds_session({2024: [cve]}))
    conn = store.open_read(current_db(tmp_path))
    try:
        numbers = store.lookup_product_numbers(
            conn, ["redhat:enterprise_linux"])
        rows = rows_by_product(conn, numbers.values())
        assert len(rows[numbers["redhat:enterprise_linux"]]) == 1
        assert rows[numbers["redhat:enterprise_linux"]][0]["version"] == "7"
    finally:
        conn.close()


def test_read_pointer_only_accepts_plain_threat_names(tmp_path):
    for name in ("..\\outside.db", "../outside.db", "sub/threat-20261222T000000Z.db",
                 "other.db", "threat-20261222T000000Z.db.exe", ""):
        (tmp_path / "current.txt").write_text(name, encoding="utf-8")
        assert refresh.read_pointer(tmp_path) is None, name

    db = tmp_path / "threat-20261222T000000Z.db"
    db.write_bytes(b"x")
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    assert refresh.read_pointer(tmp_path) == db

    # a name that matches the pattern but the file is missing: None
    (tmp_path / "current.txt").write_text("threat-20990101T000000Z.db", encoding="utf-8")
    assert refresh.read_pointer(tmp_path) is None


def _make_build(path, *, built_at=True):
    conn = store.connect_new(path)
    if built_at:
        store.set_meta(conn, "built_at", "2026-12-22T00:00:00Z")
    conn.close()


def test_orphan_cleanup_only_removes_builds_without_built_at(tmp_path):
    named = tmp_path / "threat-current.db"
    _make_build(named)
    (tmp_path / "current.txt").write_text(named.name, encoding="utf-8")

    half = tmp_path / "threat-half.db"
    _make_build(half, built_at=False)  # no built_at: half built

    finished_unnamed = tmp_path / "threat-unnamed.db"
    _make_build(finished_unnamed)  # finished, just not swapped yet

    corrupt = tmp_path / "threat-corrupt.db"
    corrupt.write_bytes(b"not a database")

    refresh._cleanup_orphan_builds(tmp_path)
    assert named.exists()
    # a finished build is never deleted before the new one is in place
    assert finished_unnamed.exists()
    assert not half.exists()
    assert not corrupt.exists()


def test_orphan_cleanup_without_pointer_keeps_finished_builds(tmp_path):
    finished = tmp_path / "threat-20200101T000000Z.db"
    _make_build(finished)
    half = tmp_path / "threat-20200102T000000Z.db"
    _make_build(half, built_at=False)
    refresh._cleanup_orphan_builds(tmp_path)
    assert finished.exists()  # pruning removes old ones after a swap
    assert not half.exists()


def test_refresh_removes_stale_parts_and_orphans(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cache = tmp_path / "cache"
    cache.mkdir()
    old_part = cache / "old.part"
    old_part.write_bytes(b"x")
    stale = time.time() - 2 * 24 * 3600
    os.utime(old_part, (stale, stale))
    fresh_part = cache / "fresh.part"
    fresh_part.write_bytes(b"x")

    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())
    assert not old_part.exists()  # older than a day: removed
    assert fresh_part.exists()    # fresh temp files are left alone

    # simulate a killed refresh: half-built file newer than current.txt
    orphan = tmp_path / "threat-20990101T000000Z.db"
    orphan.write_bytes(b"half")
    future = time.time() + 100
    os.utime(orphan, (future, future))

    refresh.refresh(tmp_path, session=feeds.build())  # fast path
    assert not orphan.exists()
    current_name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    assert (tmp_path / current_name).exists()  # the served build is untouched


def test_acquire_lock_takes_over_a_leftover_file(tmp_path):
    # a leftover, unlocked file is harmless: the next refresh takes it over
    lock = tmp_path / "refresh.lock"
    lock.write_text("OLD", encoding="utf-8")
    handle = refresh.acquire_lock(tmp_path)
    refresh.release_lock(handle)
    assert lock.exists()  # the file stays; closing the handle is enough


def test_prune_never_deletes_the_current_build(tmp_path):
    names = (
        "threat-20200101T000000Z.db",
        "threat-20200102T000000Z.db",
        "threat-20200103T000000Z.db",
    )
    for name in names:
        (tmp_path / name).write_bytes(b"x")

    # current build is the oldest: nothing may be deleted
    (tmp_path / "current.txt").write_text(names[0], encoding="utf-8")
    refresh.prune_old_builds(tmp_path, keep=2)
    assert sorted(p.name for p in tmp_path.glob("threat-*.db")) == sorted(names)

    # current build is the middle one: only the oldest goes
    (tmp_path / "current.txt").write_text(names[1], encoding="utf-8")
    refresh.prune_old_builds(tmp_path, keep=2)
    assert sorted(p.name for p in tmp_path.glob("threat-*.db")) == sorted(names[1:])


def test_refresh_lock_is_released_when_holder_is_killed(tmp_path, monkeypatch):
    """A real child process takes the lock and is killed; the OS releases
    it, so the next refresh proceeds even though the file is still there."""
    import subprocess
    import sys

    if sys.platform == "win32":
        child_code = (
            "import msvcrt, sys, time\n"
            "f = open(sys.argv[1], 'a+')\n"
            "msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)\n"
            "print('locked', flush=True)\n"
            "time.sleep(60)\n"
        )
    else:
        child_code = (
            "import fcntl, sys, time\n"
            "f = open(sys.argv[1], 'a+')\n"
            "fcntl.flock(f.fileno(), fcntl.LOCK_EX)\n"
            "print('locked', flush=True)\n"
            "time.sleep(60)\n"
        )

    lock_path = tmp_path / "refresh.lock"
    child = subprocess.Popen(
        [sys.executable, "-c", child_code, str(lock_path)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        line = child.stdout.readline()
        assert line.strip() == "locked"

        # while the child holds the lock, a refresh is refused
        with pytest.raises(refresh.RefreshLocked):
            refresh.refresh(tmp_path, session=FakeSession({}))

        # kill the child; the OS releases the lock, the leftover file is
        # harmless. The release can lag termination by a moment, so retry
        # briefly instead of assuming it is instant.
        child.kill()
        child.wait(timeout=10)

        monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
        feeds = FakeFeeds()
        feeds.years = {2024: ["CVE-2024-0001"]}
        deadline = time.time() + 10
        summary = None
        while summary is None:
            try:
                summary = refresh.refresh(tmp_path, session=feeds.build())
            except refresh.RefreshLocked:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        assert summary["cve_count"] == 2  # one of them only on CISA's list
        assert lock_path.exists()  # the file stays, but blocks nothing
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


def test_second_refresh_in_another_thread_is_locked(tmp_path):
    holder = refresh.acquire_lock(tmp_path)
    errors = []

    def run():
        try:
            refresh.refresh(tmp_path, session=FakeSession({}))
        except Exception as exc:  # noqa: BLE001 - captured for the assert
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(timeout=10)
    refresh.release_lock(holder)

    assert len(errors) == 1
    assert isinstance(errors[0], refresh.RefreshLocked)


def test_partial_build_skips_count_check(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: [f"CVE-2024-{i:04d}" for i in range(20)]}
    refresh.refresh(tmp_path, session=feeds.build())  # 20 cves

    feeds.years[2024] = ["CVE-2024-0001", "CVE-2024-0002"]  # only 2 now
    summary = refresh.refresh(tmp_path, years=[2024], session=feeds.build())
    assert summary["partial"] is True
    assert summary["cve_count"] == 2  # would fail the 95% check if not partial

    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.get_meta(conn)["partial"] == "true"
    finally:
        conn.close()


def test_prune_keeps_two_newest_builds(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())
    for name in (
        "threat-20200101T000000Z.db",
        "threat-20200102T000000Z.db",
        "threat-20200103T000000Z.db",
    ):
        (tmp_path / name).write_bytes(b"old")

    refresh.refresh(tmp_path, session=feeds.build())
    builds = sorted(p.name for p in tmp_path.glob("threat-*.db"))
    assert len(builds) == 2
    assert "threat-20200101T000000Z.db" not in builds
    assert "threat-20200102T000000Z.db" not in builds


def test_needs_refresh(tmp_path):
    assert refresh.needs_refresh(tmp_path) is True

    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.set_meta(conn, "built_at", "2020-01-01T00:00:00Z")
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    assert refresh.needs_refresh(tmp_path) is True  # far older than 24 h

    conn = store.connect_new(db)
    store.set_meta(
        conn, "built_at", datetime.now(timezone.utc).strftime(refresh.BUILT_AT_FORMAT)
    )
    conn.close()
    assert refresh.needs_refresh(tmp_path) is False


def test_read_built_at_is_the_one_finished_rule(tmp_path):
    # The rule "this build is finished" lives once: the meta
    # value a successful build writes last. read_built_at reads it; the
    # copies are gone (no _has_built_at) and needs_refresh reads through
    # the same function (its test is below).
    assert callable(refresh.read_built_at)
    assert not hasattr(refresh, "_has_built_at")

    half = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(half)
    conn.close()
    assert refresh.read_built_at(half) is None  # no marker: not finished

    conn = store.connect_new(half)
    store.set_meta(conn, "built_at", "2026-12-22T00:00:00Z")
    conn.close()
    assert refresh.read_built_at(half) == "2026-12-22T00:00:00Z"

    empty = tmp_path / "threat-20261223T000000Z.db"
    conn = store.connect_new(empty)
    store.set_meta(conn, "built_at", "")
    conn.close()
    assert refresh.read_built_at(empty) is None  # an empty marker is none

    corrupt = tmp_path / "threat-corrupt.db"
    corrupt.write_bytes(b"not a database")
    assert refresh.read_built_at(corrupt) is None


def test_needs_refresh_goes_through_the_finished_rule(tmp_path, monkeypatch):
    seen = []
    real = refresh.read_built_at

    def fake(path):
        seen.append(path)
        return real(path)

    monkeypatch.setattr(refresh, "read_built_at", fake)
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.set_meta(
        conn, "built_at", datetime.now(timezone.utc).strftime(refresh.BUILT_AT_FORMAT)
    )
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    assert refresh.needs_refresh(tmp_path) is False
    assert seen == [db]  # the rule went through the one function


def test_cli_years_parsing(tmp_path, monkeypatch):
    # --years with a bad value exits non-zero via parser.error (SystemExit 2)
    with pytest.raises(SystemExit):
        refresh.main(["--years", "abc", "--data-dir", str(tmp_path)])


# ------------------------------------------------------- product rows in a build


def product_cve(cve_id, vendor, product, version="*", **match):
    """One NVD CVE object with a single vulnerable software match."""
    entry = {
        "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*:*",
        "vulnerable": True,
    }
    entry.update(match)
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": "2024-01-01T00:00:00Z",
        "lastModified": "2024-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [entry]}]},
    }


def bare_cve(cve_id):
    """A CVE with no configurations at all: no product data."""
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": "2024-01-01T00:00:00Z",
        "lastModified": "2024-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {},
    }


def feeds_session(years):
    """A FakeSession serving `years` (year -> CVE objects), EPSS and KEV.

    Every year up to today is covered with an empty feed, as FakeFeeds does.
    """
    routes = {}
    covered = dict(years)
    for year in range(min(covered), datetime.now(timezone.utc).year + 1):
        covered.setdefault(year, [])
    for year, cves in covered.items():
        payload = cve_payload(*cves)
        digest = hashlib.sha256(payload).hexdigest()
        routes[sources.NVD_META_URL.format(year=year)] = f"sha256:{digest}\n".encode()
        routes[sources.NVD_FEED_URL.format(year=year)] = make_gz(payload)
    epss_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=epss_buf, mode="wb") as handle:
        handle.write(b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n")
        handle.write(b"CVE-2024-0001,0.5,0.5\n")
    routes[sources.EPSS_URL] = epss_buf.getvalue()
    routes[sources.KEV_URL] = kev_bytes()
    return FakeSession(routes)


def rows_by_product(conn, nums):
    """The affects rows of these products, grouped by product number."""
    grouped = {}
    for row in store.iter_affects(conn, nums):
        grouped.setdefault(row["product"], []).append(row)
    return grouped


def product_ids(conn):
    """The ids of the products this snapshot holds."""
    return sorted(row[0] for row in conn.execute("SELECT id FROM products"))


def test_a_build_fills_products_and_affects(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(
        tmp_path,
        session=feeds_session({
            2024: [product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3")],
            2025: [product_cve("CVE-2025-0001", "apache", "log4j", "2.14.1")],
        }),
    )
    conn = store.open_read(current_db(tmp_path))
    try:
        numbers = store.lookup_product_numbers(conn, ["f5:nginx", "apache:log4j"])
        assert set(numbers) == {"f5:nginx", "apache:log4j"}
        rows = rows_by_product(conn, numbers.values())
        nginx = rows[numbers["f5:nginx"]][0]
        assert nginx["cve"] == "CVE-2024-0001"
        assert nginx["version"] == "1.25.3"
        assert nginx["platform"] == 0
        counts = dict(conn.execute("SELECT id, cves FROM products"))
        assert counts == {"f5:nginx": 1, "apache:log4j": 1}
        meta = store.get_meta(conn)
        assert meta["without_products"] == "1"  # CISA's, not in NVD
        assert meta["schema_version"] == store.SCHEMA_VERSION
    finally:
        conn.close()


def test_affects_rows_hold_the_range_the_update_and_the_platform(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = {
        "id": "CVE-2024-0001",
        "vulnStatus": "Analyzed",
        "configurations": {"nodes": [
            {"operator": "AND", "nodes": [
                {"operator": "OR", "cpeMatch": [{
                    "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                    "versionStartIncluding": "1.11.4",
                    "versionEndExcluding": "1.26.3"}]},
                {"operator": "OR", "cpeMatch": [{
                    "criteria": "cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*",
                    "vulnerable": False}]},
            ]},
            {"operator": "AND", "nodes": [
                {"operator": "OR", "cpeMatch": [{
                    "criteria": "cpe:2.3:o:siemens:thing_firmware:*:*:*:*:*:*:*:*",
                    "vulnerable": True, "versionEndExcluding": "2.7.0"}]},
                # hardware next to firmware is no condition
                {"operator": "OR", "cpeMatch": [{
                    "criteria": "cpe:2.3:h:siemens:thing:-:*:*:*:*:*:*:*",
                    "vulnerable": False}]},
            ]},
            {"operator": "OR", "cpeMatch": [{
                "criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*",
                "vulnerable": True}]},
        ]},
    }
    refresh.refresh(tmp_path, session=feeds_session({2024: [cve]}))
    conn = store.open_read(current_db(tmp_path))
    try:
        numbers = store.lookup_product_numbers(
            conn, ["f5:nginx", "siemens:thing_firmware", "apache:log4j",
                   "microsoft:windows_10", "siemens:thing"]
        )
        # only vulnerable software entries become rows
        assert set(numbers) == {"f5:nginx", "siemens:thing_firmware",
                                "apache:log4j"}
        rows = {
            product_id: rows_by_product(conn, [num])[num][0]
            for product_id, num in numbers.items()
        }
        nginx = rows["f5:nginx"]
        assert (nginx["start"], nginx["start_incl"]) == ("1.11.4", 1)
        assert (nginx["end"], nginx["end_incl"]) == ("1.26.3", 0)
        assert nginx["platform"] == 1  # only together with that software
        firmware = rows["siemens:thing_firmware"]
        assert (firmware["end"], firmware["end_incl"]) == ("2.7.0", 0)
        assert firmware["platform"] == 0  # hardware is no condition
        log4j = rows["apache:log4j"]
        assert (log4j["version"], log4j["version_update"]) == ("2.0", "beta9")
        assert log4j["platform"] == 0
    finally:
        conn.close()


def test_an_old_record_star_and_dash_row_stay_one_row(tmp_path, monkeypatch):
    # task 109: a 2004 CVE whose matches name "*" and "-" for one product
    # both become "-" rows; the equal row is ignored by the store's key
    # (INSERT OR IGNORE), so the table keeps one row, as before
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = {
        "id": "CVE-2004-0399",
        "vulnStatus": "Analyzed",
        "published": "2004-01-01T00:00:00Z",
        "descriptions": [{"lang": "en", "value": "Exim before 4"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*",
             "vulnerable": True},
            {"criteria": "cpe:2.3:a:exim:exim:-:*:*:*:*:*:*:*",
             "vulnerable": True},
        ]}]},
    }
    refresh.refresh(tmp_path, session=feeds_session({2024: [cve]}))
    conn = store.open_read(current_db(tmp_path))
    try:
        numbers = store.lookup_product_numbers(conn, ["exim:exim"])
        rows = rows_by_product(conn, numbers.values())
        assert len(rows[numbers["exim:exim"]]) == 1
        assert rows[numbers["exim:exim"]][0]["version"] == "-"
    finally:
        conn.close()


def test_feed_year_imported_again_loses_its_old_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=feeds_session({
        2024: [product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3")],
        2025: [product_cve("CVE-2025-0001", "apache", "log4j", "2.14.1")],
    }))
    conn = store.open_read(current_db(tmp_path))
    first = store.lookup_product_numbers(conn, ["f5:nginx", "apache:log4j"])
    conn.close()
    assert set(first) == {"f5:nginx", "apache:log4j"}

    # the same year again with another product; 2025 is unchanged
    summary = refresh.refresh(tmp_path, session=feeds_session({
        2024: [product_cve("CVE-2024-0001", "nginx", "nginx", "1.25.3")],
        2025: [product_cve("CVE-2025-0001", "apache", "log4j", "2.14.1")],
    }))
    assert summary["fast"] is True
    conn = store.open_read(current_db(tmp_path))
    try:
        # the old product of 2024 is gone, the one of the skipped year stays
        assert product_ids(conn) == ["apache:log4j", "nginx:nginx"]
        numbers = store.lookup_product_numbers(conn, ["nginx:nginx", "apache:log4j"])
        rows = rows_by_product(conn, numbers.values())
        assert [r["cve"] for r in rows[numbers["nginx:nginx"]]] == ["CVE-2024-0001"]
        assert [r["cve"] for r in rows[numbers["apache:log4j"]]] == ["CVE-2025-0001"]
        assert store.count_products(conn) == 2
    finally:
        conn.close()


def test_broken_cpes_are_counted_in_one_log_line(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3")
    cve["configurations"]["nodes"][0]["cpeMatch"] += [
        # hardware is no product, and is not counted as broken either
        {"criteria": "cpe:2.3:h:f5:big_ip:-:*:*:*:*:*:*:*", "vulnerable": True},
        {"criteria": "not a cpe at all", "vulnerable": True},
        {"criteria": "cpe:2.3:a:f5", "vulnerable": True},
    ]
    messages = []
    refresh.refresh(
        tmp_path, session=feeds_session({2024: [cve]}), log=messages.append
    )
    lines = [message for message in messages if message.startswith("cpe:")]
    assert len(lines) == 1
    assert "2 entries skipped" in lines[0]
    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.count_products(conn) == 1
    finally:
        conn.close()


def test_without_products_counts_the_cves_a_lookup_cannot_find(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=feeds_session({
        2024: [
            product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3"),
            bare_cve("CVE-2024-0002"),
        ],
    }))
    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.get_meta(conn)["without_products"] == "2"  # one of them only on CISA's list
        assert store.count_without_products(conn) == 2
    finally:
        conn.close()


def test_products_search_keeps_a_colon_in_a_name(tmp_path, monkeypatch):
    # 17b: the vendor and the product are kept apart, so a colon inside a
    # name (an escaped one in the CPE) is shown the right way round
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    cve = {
        "id": "CVE-2024-0001",
        "vulnStatus": "Analyzed",
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [{
            "criteria": r"cpe:2.3:a:archive\:\:tar:project:1.0:*:*:*:*:*:*:*",
            "vulnerable": True}]}]},
    }
    refresh.refresh(tmp_path, session=feeds_session({2024: [cve]}))

    # GET /products is this same store.search_products wrapped in a
    # {"products": ...} envelope; checked here at the library level, so this
    # stays a library test.
    conn = store.open_read(current_db(tmp_path))
    try:
        found = store.search_products(conn, "project", limit=20)
    finally:
        conn.close()
    assert found == [{
        "id": "archive::tar:project", "vendor": "archive::tar",
        "product": "project", "cves": 1,
    }]



# ---------------------------------------------------------------- import checks


def test_odd_records_are_skipped_and_counted(tmp_path, monkeypatch):
    # One feed carries a record with a wrong id (skipped whole), one with a
    # score over 10 and one with a wrong date (both nulled, the CVEs stay),
    # and one clean record. The counts land in the summary and the meta
    # table, the way the sources show what they left out.
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    session = feeds_session({
        2024: [
            {"id": "not-a-cve", "vulnStatus": "Analyzed"},
            {
                "id": "CVE-2024-00010",
                "vulnStatus": "Analyzed",
                "metrics": {"cvssMetricV31": [{
                    "source": "nvd@nist.gov", "type": "Primary",
                    "cvssData": {"version": "3.1", "baseScore": 11.0},
                }]},
            },
            {
                "id": "CVE-2024-00011",
                "vulnStatus": "Analyzed",
                "published": "yesterday",
                "lastModified": "2024-01-02T00:00:00Z",
            },
            product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3"),
        ],
    })
    summary = refresh.refresh(tmp_path, session=session)

    assert summary["cve_count"] == 4  # the three kept CVEs and CISA's
    assert summary["nvd_skipped"] == {"ids": 1, "values": 2}

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert json.loads(meta["nvd_skipped"]) == {"ids": 1, "values": 2}
        # the wrong id is gone; the other CVEs stay with their wrong values
        # nulled and the rest of the record intact
        assert store.fetch_cve(conn, "not-a-cve") is None
        row = store.fetch_cve(conn, "CVE-2024-00010")
        assert row is not None
        cvss_data = json.loads(row["metrics"])["cvssMetricV31"][0]["cvssData"]
        assert "baseScore" not in cvss_data
        assert cvss_data["version"] == "3.1"
        row = store.fetch_cve(conn, "CVE-2024-00011")
        assert row is not None
        assert row["published"] is None
        assert row["modified"] == "2024-01-02T00:00:00Z"
        assert store.fetch_cve(conn, "CVE-2024-0001") is not None
    finally:
        conn.close()


def test_a_clean_build_counts_nothing(tmp_path, monkeypatch):
    # no odd record: the counts are zero, the way a clean update says so
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    session = feeds_session({2024: [product_cve("CVE-2024-0001", "f5", "nginx", "1.25.3")]})
    summary = refresh.refresh(tmp_path, session=session)
    assert summary["nvd_skipped"] == {"ids": 0, "values": 0}
    conn = store.open_read(current_db(tmp_path))
    try:
        assert json.loads(store.get_meta(conn)["nvd_skipped"]) == {
            "ids": 0, "values": 0,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------- download checks


def test_a_damaged_kev_download_keeps_the_cached_file(tmp_path, monkeypatch):
    # KEV, EPSS and the NVD feeds check their download before it
    # replaces the cached file. A damaged KEV (an error page served with
    # 200) fails the refresh, and the cache keeps its old good file.
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())  # a good build first

    cache = tmp_path / "cache"
    kev_files = list(cache.glob("known_exploited_vulnerabilities.json"))
    assert len(kev_files) == 1
    good_kev = kev_files[0].read_bytes()

    session = feeds.build()
    session.routes[sources.KEV_URL] = b"<html>error page</html>"
    with pytest.raises(sources.SourceError):
        refresh.refresh(tmp_path, session=session)
    # the damaged download replaced nothing
    assert kev_files[0].read_bytes() == good_kev
    # the good build still serves
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    assert (tmp_path / name).is_file()


def test_a_damaged_epss_download_keeps_the_cached_file(tmp_path, monkeypatch):
    # the same for EPSS: a gz that is not one fails the check
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh.refresh(tmp_path, session=feeds.build())

    cache = tmp_path / "cache"
    epss_files = list(cache.glob("epss_scores-current.csv.gz"))
    assert len(epss_files) == 1
    good_epss = epss_files[0].read_bytes()

    session = feeds.build()
    session.routes[sources.EPSS_URL] = b"<html>error page</html>"
    with pytest.raises(sources.SourceError):
        refresh.refresh(tmp_path, session=session)
    assert epss_files[0].read_bytes() == good_epss


def test_the_skipped_counts_add_up_over_the_feed_years():
    """A fast build imports only the years that changed; what the other
    years left out still counts."""
    meta = {
        "nvd_skipped_2010": '{"ids":1,"values":2}',
        "nvd_skipped_2026": '{"ids":0,"values":3}',
        "nvd_skipped": '{"ids":9,"values":9}',
        "nvd_sha_2010": "abc",
    }
    assert refresh._nvd_skipped_total(meta) == {"ids": 1, "values": 5}


def test_nvd_cisa_fields_join_the_kev(tmp_path, monkeypatch):
    """A CVE NVD's record marks as exploited (its CISA fields) that CISA's
    own file does not list is added to the KEV table, from NVD's fields and
    with no word on ransomware. CISA's file wins where both have the CVE.
    The refresh logs how many came this way and the KEV number counts them."""
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)

    # NVD marks it exploited, CISA's file does not list it
    nvd_only = simple_cve("CVE-2024-07777", 2024)
    nvd_only["cisaExploitAdd"] = "2024-03-01"
    nvd_only["cisaActionDue"] = "2024-03-21"
    nvd_only["cisaVulnerabilityName"] = "NVD marked exploited"
    # NVD marks it exploited and CISA's file lists it too: CISA wins
    both = simple_cve("CVE-2024-08888", 2024)
    both["cisaExploitAdd"] = "2024-04-01"
    both["cisaActionDue"] = "2024-04-21"
    both["cisaVulnerabilityName"] = "an NVD name for a CISA CVE"
    # a plain CVE, no CISA fields at all
    plain = simple_cve("CVE-2024-09999", 2024)

    session = feeds_session({2024: [nvd_only, both, plain]})
    # CISA's file lists CVE-2024-08888 only, so CVE-2024-07777 comes from NVD
    session.routes[sources.KEV_URL] = json.dumps({
        "catalogVersion": "2026.12.18",
        "vulnerabilities": [
            {"cveID": "CVE-2024-08888", "vulnerabilityName": "CISA name",
             "dateAdded": "2024-05-01", "dueDate": "2024-05-21",
             "knownRansomwareCampaignUse": "Known"},
        ],
    }).encode()

    logs = []
    summary = refresh.refresh(tmp_path, session=session, log=logs.append)

    conn = store.open_read(current_db(tmp_path))
    try:
        kev_rows = {
            row[0]: row for row in conn.execute(
                "SELECT id, added, due, ransomware, name FROM kev"
            )
        }
    finally:
        conn.close()

    # the NVD-only CVE is in, from NVD's fields, no word on ransomware
    assert "CVE-2024-07777" in kev_rows
    added, due, ransomware, name = kev_rows["CVE-2024-07777"][1:]
    assert (added, due, ransomware, name) == (
        "2024-03-01", "2024-03-21", 0, "NVD marked exploited",
    )
    # CISA's file wins for the CVE both have: its dates and name, not NVD's
    assert kev_rows["CVE-2024-08888"][1] == "2024-05-01"
    assert kev_rows["CVE-2024-08888"][4] == "CISA name"
    # one CVE came from NVD, and the refresh says so
    assert summary["kev_from_nvd"] == 1
    assert summary["kev"] == 2
    assert any("not in CISA's file" in line for line in logs)

    # and the KEV number of /meta counts them
    from cveque_lib import Library
    from cveque_lib.config import Settings
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    assert lib.meta()["kev_count"] == 2


CISA_ONLY = {
    "cveID": "CVE-2024-0500", "vendorProject": "CAREL", "product": "boss",
    "vulnerabilityName": "CAREL boss weak credentials",
    "shortDescription": "CISA's own words.",
    "dateAdded": "2024-12-29", "dueDate": "2025-01-01",
    "knownRansomwareCampaignUse": "Unknown",
}


def cisa_only_session(feed, *kev):
    session = feeds_session({2024: [simple_cve(c, 2024) for c in feed]})
    session.routes[sources.KEV_URL] = json.dumps({
        "catalogVersion": "2024.12.29", "vulnerabilities": [
            {"cveID": "CVE-2024-0001", "dateAdded": "2024-12-01"}, *kev,
        ],
    }).encode()
    return session


def test_a_cve_cisa_lists_before_nvd_has_a_row_until_nvd_publishes_it(
    tmp_path, monkeypatch
):
    from cveque_lib import Library
    from cveque_lib.config import Settings

    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))

    # twice: the second, fast build must not add it again or lose it
    for _ in range(2):
        logs = []
        summary = refresh.refresh(
            tmp_path, session=cisa_only_session(["CVE-2024-0001"], CISA_ONLY),
            log=logs.append,
        )
        assert summary["cve_count"] == 2
        assert "kev: 1 CVEs not in NVD's files yet" in logs
        row = lib.score(cves=["CVE-2024-0500"])["results"][0]
        assert (row["priority"], row["status"]) == ("P1+", "awaiting analysis")
        assert (row["vendor"], row["product"]) == ("CAREL", "boss")
        assert row["cvss"] is None and row["published"] is None
        assert lib.cve("CVE-2024-0500")["description"] == "CISA's own words."
        first = {e["cve"]: e for e in lib.overview("week")["first"]}
        assert first["CVE-2024-0500"]["priority"] == "P1+"
        assert first["CVE-2024-0500"]["description"] == "CISA's own words."
    assert summary["fast"] is True

    # NVD publishes it: its record takes the place of CISA's words
    summary = refresh.refresh(tmp_path, session=cisa_only_session(
        ["CVE-2024-0001", "CVE-2024-0500"], CISA_ONLY
    ))
    assert summary["cve_count"] == 2
    row = lib.score(cves=["CVE-2024-0500"])["results"][0]
    assert (row["priority"], row["status"]) == ("P1+", "ok")
    assert row["published"] is not None
    assert lib.cve("CVE-2024-0500")["description"] != "CISA's own words."


def test_a_cve_cisa_takes_back_loses_its_row(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    for kev, count in (([CISA_ONLY], 2), ([], 1)):
        session = cisa_only_session(["CVE-2024-0001"], *kev)
        monkeypatch.setattr(refresh, "MIN_CVE_FRACTION", 0)
        monkeypatch.setattr(refresh, "MIN_SOURCE_FRACTION", 0)
        assert refresh.refresh(tmp_path, session=session)["cve_count"] == count


def test_a_partial_build_gets_no_rows_from_cisa(tmp_path):
    session = cisa_only_session(["CVE-2024-0001"], CISA_ONLY)
    assert refresh.refresh(
        tmp_path, years=[2024], session=session
    )["cve_count"] == 1
