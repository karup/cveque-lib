"""Tests for refresh.py: full build, fast path, failure safety, locking.

All downloads go through FakeSession; no network.
"""

import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import (
    FakeFeeds,
    FakeResponse,
    FakeSession,
    cve_payload,
    make_gz,
    simple_cve,
)

from cve_prioritizer_serve import refresh, sources, store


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

    assert summary["cve_count"] == 3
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
        assert meta["cve_count"] == "3"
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

    assert summary["cve_count"] == 0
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
        assert summary["cve_count"] == 1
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


def test_cli_years_parsing(tmp_path, monkeypatch):
    # --years with a bad value exits non-zero via parser.error (SystemExit 2)
    with pytest.raises(SystemExit):
        refresh.main(["--years", "abc", "--data-dir", str(tmp_path)])
