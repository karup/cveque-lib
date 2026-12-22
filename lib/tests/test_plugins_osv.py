"""Tests for the shipped osv plugin (task 25): the small zips are made in
the test, one with a MAL- entry, one withdrawn, one over the size limit,
one broken; the ETag and the last-good-file rules go through fake
sessions. No network.
"""

import json

import pytest
from .support import (
    EtagResponse,
    EtagSession,
    FakeFeeds,
    FakeSession,
    empty_zip,
    osv_zip,
)

from cveque_lib import refresh, store
from cveque_lib.plugins import loader
from cveque_lib.plugins import osv


# ---------------------------------------------------------------- helpers


def entry_url(ecosystem):
    return osv.URL.format(ecosystem=ecosystem)


def osv_session(**overrides):
    """A FakeSession routing all eight ecosystem URLs to empty zips;
    overrides replace one ecosystem's bytes (or exception)."""
    routes = {entry_url(eco): empty_zip() for eco in osv.ECOSYSTEMS}
    for ecosystem, value in overrides.items():
        routes[entry_url(ecosystem)] = value
    return FakeSession(routes)


def osv_entry(id="GHSA-xxxx", aliases=None, affected=None, withdrawn=None):
    data = {"id": id}
    if aliases is not None:
        data["aliases"] = aliases
    if affected is not None:
        data["affected"] = affected
    if withdrawn is not None:
        data["withdrawn"] = withdrawn
    return json.dumps(data)


def pkg(name, ecosystem):
    return {"package": {"name": name, "ecosystem": ecosystem}}


def build_conn(tmp_path):
    import sqlite3

    conn = sqlite3.connect(tmp_path / "build.db")
    conn.row_factory = sqlite3.Row
    store.init_schema(conn)
    return conn


def run_phase(conn, tmp_path, *, session, prev_path=None,
              built_at="2026-12-22T00:00:00Z"):
    from cveque_lib.plugins import runner

    return runner.run_plugin_phase(
        conn,
        data_dir=tmp_path,
        cache_dir=tmp_path / "cache",
        prev_path=prev_path,
        years_built=[],
        session=session,
        log=lambda message: None,
        built_at=built_at,
    )


@pytest.fixture
def plugins_env(monkeypatch):
    monkeypatch.setenv("THREAT_PLUGINS", "osv")


# ---------------------------------------------------------------- the records


def test_osv_stores_package_records(tmp_path, plugins_env):
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("left-pad", "npm"),
                                pkg("requests", "PyPI")]),
        )),
        "PyPI": osv_zip((
            "PYSEC-1.json",
            # the id itself is a CVE, and one entry names two CVEs
            osv_entry("CVE-2024-0002",
                      aliases=["CVE-2024-0003"],
                      affected=[pkg("django", "PyPI")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 3}
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "ok"
        assert row["cves"] == 3
        manifest = json.loads(row["manifest"])
        assert manifest["records"] == [
            {"id": "packages", "label": "Package names"}
        ]
        found = store.records(conn, "packages", [
            "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003",
        ])
        assert sorted(found["CVE-2024-0001"]) == [
            ("PyPI", "requests"), ("npm", "left-pad"),
        ]  # the package's own ecosystem, one entry names several
        assert found["CVE-2024-0002"] == [("PyPI", "django")]
        assert found["CVE-2024-0003"] == [("PyPI", "django")]
    finally:
        conn.close()


def test_osv_records_accumulate_across_ecosystem_zips(tmp_path, plugins_env):
    # the same CVE in two ecosystem dumps: both packages are kept
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0008"],
                      affected=[pkg("pkg-a", "npm")]),
        )),
        "PyPI": osv_zip((
            "GHSA-1.json",  # the same advisory in both dumps
            osv_entry("GHSA-1", aliases=["CVE-2024-0008"],
                      affected=[pkg("pkg-b", "PyPI")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 1}
        found = store.records(conn, "packages", ["CVE-2024-0008"])
        assert sorted(found["CVE-2024-0008"]) == [
            ("PyPI", "pkg-b"), ("npm", "pkg-a"),
        ]
    finally:
        conn.close()


def test_osv_skips_mal_entries_by_name_and_id(tmp_path, plugins_env):
    session = osv_session(**{
        "npm": osv_zip(
            # skipped by the entry name ...
            ("MAL-2024-0001.json",
             osv_entry("MAL-2024-0001", affected=[pkg("evil", "npm")])),
            # ... and by the id inside a normally named file
            ("GHSA-2.json",
             osv_entry("MAL-2024-0002", aliases=["CVE-2024-0006"],
                       affected=[pkg("evil", "npm")])),
            ("GHSA-3.json",
             osv_entry("GHSA-3", aliases=["CVE-2024-0005"],
                       affected=[pkg("ok", "npm")])),
        ),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 1}  # only the one with a real CVE
        assert store.records(
            conn, "packages", ["CVE-2024-0005", "CVE-2024-0006"]
        ) == {"CVE-2024-0005": [("npm", "ok")]}
    finally:
        conn.close()


def test_osv_skips_withdrawn_entries(tmp_path, plugins_env):
    session = osv_session(**{
        "npm": osv_zip(
            ("GHSA-1.json",
             osv_entry("GHSA-1", aliases=["CVE-2024-0007"],
                       withdrawn="2024-06-01T00:00:00Z",
                       affected=[pkg("gone", "npm")])),
            ("GHSA-2.json",
             osv_entry("GHSA-2", aliases=["CVE-2024-0008"],
                       affected=[pkg("here", "npm")])),
        ),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 1}
        assert store.records(
            conn, "packages", ["CVE-2024-0007", "CVE-2024-0008"]
        ) == {"CVE-2024-0008": [("npm", "here")]}
    finally:
        conn.close()


def test_osv_entries_without_a_cve_are_skipped_quietly(tmp_path, plugins_env):
    # a GHSA without any CVE- alias: no CVE to store it under
    session = osv_session(**{
        "npm": osv_zip(
            ("GHSA-1.json",
             osv_entry("GHSA-1", affected=[pkg("orphan", "npm")])),
            ("GHSA-2.json",
             osv_entry("GHSA-2", aliases=["GHSA-aaaa-bbbb"],
                       affected=[pkg("also-orphan", "npm")])),
        ),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 0}
        assert store.get_source_row(conn, "osv")["status"] == "ok"
    finally:
        conn.close()


def test_osv_replaces_its_old_records(tmp_path, plugins_env):
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("old", "npm")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, session=session)
        # the dump changed; a full refresh (the young data does not skip
        # the plugin) reads the new zip
        session2 = osv_session(**{
            "npm": osv_zip((
                "GHSA-1.json",
                osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                          affected=[pkg("new", "npm")]),
            )),
        })
        counts = run_phase(conn, tmp_path, session=session2,
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-23T00:00:00Z")
        assert counts == {"osv": 1}
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "new")]}
    finally:
        conn.close()


# ---------------------------------------------------------------- the limits


def test_osv_one_entry_over_the_size_limit_stops(tmp_path, plugins_env,
                                                 monkeypatch):
    monkeypatch.setattr(osv, "ENTRY_MAX_BYTES", 10)
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("big", "npm")]),  # over 10 bytes
        )),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 0}
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "no_data"
        assert "entry over 10 bytes" in (row["error"] or "")
    finally:
        conn.close()


def test_osv_more_than_the_entry_limit_stops(tmp_path, plugins_env,
                                             monkeypatch):
    monkeypatch.setattr(osv, "ENTRY_MAX_COUNT", 2)
    session = osv_session(**{
        "npm": osv_zip(
            ("GHSA-1.json", osv_entry("GHSA-1")),
            ("GHSA-2.json", osv_entry("GHSA-2")),
            ("GHSA-3.json", osv_entry("GHSA-3")),
        ),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 0}
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "no_data"
        assert "more than 2 entries" in (row["error"] or "")
    finally:
        conn.close()


def test_osv_broken_zip_keeps_the_old_records(tmp_path, plugins_env):
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("ok", "npm")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, session=session)
        assert store.get_source_row(conn, "osv")["status"] == "ok"
        # a broken zip on a full refresh (the young data does not skip the
        # plugin): the plugin fails, the old records stay
        broken = osv_session(**{"npm": b"this is not a zip"})
        counts = run_phase(conn, tmp_path, session=broken,
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-23T00:00:00Z")
        assert counts == {"osv": 1}  # the kept count
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "stale"
        assert row["error"]  # short safe text
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "ok")]}
    finally:
        conn.close()


def test_osv_damaged_download_keeps_the_cached_file_and_the_etag(
        tmp_path, plugins_env):
    # Task 36: the zip check runs during the download, before the file
    # replaces the good one and before the ETag is stored. A damaged dump
    # (an error page served with 200) fails the check: the good file and
    # the old ETag stay, the plugin fails and its status says so, and the
    # refresh after it re-sends the old ETag and serves the good file.
    good = osv_zip((
        "GHSA-1.json",
        osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                  affected=[pkg("ok", "npm")]),
    ))

    def first_session():
        routes = {}
        for eco in osv.ECOSYSTEMS:
            body = good if eco == "npm" else empty_zip()
            routes[entry_url(eco)] = [EtagResponse(body, etag=f"{eco}-v1")]
        return EtagSession(routes)

    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, session=first_session())
        folder = tmp_path / "cache" / "plugins" / "osv"
        assert (folder / "npm-all.zip").read_bytes() == good
        assert (folder / "npm-all.zip.etag").read_text() == "npm-v1"

        # a damaged npm dump with a new ETag on the next full refresh
        routes = {}
        for eco in osv.ECOSYSTEMS:
            if eco == "npm":
                routes[entry_url(eco)] = [
                    EtagResponse(b"<html>gateway error</html>", etag="npm-v2")
                ]
            else:
                routes[entry_url(eco)] = [
                    EtagResponse(empty_zip(), etag=f"{eco}-v1")
                ]
        counts = run_phase(conn, tmp_path, session=EtagSession(routes),
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-23T00:00:00Z")
        assert counts == {"osv": 1}  # the kept count
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "stale"
        assert row["error"]
        # the good file and the old ETag are untouched: the damaged
        # download replaced nothing
        assert (folder / "npm-all.zip").read_bytes() == good
        assert (folder / "npm-all.zip.etag").read_text() == "npm-v1"
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "ok")]}

        # the refresh after the damaged one: every ETag goes out, the
        # server answers 304, the good file serves and the plugin is ok
        routes = {
            entry_url(eco): [EtagResponse(status_code=304)]
            for eco in osv.ECOSYSTEMS
        }
        counts = run_phase(conn, tmp_path, session=EtagSession(routes),
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-24T00:00:00Z")
        assert counts == {"osv": 1}
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "ok"
        assert (folder / "npm-all.zip").read_bytes() == good
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "ok")]}
    finally:
        conn.close()


# ---------------------------------------------------------------- ETag and the last good file


def etag_osv_session(zips):
    """EtagSession over all eight ecosystems: the first call per URL
    answers with the zip and an ETag, every later call with a 304."""
    routes = {}
    for eco in osv.ECOSYSTEMS:
        body = zips.get(eco, empty_zip())
        routes[entry_url(eco)] = [
            EtagResponse(body, etag=f"{eco}-v1"),
            EtagResponse(status_code=304),
        ]
    return EtagSession(routes)


def test_osv_etag_per_ecosystem(tmp_path, plugins_env):
    session = etag_osv_session({
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("left-pad", "npm")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, session=session)
        assert store.get_source_row(conn, "osv")["status"] == "ok"
        # every ecosystem stored its ETag
        folder = tmp_path / "cache" / "plugins" / "osv"
        for eco in osv.ECOSYSTEMS:
            assert (folder / f"{eco}-all.zip.etag").is_file()

        # a full refresh (the young data does not skip it): every download
        # sends If-None-Match, the 304s keep the cached files
        session.calls.clear()
        counts = run_phase(conn, tmp_path, session=session,
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-22T01:00:00Z")
        assert counts == {"osv": 1}
        assert len(session.calls) == 8
        for call in session.calls:
            etag = call.get("If-None-Match")
            assert etag and etag.endswith("-v1")
        assert store.get_source_row(conn, "osv")["status"] == "ok"
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "left-pad")]}
    finally:
        conn.close()


def test_osv_one_failed_ecosystem_keeps_its_last_good_file(tmp_path,
                                                           plugins_env):
    first = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("old-npm", "npm")]),
        )),
        "PyPI": osv_zip((
            "GHSA-2.json",
            osv_entry("GHSA-2", aliases=["CVE-2024-0002"],
                      affected=[pkg("old-pypi", "PyPI")]),
        )),
    })
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, session=first)
        # npm fails (no ETag change possible: the download itself fails);
        # its last good file is used, PyPI has new data
        second = osv_session(**{
            "npm": ConnectionError("npm dump unreachable"),
            "PyPI": osv_zip((
                "GHSA-3.json",
                osv_entry("GHSA-3", aliases=["CVE-2024-0003"],
                          affected=[pkg("new-pypi", "PyPI")]),
            )),
        })
        counts = run_phase(conn, tmp_path, session=second,
                           prev_path=tmp_path / "not-here.db",
                           built_at="2026-12-22T01:00:00Z")
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "ok"  # the ecosystem kept its file
        assert counts == {"osv": 2}
        found = store.records(conn, "packages", [
            "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003",
        ])
        assert found["CVE-2024-0001"] == [("npm", "old-npm")]  # kept
        assert found["CVE-2024-0003"] == [("PyPI", "new-pypi")]  # new
        assert "CVE-2024-0002" not in found  # PyPI replaced its records
    finally:
        conn.close()


def test_osv_failed_ecosystem_without_a_file_fails_the_plugin(tmp_path,
                                                              plugins_env):
    # npm yields records, then PyPI fails and has no cached file: the
    # plugin fails and the savepoint rolls the yielded records back
    session = osv_session(**{
        "npm": osv_zip((
            "GHSA-1.json",
            osv_entry("GHSA-1", aliases=["CVE-2024-0001"],
                      affected=[pkg("ok", "npm")]),
        )),
        "PyPI": ConnectionError("pypi dump unreachable"),
    })
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path, session=session)
        assert counts == {"osv": 0}
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "no_data"
        assert row["error"]
        assert store.records(conn, "packages", ["CVE-2024-0001"]) == {}
    finally:
        conn.close()


# ---------------------------------------------------------------- the default plugins


def test_osv_in_a_real_refresh_with_the_default_plugins(tmp_path, monkeypatch):
    # THREAT_PLUGINS unset: the default "nvd_extra,osv" runs; the osv
    # zips are small fakes, nvd_extra reads the feeds
    monkeypatch.delenv("THREAT_PLUGINS", raising=False)
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    session = feeds.build()
    for eco in osv.ECOSYSTEMS:
        session.routes[entry_url(eco)] = empty_zip()
    session.routes[entry_url("npm")] = osv_zip((
        "GHSA-9.json",
        osv_entry("GHSA-9", aliases=["CVE-2024-0001"],
                  affected=[pkg("left-pad", "npm")]),
    ))
    summary = refresh.refresh(tmp_path, session=session)

    assert set(summary["plugin_cves"]) == {"nvd_extra", "osv"}
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    conn = store.open_read(tmp_path / name)
    try:
        row = store.get_source_row(conn, "osv")
        assert row["status"] == "ok"
        assert row["cves"] == 1
        assert store.records(
            conn, "packages", ["CVE-2024-0001"]
        ) == {"CVE-2024-0001": [("npm", "left-pad")]}
        # the other shipped plugin ran too, and the facts answer from it
        assert store.get_source_row(conn, "nvd_extra")["status"] == "ok"
    finally:
        conn.close()


def test_osv_is_named_in_the_defaults():
    assert "osv" in loader.SHIPPED
    assert "osv" in loader.DEFAULT_PLUGINS
    assert "osv" in loader.parse_specs(None)
