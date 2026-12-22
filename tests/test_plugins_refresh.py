"""Tests for the plugin phase inside refresh.py: savepoints, stale keeping,
years, CSV sources, cleanup. All downloads go through FakeSession.
"""

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from conftest import FakeFeeds, cve_payload, make_gz, simple_cve

from cve_prioritizer_serve import refresh, sources, store
from cve_prioritizer_serve.plugins import csv_source, runner


def current_db(tmp_path):
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    return tmp_path / name


@pytest.fixture
def mod(tmp_path, monkeypatch):
    """Write a plugin module into tmp_path and make it importable."""
    import importlib
    import sys

    def _make(mod_name, code):
        (tmp_path / f"{mod_name}.py").write_text(code, encoding="utf-8")
        monkeypatch.syspath_prepend(str(tmp_path))
        importlib.invalidate_caches()
        return mod_name

    yield _make
    for name in list(sys.modules):
        if name.startswith("tpmod_"):
            sys.modules.pop(name, None)


# ---------------------------------------------------------------- plugin code


NVD_OK_CODE = """
import cve_prioritizer_serve.plugins as plugins


class NvdTest(plugins.Plugin):
    id = "nvdtest"
    name = "NVD test"
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": len(cve.get("id", ""))}
"""

NVD_FAIL_FIRST_CODE = """
import cve_prioritizer_serve.plugins as plugins


class NvdTest(plugins.Plugin):
    id = "nvdtest"
    name = "NVD test"
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        raise RuntimeError("boom on every row")
"""

NVD_HALF_BAD_CODE = """
import cve_prioritizer_serve.plugins as plugins


class NvdTest(plugins.Plugin):
    id = "nvdtest"
    name = "NVD test"
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        # one good value, three bad ones in the same year
        if cve.get("id", "").endswith("0001"):
            return {"score": 5}
        return {"score": "not-a-number"}
"""

ROWS_OK_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        for i in range(N):
            yield f"CVE-2024-{i:04d}", {"count": i}
"""

ROWS_FAIL_MID_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        for i in range(N):
            if i == FAIL_AT:
                raise RuntimeError("boom in the middle")
            yield f"CVE-2024-{i:04d}", {"count": i}
"""

ROWS_BAD_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        for i in range(GOOD):
            yield f"CVE-2024-{i:04d}", {"count": i}
        for i in range(GOOD, GOOD + BAD):
            yield f"CVE-2024-{i:04d}", {"count": "not-a-number"}
        yield "not-a-cve", {"count": 1}
"""

ROWS_DOWNLOAD_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        path = ctx.download("https://example.com/rows.txt")
        for line in path.read_text(encoding="utf-8").splitlines():
            cve_id, value = line.split(",")
            yield cve_id, {"count": int(value)}
"""

VER1_CODE = """
import cve_prioritizer_serve.plugins as plugins


class VerTest(plugins.Plugin):
    id = "verp"
    name = "Version test"
    version = 1
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": 1}
"""

VER2_CODE = """
import cve_prioritizer_serve.plugins as plugins


class VerTest(plugins.Plugin):
    id = "verp"
    name = "Version test"
    version = 2
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": 2}
"""

KI_CODE = """
import cve_prioritizer_serve.plugins as plugins


class KiTest(plugins.Plugin):
    id = "kip"
    name = "KI test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        raise KeyboardInterrupt()
        yield
"""

ROWS_HUGE_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        yield "CVE-2024-0001", {"count": 10**400}
        yield "CVE-2024-0002", {"count": 5}
"""

NVD_V2_CODE = """
import cve_prioritizer_serve.plugins as plugins


class NvdTest(plugins.Plugin):
    id = "nvdtest"
    name = "NVD test"
    version = 2
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": len(cve.get("id", ""))}
"""

PKG_PLUGIN_CODE = """
import cve_prioritizer_serve.plugins as plugins


class PlugX(plugins.Plugin):
    id = "pkgx"
    name = "Package plugin"
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": 7}
"""

ROWS_TWO_METRICS_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),
               plugins.Metric("extra", "Extra", "number"),)

    def rows(self, ctx):
        for i in range(3):
            yield f"CVE-2024-{i:04d}", {"count": i, "extra": i * 10}
"""

ROWS_ONE_METRIC_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        for i in range(3):
            yield f"CVE-2024-{i:04d}", {"count": i}
"""


def rows_code(n, fail_at=None, good=None, bad=None):
    if good is not None:
        return ROWS_BAD_CODE.replace("GOOD", str(good)).replace("BAD", str(bad))
    code = ROWS_FAIL_MID_CODE if fail_at is not None else ROWS_OK_CODE
    code = code.replace("N", str(n))
    if fail_at is not None:
        code = code.replace("FAIL_AT", str(fail_at))
    return code


def build_feeds(years):
    feeds = FakeFeeds()
    feeds.years = dict(years)
    return feeds


def plugin_values(conn, source_id):
    """{cve: value} for the single-metric test plugins (read-only safe)."""
    nums = metric_nums(conn, source_id)
    cves = [row[0] for row in conn.execute("SELECT DISTINCT cve FROM source_values")]
    found = store.lookup_extra_values(conn, cves, nums.values())
    return {
        cve: next(iter(values.values()), None)
        for cve, values in found.items()
    }


def metric_nums(conn, source_id):
    """{metric id: number} already stored for one source (no writes)."""
    return {
        row[0]: row[1]
        for row in conn.execute(
            "SELECT metric, num FROM source_metrics WHERE source = ?",
            (source_id,),
        )
    }


def source_row(conn, source_id):
    return store.get_source_row(conn, source_id)


def meta_keys(conn, prefix):
    return [
        row[0] for row in conn.execute("SELECT key FROM meta")
        if row[0].startswith(prefix)
    ]


def count_table(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


# ---------------------------------------------------------------- happy paths


def test_nvd_values_plugin_stores_values(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    summary = refresh.refresh(tmp_path, session=feeds.build())

    assert summary["plugin_cves"] == {"nvdtest": 2}
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "ok"
        assert row["cves"] == 2
        assert row["error"] is None
        assert row["version"] == 1
        assert row["updated_at"]
        manifest = json.loads(row["manifest"])
        assert manifest["name"] == "NVD test"
        assert manifest["metrics"][0]["id"] == "score"
        # values: the CVE id length
        assert plugin_values(conn, "nvdtest") == {
            "CVE-2024-0001": 13, "CVE-2024-0002": 13,
        }
        # the processed-year hash is kept
        meta = store.get_meta(conn)
        assert meta["plugin_nvdtest_sha_2024"] == meta["nvd_sha_2024"]
    finally:
        conn.close()


def test_rows_plugin_stores_values_and_downloads(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_dl", ROWS_DOWNLOAD_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_dl:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    session = feeds.build()
    session.routes["https://example.com/rows.txt"] = (
        b"CVE-2024-0001,5\nCVE-2024-0002,7\n"
    )
    refresh.refresh(tmp_path, session=session)

    # the download landed in the plugin's own cache folder
    assert (tmp_path / "cache" / "plugins" / "rowp" / "rows.txt").is_file()
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "ok"
        assert row["cves"] == 2  # a value outside the NVD snapshot still counts
        assert plugin_values(conn, "rowp") == {
            "CVE-2024-0001": 5, "CVE-2024-0002": 7,
        }
    finally:
        conn.close()


def test_new_plugin_fills_all_years_without_reimport(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"],
                         2025: ["CVE-2025-0001", "CVE-2025-0002"]})
    monkeypatch.setenv("THREAT_PLUGINS", "")
    refresh.refresh(tmp_path, session=feeds.build())

    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    session2 = feeds.build()
    summary2 = refresh.refresh(tmp_path, session=session2)

    assert summary2["fast"] is True
    assert summary2["cves_imported"] == 0  # NVD was not imported again
    assert session2.url_calls(".json.gz") == []  # caches were enough
    conn = store.open_read(current_db(tmp_path))
    try:
        assert plugin_values(conn, "nvdtest") == {
            "CVE-2024-0001": 13,
            "CVE-2025-0001": 13,
            "CVE-2025-0002": 13,
        }
        meta = store.get_meta(conn)
        assert meta["plugin_nvdtest_sha_2024"] == meta["nvd_sha_2024"]
        assert meta["plugin_nvdtest_sha_2025"] == meta["nvd_sha_2025"]
    finally:
        conn.close()


def test_unchanged_years_are_not_read(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    calls = []
    real_ensure = sources.ensure_nvd_feed_gz

    def counting_ensure(year, meta_sha, cache_dir, **kwargs):
        calls.append(year)
        return real_ensure(year, meta_sha, cache_dir, **kwargs)

    monkeypatch.setattr(sources, "ensure_nvd_feed_gz", counting_ensure)
    summary = refresh.refresh(tmp_path, session=feeds.build())

    assert summary["fast"] is True
    assert calls == []  # the year is unchanged: the file was not read
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "nvdtest")["status"] == "ok"
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


def test_corrupt_cache_is_downloaded_again(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    monkeypatch.setenv("THREAT_PLUGINS", "")
    refresh.refresh(tmp_path, session=feeds.build())

    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(b"corrupted")

    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    session2 = feeds.build()
    refresh.refresh(tmp_path, session=session2)

    assert len(session2.url_calls("nvdcve-2.0-2024.json.gz")) == 1
    conn = store.open_read(current_db(tmp_path))
    try:
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


def test_version_change_reprocesses_all_years(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001"]})
    mod("tpmod_ver1", VER1_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_ver1:VerTest")
    refresh.refresh(tmp_path, session=feeds.build())

    # feeds unchanged; only the plugin version rose
    mod("tpmod_ver2", VER2_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_ver2:VerTest")
    summary = refresh.refresh(tmp_path, session=feeds.build())

    assert summary["fast"] is True
    conn = store.open_read(current_db(tmp_path))
    try:
        assert plugin_values(conn, "verp") == {
            "CVE-2024-0001": 2, "CVE-2025-0001": 2,
        }
        assert source_row(conn, "verp")["version"] == 2
    finally:
        conn.close()


def test_real_nvd_extra_plugin_end_to_end(tmp_path, monkeypatch):
    # the shipped plugin over a feed with an SSVC assessment (inside
    # metrics), reference tags and a weakness: every metric stored
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    session = feeds.build()
    cve = simple_cve("CVE-2024-0001", 2024)
    # the real feeds carry the vector components inside cvssData
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["attackVector"] = "NETWORK"
    cve["metrics"]["ssvcV203"] = [{
        "source": "134c8d8f-0000-0000-0000-000000000000",
        "ssvcData": {
            "timestamp": "2025-01-01T00:00:00Z",
            "options": [{"exploitation": "active"}, {"automatable": "yes"}],
        },
    }]
    cve["references"] = [{"tags": ["Exploit"], "url": "https://example.com/e"}]
    cve["weaknesses"] = [{
        "type": "Primary",
        "description": [{"lang": "en", "value": "SQL injection (CWE-89)"}],
    }]
    payload = cve_payload(cve)
    digest = hashlib.sha256(payload).hexdigest()
    session.routes[sources.NVD_META_URL.format(year=2024)] = (
        f"sha256:{digest}\n".encode()
    )
    session.routes[sources.NVD_FEED_URL.format(year=2024)] = make_gz(payload)

    monkeypatch.setenv("THREAT_PLUGINS", "nvd_extra")
    refresh.refresh(tmp_path, session=session)

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvd_extra")
        assert row["status"] == "ok"
        assert row["cves"] == 1
        manifest = json.loads(row["manifest"])
        assert manifest["name"] == "CISA assessment and links"

        nums = metric_nums(conn, "nvd_extra")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        stored = found["CVE-2024-0001"]
        values = {
            metric_id: stored[num]
            for metric_id, num in nums.items()
            if num in stored
        }
        assert values["exploitation"] == "active"
        assert values["automatable"] == 1  # the flag stored as 0/1
        assert values["exploit_link"] == 1
        assert values["network"] == 1  # simple_cve's vector is AV:N
        assert values["weakness"] == "CWE-89"
        # no assessment for these, so nothing stored
        assert "impact" not in values
        assert "patch_link" not in values
    finally:
        conn.close()


def test_feed_without_hash_still_works(tmp_path, monkeypatch, mod):
    # a .meta file without a sha256 line: the import keeps the cached file
    # as it is, and the plugin works out the year the same way
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    session = feeds.build()
    session.routes[sources.NVD_META_URL.format(year=2024)] = b"sha256:\n"
    refresh.refresh(tmp_path, session=session)

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert meta["nvd_sha_2024"] == ""
        assert meta["plugin_nvdtest_sha_2024"] == ""
        assert source_row(conn, "nvdtest")["status"] == "ok"
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()

    # next refresh: a hash-less feed always needs work, so the year is
    # worked out again; the file is unchanged, so the values stay the same
    session2 = feeds.build()
    session2.routes[sources.NVD_META_URL.format(year=2024)] = b"sha256:\n"
    refresh.refresh(tmp_path, session=session2)
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "nvdtest")["status"] == "ok"
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


def test_hashless_feed_reruns_when_the_cache_is_replaced(tmp_path, monkeypatch, mod):
    # a feed without a hash: the cached file can change without a trace,
    # so the plugin works the year out again on every refresh and its
    # values follow the replaced file
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    session = feeds.build()
    session.routes[sources.NVD_META_URL.format(year=2024)] = b"sha256:\n"
    refresh.refresh(tmp_path, session=session)

    conn = store.open_read(current_db(tmp_path))
    try:
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()

    # the cached feed file is replaced with different content
    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(make_gz(cve_payload(simple_cve("CVE-2024-0002", 2024))))

    session2 = feeds.build()
    session2.routes[sources.NVD_META_URL.format(year=2024)] = b"sha256:\n"
    refresh.refresh(tmp_path, session=session2)

    conn = store.open_read(current_db(tmp_path))
    try:
        # the plugin worked out the replaced file: the new CVE has its value
        values = plugin_values(conn, "nvdtest")
        assert values.get("CVE-2024-0002") == 13
        assert source_row(conn, "nvdtest")["status"] == "ok"
    finally:
        conn.close()


def test_years_build_processes_only_those_years(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"], 2025: ["CVE-2025-0001"]})
    refresh.refresh(tmp_path, years=[2024], session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert "plugin_nvdtest_sha_2024" in meta
        assert "plugin_nvdtest_sha_2025" not in meta
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


def test_two_nvd_plugins_share_one_pass_per_year(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    code_b = NVD_OK_CODE.replace('"nvdtest"', '"nvdtestb"').replace(
        "NVD test", "NVD test B"
    )
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    mod("tpmod_nvd_ok_b", code_b)
    monkeypatch.setenv(
        "THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest,tpmod_nvd_ok_b:NvdTest"
    )

    # count the passes over the feed files: one per year for the import and
    # one shared pass per year for the plugins, whatever their number
    import ijson

    real_items = ijson.items
    passes = []

    def counting_items(handle, prefix, **kwargs):
        passes.append(prefix)
        return real_items(handle, prefix, **kwargs)

    monkeypatch.setattr(ijson, "items", counting_items)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # 3 years imported + 3 shared plugin passes (not 3 + 3 + 3)
    assert len(passes) == 6
    conn = store.open_read(current_db(tmp_path))
    try:
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
        assert plugin_values(conn, "nvdtestb") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


# ---------------------------------------------------------------- failures


def test_failing_nvd_plugin_keeps_old_values(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())
    db_before = current_db(tmp_path)

    # the feed changed, so the year is worked out again; now the plugin fails
    mod("tpmod_nvd_fail", NVD_FAIL_FIRST_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_fail:NvdTest")
    feeds.years[2024] = ["CVE-2024-0001", "CVE-2024-0002"]
    summary = refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    db_after = current_db(tmp_path)
    assert db_after != db_before
    probe = store.open_read(db_after)
    try:
        assert store.fetch_cve(probe, "CVE-2024-0002") is not None
    finally:
        probe.close()
    conn = store.open_read(db_after)
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "stale"
        assert row["error"]  # short safe text
        assert "CVE-" not in row["error"]
        assert "\\" not in row["error"] and "/" not in row["error"]
        assert row["cves"] == 1  # the old count kept
        # the old values stayed, the new CVE has none
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


def test_failing_rows_plugin_in_the_middle_keeps_old_values(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_a", rows_code(5))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_a:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # same feed; the plugin now fails on its third row
    mod("tpmod_rows_b", rows_code(5, fail_at=2))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_b:RowsTest")
    summary = refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "stale"
        assert row["error"]
        assert plugin_values(conn, "rowp") == {
            f"CVE-2024-{i:04d}": i for i in range(5)
        }
    finally:
        conn.close()


def test_import_failure_does_not_stop_the_refresh(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_never_written:Missing")
    lines = []
    summary = refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    assert summary["cve_count"] == 1
    assert any("tpmod_never_written" in line for line in lines)
    conn = store.open_read(current_db(tmp_path))
    try:
        assert count_table(conn, "sources") == 0  # nothing invented
    finally:
        conn.close()


def test_plain_name_load_failure_keeps_old_data_stale(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_a", rows_code(3))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_a:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # "rowp" is not a shipped name: the load fails, the old data stays stale
    monkeypatch.setenv("THREAT_PLUGINS", "rowp")
    lines = []
    summary = refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    assert summary["cve_count"] == 1
    assert any("rowp" in line for line in lines)
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "stale"
        assert row["error"]
        assert plugin_values(conn, "rowp") == {
            f"CVE-2024-{i:04d}": i for i in range(3)
        }
    finally:
        conn.close()


def test_failing_plugin_without_old_data_is_no_data(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_fail", NVD_FAIL_FIRST_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_fail:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    summary = refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    assert summary["plugin_cves"] == {"nvdtest": 0}
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "no_data"
        assert row["error"]
        assert row["updated_at"] is None
        assert row["cves"] == 0
    finally:
        conn.close()


def test_rows_plugin_under_half_of_old_count_is_refused(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_100", rows_code(100))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_100:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # 40 of 100: under half, refused; the old 100 stay
    mod("tpmod_rows_40", rows_code(40))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_40:RowsTest")
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "stale"
        assert row["cves"] == 100
        values = plugin_values(conn, "rowp")
        assert len(values) == 100
    finally:
        conn.close()

    # 50 of 100: exactly half is not "under half", it goes through
    mod("tpmod_rows_50", rows_code(50))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_50:RowsTest")
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "ok"
        assert row["cves"] == 50
    finally:
        conn.close()


def test_over_half_bad_values_fails_the_plugin(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_good", rows_code(10))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_good:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # 5 good of 11, 10 before: more than half bad. 5 cves is exactly half
    # of the previous 10, so the under-half-of-previous guard does NOT fire;
    # only the half-bad guard can catch this, and the 10 old values stay.
    mod("tpmod_rows_bad", rows_code(0, good=5, bad=6))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_bad:RowsTest")
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "stale"
        assert "more than half" in row["error"]
        values = plugin_values(conn, "rowp")
        assert len(values) == 10
    finally:
        conn.close()


def test_nvd_year_over_half_bad_keeps_old_values(tmp_path, monkeypatch, mod):
    # 1 good and 3 bad values in one year: the year guard fires, nothing is
    # flushed and the old values stay (no other guard can catch this first)
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    # the feed grows; now the plugin gives 1 good and 3 bad values in 2024
    mod("tpmod_nvd_halfbad", NVD_HALF_BAD_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_halfbad:NvdTest")
    feeds.years[2024] = ["CVE-2024-0001", "CVE-2024-0002",
                         "CVE-2024-0003", "CVE-2024-0004"]
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "stale"
        assert "more than half" in row["error"]
        # the old value stayed; nothing new was flushed for the year
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
        # the year's hash was not stored: it is tried again
        meta = store.get_meta(conn)
        assert meta.get("plugin_nvdtest_sha_2024") != meta.get("nvd_sha_2024")
    finally:
        conn.close()


def test_a_few_bad_values_are_skipped_and_counted(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_mixed", rows_code(0, good=9, bad=1))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_mixed:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    lines = []
    summary = refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    assert summary["plugin_cves"] == {"rowp": 9}  # the bad id got no row
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "rowp")["status"] == "ok"
        assert len(plugin_values(conn, "rowp")) == 9
    finally:
        conn.close()
    assert any("rowp" in line and "skipped" in line for line in lines)


def test_keyboard_interrupt_stops_everything(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())
    db_before = current_db(tmp_path)

    mod("tpmod_ki", KI_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_ki:KiTest")
    with pytest.raises(KeyboardInterrupt):
        refresh.refresh(tmp_path, session=feeds.build())

    assert current_db(tmp_path) == db_before  # the old build still serves
    assert sorted(p.name for p in tmp_path.glob("threat-*.db")) == [db_before.name]


def test_refresh_works_on_snapshot_without_plugin_tables(tmp_path, monkeypatch, mod):
    # a hand-built old snapshot: no sources/source_metrics/source_values
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    old_db = tmp_path / "threat-20261222T000000Z.db"
    conn = sqlite3.connect(str(old_db))
    conn.executescript(
        "CREATE TABLE cves (id TEXT PRIMARY KEY, feed_year INTEGER, status TEXT,"
        " published TEXT, modified TEXT, vendor TEXT, product TEXT,"
        " description TEXT, metrics TEXT, kev_added TEXT);"
        "CREATE TABLE epss (id TEXT PRIMARY KEY, score REAL, percentile REAL);"
        "CREATE TABLE kev (id TEXT PRIMARY KEY, added TEXT, due TEXT,"
        " ransomware INTEGER, name TEXT, vendor_project TEXT, product TEXT);"
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
        "INSERT INTO meta VALUES ('built_at', '2026-12-22T00:00:00Z');"
        "INSERT INTO meta VALUES ('schema_version', '2');"
        "INSERT INTO meta VALUES ('partial', 'false');"
    )
    conn.execute(
        "INSERT INTO cves (id, feed_year, status) VALUES ('CVE-2024-0001', 2024, 'ok')"
    )
    conn.commit()
    conn.close()
    (tmp_path / "current.txt").write_text(old_db.name, encoding="utf-8")

    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.plugin_tables_present(conn)
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
    finally:
        conn.close()


# ---------------------------------------------------------------- cleanup


def test_disabled_plugin_leaves_nothing(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    monkeypatch.setenv("THREAT_PLUGINS", "")
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert count_table(conn, "sources") == 0
        assert count_table(conn, "source_metrics") == 0
        assert count_table(conn, "source_values") == 0
        assert meta_keys(conn, "plugin_") == []
    finally:
        conn.close()


# ---------------------------------------------------------------- CSV sources


def write_csv(tmp_path, name, content, bom=False):
    custom = tmp_path / "custom"
    custom.mkdir(exist_ok=True)
    path = custom / name
    path.write_text(content, encoding="utf-8-sig" if bom else "utf-8")
    return path


CSV_BASIC = (
    "cve,Owner,Count:number,Active:flag\n"
    'CVE-2024-0001,"Acme, Corp",3,yes\n'
    "CVE-2024-0002,Globex,,no\n"
)


def test_csv_file_is_a_source(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(tmp_path, "owners.csv", CSV_BASIC, bom=True)
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row is not None
        assert row["status"] == "ok"
        assert row["cves"] == 2
        manifest = json.loads(row["manifest"])
        assert manifest["name"] == "owners"  # the file name without .csv
        metric_ids = [m["id"] for m in manifest["metrics"]]
        assert metric_ids == ["owner", "count", "active"]

        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001", "CVE-2024-0002"],
                                          nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "Acme, Corp"
        assert found["CVE-2024-0001"][nums["count"]] == 3
        assert found["CVE-2024-0001"][nums["active"]] == 1  # flag stored 0/1
        assert found["CVE-2024-0002"][nums["active"]] == 0
        assert nums["count"] not in found["CVE-2024-0002"]  # empty cell
    finally:
        conn.close()


def test_csv_repeated_cve_last_line_wins(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(
        tmp_path,
        "owners.csv",
        "cve,Owner\nCVE-2024-0001,first\nCVE-2024-0001,last\n",
    )
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "last"
    finally:
        conn.close()


def test_csv_bad_type_cell_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(
        tmp_path,
        "owners.csv",
        "cve,Count:number,Owner\nCVE-2024-0001,abc,Acme\n",
    )
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    lines = []
    refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "ok"
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert nums["count"] not in found["CVE-2024-0001"]  # skipped
        assert found["CVE-2024-0001"][nums["owner"]] == "Acme"
    finally:
        conn.close()
    assert any("csv_owners" in line and "skipped" in line for line in lines)


def test_csv_date_column_is_yyyy_mm_dd_only(tmp_path, monkeypatch):
    # a date column: YYYY-MM-DD is stored, other forms are bad values
    # counted in skipped, not stored silently
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(
        tmp_path, "opened.csv",
        "cve,Opened:date\n"
        "CVE-2024-0001,2024-01-15\n"     # a real date
        "CVE-2024-0002,21.12.2026\n",    # an Excel-style date: bad
    )
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "csv_opened")["status"] == "ok"
        nums = metric_nums(conn, "csv_opened")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert found["CVE-2024-0001"][nums["opened"]] == "2024-01-15"
        # the bad form is counted, not stored
        assert json.loads(
            store.get_meta(conn)["plugin_csv_opened_skipped"]
        ) == {"values": 1, "ids": 0}
    finally:
        conn.close()


def test_csv_over_limit_is_no_data_with_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    monkeypatch.setattr(csv_source, "MAX_CSV_BYTES", 10)
    write_csv(tmp_path, "owners.csv", CSV_BASIC)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert "limit" in row["error"]
    finally:
        conn.close()


def test_csv_over_row_limit_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    monkeypatch.setattr(csv_source, "MAX_CSV_ROWS", 2)
    write_csv(
        tmp_path,
        "owners.csv",
        "cve,Owner\nCVE-2024-0001,a\nCVE-2024-0002,b\nCVE-2024-0003,c\n",
    )
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert "rows" in row["error"]
    finally:
        conn.close()


def test_csv_without_cve_column_is_no_data(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(tmp_path, "owners.csv", "id,Owner\nCVE-2024-0001,Acme\n")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert "cve" in row["error"]
    finally:
        conn.close()


def test_csv_unreadable_file_is_no_data(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "broken.csv").write_bytes(b"\xff\xfe\x00cve\n")  # not UTF-8
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_broken")
        assert row["status"] == "no_data"
        assert row["error"]
    finally:
        conn.close()


def test_csv_old_data_kept_as_stale_when_file_breaks(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    write_csv(tmp_path, "owners.csv", "cve,Owner\nCVE-2024-0001,Acme\n")
    refresh.refresh(tmp_path, session=feeds.build())

    # the file now breaks a limit: the old data must stay, marked stale
    monkeypatch.setattr(csv_source, "MAX_CSV_BYTES", 10)
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "stale"
        assert "limit" in row["error"]
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "Acme"
    finally:
        conn.close()


def test_csv_over_half_bad_is_stale_or_no_data(tmp_path, monkeypatch):
    # more than half of the values bad: with older data the source is stale
    # and the old values stay; without older data it is no_data
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    bad_csv = (
        "cve,Cost:number\n"
        "CVE-2024-0001,10\n"   # one good value
        "CVE-2024-0002,abc\n"  # three bad ones
        "CVE-2024-0003,def\n"
        "CVE-2024-0004,ghi\n"
    )

    # older data for cost.csv
    write_csv(
        tmp_path, "cost.csv",
        "cve,Cost:number\nCVE-2024-0001,10\nCVE-2024-0009,90\n",
    )
    refresh.refresh(tmp_path, session=feeds.build())

    # cost.csv now breaks; rates.csv is a new source that breaks too
    write_csv(tmp_path, "cost.csv", bad_csv)
    write_csv(tmp_path, "rates.csv", bad_csv)
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        # with older data: stale, the old values stay
        cost = source_row(conn, "csv_cost")
        assert cost["status"] == "stale"
        assert "more than half" in cost["error"]
        nums = metric_nums(conn, "csv_cost")
        found = store.lookup_extra_values(
            conn, ["CVE-2024-0001", "CVE-2024-0009"], nums.values()
        )
        assert found["CVE-2024-0001"][nums["cost"]] == 10
        assert found["CVE-2024-0009"][nums["cost"]] == 90
        # without older data: no_data
        rates = source_row(conn, "csv_rates")
        assert rates["status"] == "no_data"
        assert "more than half" in rates["error"]
    finally:
        conn.close()


def test_csv_breaking_mid_file_keeps_exactly_old_values(tmp_path, monkeypatch):
    # the file breaks after more than one insert batch: the savepoint
    # rollback keeps exactly the old values, none of the inserted ones.
    # 5000 good rows then bad bytes: the bad byte surfaces after about
    # 4800 rows were read, so four insert batches of 1000 are in before it.
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    write_csv(
        tmp_path, "owners.csv",
        "cve,Owner\n"
        "CVE-2024-0001,Alpha\n"
        "CVE-2024-0002,Beta\n"
        "CVE-2024-0003,Gamma\n",
    )
    refresh.refresh(tmp_path, session=feeds.build())

    lines = ["cve,Owner\n"]
    lines += [f"CVE-2024-{i:04d},Owner{i}\n" for i in range(100, 5100)]
    data = "".join(lines).encode("utf-8") + b"\xff\xfe\x00truncated"
    (tmp_path / "custom" / "owners.csv").write_bytes(data)
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "stale"
        # exactly the three old values, none of the inserted ones
        cves = [
            r[0] for r in conn.execute("SELECT DISTINCT cve FROM source_values")
        ]
        assert sorted(cves) == [
            "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003",
        ]
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, sorted(cves), nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "Alpha"
        assert found["CVE-2024-0002"][nums["owner"]] == "Beta"
        assert found["CVE-2024-0003"][nums["owner"]] == "Gamma"
    finally:
        conn.close()


def test_two_csv_files_may_cover_the_same_cves(tmp_path, monkeypatch):
    # cost.csv and owner.csv for the same CVEs is the normal case: both
    # sources are ok and both values come back
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    write_csv(tmp_path, "cost.csv", "cve,Cost:number\nCVE-2024-0001,100\nCVE-2024-0002,200\n")
    write_csv(tmp_path, "owner.csv", "cve,Owner\nCVE-2024-0001,Acme\nCVE-2024-0002,Globex\n")
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        cost = source_row(conn, "csv_cost")
        owner = source_row(conn, "csv_owner")
        assert cost["status"] == "ok" and cost["cves"] == 2
        assert owner["status"] == "ok" and owner["cves"] == 2
        cost_nums = metric_nums(conn, "csv_cost")
        owner_nums = metric_nums(conn, "csv_owner")
        found = store.lookup_extra_values(
            conn, ["CVE-2024-0001"], (*cost_nums.values(), *owner_nums.values())
        )["CVE-2024-0001"]
        assert found[cost_nums["cost"]] == 100
        assert found[owner_nums["owner"]] == "Acme"
    finally:
        conn.close()


def test_csv_source_id_collision_skips_the_second_file(tmp_path, monkeypatch):
    # "a b.csv" and "a_b.csv" map to one source id: the second is skipped
    # with a log line; the first (file name order) is the source
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    write_csv(tmp_path, "a b.csv", "cve,Owner\nCVE-2024-0001,from-a-b\n")
    write_csv(tmp_path, "a_b.csv", "cve,Owner\nCVE-2024-0001,from-a-b-underscore\n")
    lines = []
    refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_a_b")
        assert row["status"] == "ok"
        nums = metric_nums(conn, "csv_a_b")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "from-a-b"
    finally:
        conn.close()
    assert any("a_b.csv" in line and "skipped" in line for line in lines)


def test_removed_csv_file_removes_its_source(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    path = write_csv(tmp_path, "owners.csv", "cve,Owner\nCVE-2024-0001,Acme\n")
    refresh.refresh(tmp_path, session=feeds.build())

    path.unlink()
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert count_table(conn, "sources") == 0
        assert count_table(conn, "source_values") == 0
        assert count_table(conn, "source_metrics") == 0
    finally:
        conn.close()


def test_csv_header_only_is_no_data(tmp_path, monkeypatch):
    # a file with a header and no data rows is no_data with a reason
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(tmp_path, "owners.csv", "cve,Owner\n")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert row["error"] == "file has no rows"
    finally:
        conn.close()


def test_csv_header_only_with_old_data_is_stale(tmp_path, monkeypatch):
    # the same file with older values keeps them as stale
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    write_csv(tmp_path, "owners.csv", "cve,Owner\nCVE-2024-0001,Acme\n")
    refresh.refresh(tmp_path, session=feeds.build())

    write_csv(tmp_path, "owners.csv", "cve,Owner\n")  # now header only
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "stale"
        assert row["error"] == "file has no rows"
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(conn, ["CVE-2024-0001"], nums.values())
        assert found["CVE-2024-0001"][nums["owner"]] == "Acme"
    finally:
        conn.close()


def test_csv_every_row_an_invalid_cve_id_is_no_data(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(tmp_path, "owners.csv", "cve,Owner\nnot-a-cve,Acme\n")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert row["error"] == "no valid CVE id"
    finally:
        conn.close()


def test_csv_outside_the_custom_folder_is_no_data(tmp_path, monkeypatch):
    # a link out of custom/ is not opened; resolve is patched because
    # Windows may not allow creating symlinks
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "owners.csv").write_bytes(b"cve,Owner\nCVE-2024-0001,Acme\n")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    real_resolve = Path.resolve

    def fake_resolve(self, *args, **kwargs):
        if self.name == "owners.csv":
            return tmp_path / "elsewhere" / "owners.csv"
        return real_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "no_data"
        assert row["error"] == "file is outside the custom folder"
    finally:
        conn.close()


# ---------------------------------------------------------------- skipped counts and not_loaded


def test_rows_plugin_stores_skipped_counts(tmp_path, monkeypatch, mod):
    # 9 good values, 1 bad value, 1 bad id: the counts land in the meta
    # table and show in GET /sources as "skipped"
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_mixed", rows_code(0, good=9, bad=1))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_mixed:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert json.loads(meta["plugin_rowp_skipped"]) == {
            "values": 1, "ids": 1,
        }
    finally:
        conn.close()


def test_csv_stores_skipped_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(
        tmp_path, "owners.csv",
        "cve,Count:number,Owner\n"
        "CVE-2024-0001,abc,Acme\n"  # one bad value
        "CVE-2024-0002,5,Globex\n",
    )
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        meta = store.get_meta(conn)
        assert json.loads(meta["plugin_csv_owners_skipped"]) == {
            "values": 1, "ids": 0,
        }
    finally:
        conn.close()


def test_nvd_values_plugin_has_no_skipped_counts(tmp_path, monkeypatch, mod):
    # plugins that read the NVD feeds have no skipped count
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert "plugin_nvdtest_skipped" not in store.get_meta(conn)
    finally:
        conn.close()


def test_failed_update_keeps_the_last_good_skipped(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_mixed", rows_code(0, good=9, bad=1))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_mixed:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())  # skipped 1 value, 1 id

    # the plugin now fails in the middle: the last good count stays
    mod("tpmod_rows_fail", rows_code(5, fail_at=2))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_fail:RowsTest")
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert json.loads(store.get_meta(conn)["plugin_rowp_skipped"]) == {
            "values": 1, "ids": 1,
        }
        assert source_row(conn, "rowp")["status"] == "stale"
    finally:
        conn.close()


def test_removed_source_takes_its_skipped_key(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    path = write_csv(
        tmp_path, "owners.csv",
        "cve,Count:number\nCVE-2024-0001,abc\nCVE-2024-0002,5\n",
    )
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        assert "plugin_csv_owners_skipped" in store.get_meta(conn)
    finally:
        conn.close()

    path.unlink()
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        assert "plugin_csv_owners_skipped" not in store.get_meta(conn)
    finally:
        conn.close()


def test_skipped_key_carried_over_in_a_full_build(tmp_path, monkeypatch):
    # a full (not fast) build seeds the skipped count of the sources it
    # knows; here the file then fails, so the carried count is what shows
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    write_csv(
        tmp_path, "owners.csv",
        "cve,Count:number\nCVE-2024-0001,abc\nCVE-2024-0002,5\n",
    )
    refresh.refresh(tmp_path, session=feeds.build())  # skipped values=1

    # age the schema_version so the next refresh is a full build, and break
    # the file (no valid CVE id) so its update fails and keeps the old data
    conn = sqlite3.connect(str(current_db(tmp_path)))
    conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()
    write_csv(tmp_path, "owners.csv", "cve,Count:number\nbroken\n")
    refresh.refresh(tmp_path, session=feeds.build())  # full build, succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "csv_owners")
        assert row["status"] == "stale"  # the older value is kept
        # the skipped count carried over from the previous build
        assert json.loads(
            store.get_meta(conn)["plugin_csv_owners_skipped"]
        ) == {"values": 1, "ids": 0}
    finally:
        conn.close()


def test_not_loaded_counts_the_plugins_that_could_not_load(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    monkeypatch.setenv(
        "THREAT_PLUGINS", "tpmod_never_written:Missing,also_missing:Nope"
    )
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.get_meta(conn)["plugins_not_loaded"] == "2"
    finally:
        conn.close()


def test_not_loaded_is_zero_when_everything_loads(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_one", ROWS_ONE_METRIC_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_one:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert store.get_meta(conn)["plugins_not_loaded"] == "0"
    finally:
        conn.close()


ROWS_CRASH_CODE = """
import cve_prioritizer_serve.plugins as plugins


class RowsTest(plugins.Plugin):
    id = "rowp"
    name = "Rows test"
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        # a data file that is not there: the crash an administrator must
        # be able to read in the log
        with open("definitely_missing_file.txt", encoding="utf-8") as handle:
            for line in handle:
                yield "CVE-2024-0001", {"count": 1}
"""


def test_plugin_crash_logs_a_traceback(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_crash", ROWS_CRASH_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_crash:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    lines = []
    refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)  # goes on

    joined = "\n".join(lines)
    assert "FileNotFoundError" in joined  # the crash is named
    assert "Traceback" in joined  # and the full traceback is in the log
    assert "definitely_missing_file.txt" in joined  # with the file name

    # the /sources error text stays short: the type name, never the traceback
    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "rowp")
        assert row["status"] == "no_data"  # no prior values
        assert row["error"] == "FileNotFoundError in rowp"
        assert "Traceback" not in row["error"]
        assert "\\" not in row["error"] and "/" not in row["error"]
    finally:
        conn.close()


# ---------------------------------------------------------------- 16b regressions


def test_one_huge_value_does_not_stop_the_refresh(tmp_path, monkeypatch, mod):
    # a plugin returning 10**400 costs one bad value, not the refresh
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_huge", ROWS_HUGE_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_huge:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    lines = []
    summary = refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    assert summary["plugin_cves"] == {"rowp": 1}
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "rowp")["status"] == "ok"
        assert plugin_values(conn, "rowp") == {"CVE-2024-0002": 5}
    finally:
        conn.close()
    assert any("rowp" in line and "skipped" in line for line in lines)


def test_csv_huge_number_cell_is_skipped(tmp_path, monkeypatch):
    # one cell outside the signed 64-bit range must not fail the file
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    write_csv(
        tmp_path,
        "owners.csv",
        "cve,Cost:number\n"
        "CVE-2024-0001," + "1" + "0" * 400 + "\n"
        "CVE-2024-0002,250\n",
    )
    feeds = build_feeds({2024: ["CVE-2024-0001", "CVE-2024-0002"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "csv_owners")["status"] == "ok"
        nums = metric_nums(conn, "csv_owners")
        found = store.lookup_extra_values(
            conn, ["CVE-2024-0001", "CVE-2024-0002"], nums.values()
        )
        assert nums["cost"] not in found.get("CVE-2024-0001", {})
        assert found["CVE-2024-0002"][nums["cost"]] == 250
    finally:
        conn.close()


def test_damaged_cached_feed_does_not_stop_the_refresh(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(b"this is not a gzip file" * 10)

    # the version rose, so the year is worked out again; as when a cached
    # file is used as it is, ensure_nvd_feed_gz hands out the damaged path
    monkeypatch.setattr(
        sources, "ensure_nvd_feed_gz",
        lambda year, meta_sha, cache_dir, **kwargs: gz,
    )
    mod("tpmod_nvd_v2", NVD_V2_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_v2:NvdTest")
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "stale"
        assert row["error"]
        # the old values stayed
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
        # the year's hash was not stored: it is tried again
        assert "plugin_nvdtest_sha_2024" not in store.get_meta(conn)
    finally:
        conn.close()


def test_redownload_failure_is_feed_unreadable(tmp_path, monkeypatch, mod):
    # a damaged cache and a damaged download: the plugin is no_data with a
    # clear reason and the refresh goes on
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    monkeypatch.setenv("THREAT_PLUGINS", "")
    refresh.refresh(tmp_path, session=feeds.build())

    gz = tmp_path / "cache" / "nvdcve-2.0-2024.json.gz"
    gz.write_bytes(b"corrupted")
    session2 = feeds.build()
    session2.routes[sources.NVD_FEED_URL.format(year=2024)] = b"corrupted again"

    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    refresh.refresh(tmp_path, session=session2)  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "no_data"
        assert "feed 2024" in row["error"]
    finally:
        conn.close()


def test_unexpected_flush_error_marks_only_that_plugin(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    mod("tpmod_rows_a", rows_code(5))
    monkeypatch.setenv(
        "THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest,tpmod_rows_a:RowsTest"
    )
    feeds = build_feeds({2024: ["CVE-2024-0001"]})

    def boom(*args, **kwargs):
        raise RuntimeError("unexpected flush failure")

    monkeypatch.setattr(runner, "_flush_nvd_year", boom)
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds

    conn = store.open_read(current_db(tmp_path))
    try:
        nvd = source_row(conn, "nvdtest")
        # no prior values, so the failure is no_data (stale only with values)
        assert nvd["status"] == "no_data"
        assert "RuntimeError" in nvd["error"]
        rows = source_row(conn, "rowp")
        assert rows["status"] == "ok"  # the other plugin is untouched
        assert rows["cves"] == 5
    finally:
        conn.close()


def test_flush_nvd_year_fails_after_writing_keeps_old_values(tmp_path, monkeypatch, mod):
    # the real _flush_nvd_year writes a first batch of values, then fails on
    # the second: the savepoint rollback keeps the old values, the new year
    # hash is not stored, and the next refresh works the year out again
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_ok", NVD_OK_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_ok:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())  # old value + hash

    # a connection proxy whose second source_values batch raises, once; the
    # real _flush_nvd_year runs against it, so the first batch is really
    # written before the failure
    real_flush = runner._flush_nvd_year
    state = {"sv_calls": 0, "done": False}

    class FailingConn:
        def __init__(self, conn):
            self._conn = conn

        def executemany(self, sql, *args, **kwargs):
            if "source_values" in sql and not state["done"]:
                state["sv_calls"] += 1
                if state["sv_calls"] >= 2:
                    state["done"] = True
                    raise RuntimeError("flush fails after the first batch")
            return self._conn.executemany(sql, *args, **kwargs)

        def __getattr__(self, name):
            return getattr(self._conn, name)

    def failing_flush(conn, plugin_state, rows, year, stored_sha, log):
        return real_flush(FailingConn(conn), plugin_state, rows, year,
                          stored_sha, log)

    monkeypatch.setattr(runner, "_flush_nvd_year", failing_flush)

    # more than one insert batch in the flush: 1201 CVEs, batches of 1000
    many = ["CVE-2024-0001"] + [f"CVE-2024-{i:04d}" for i in range(100, 1300)]
    feeds.years[2024] = many
    refresh.refresh(tmp_path, session=feeds.build())  # succeeds, plugin stale

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "stale"
        assert "RuntimeError" in row["error"]
        # the old value stayed; the written batch was rolled back
        assert plugin_values(conn, "nvdtest") == {"CVE-2024-0001": 13}
        # the new year hash was not stored (the old one no longer matches)
        meta = store.get_meta(conn)
        assert meta["plugin_nvdtest_sha_2024"] != meta["nvd_sha_2024"]
    finally:
        conn.close()

    # the next refresh works the year out again and succeeds
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "nvdtest")["status"] == "ok"
        meta = store.get_meta(conn)
        assert meta["plugin_nvdtest_sha_2024"] == meta["nvd_sha_2024"]
    finally:
        conn.close()


def test_unimportable_package_plugin_keeps_its_data(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_pkgx", PKG_PLUGIN_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_pkgx:PlugX")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "pkgx")
        assert row["status"] == "ok"
        # the manifest carries the spec, so the id can be found later
        assert json.loads(row["manifest"])["spec"] == "tpmod_pkgx:PlugX"
    finally:
        conn.close()

    # the module cannot be imported today
    (tmp_path / "tpmod_pkgx.py").unlink()
    sys.modules.pop("tpmod_pkgx", None)
    lines = []
    refresh.refresh(tmp_path, session=feeds.build(), log=lines.append)

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "pkgx")
        assert row["status"] == "stale"  # found via the manifest spec
        assert row["error"]
        assert plugin_values(conn, "pkgx") == {"CVE-2024-0001": 7}
    finally:
        conn.close()
    assert any("tpmod_pkgx" in line for line in lines)

    # dropping the spec from THREAT_PLUGINS still removes the data
    monkeypatch.setenv("THREAT_PLUGINS", "")
    refresh.refresh(tmp_path, session=feeds.build())
    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "pkgx") is None
    finally:
        conn.close()


def test_dropped_metric_leaves_no_values(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_rows_two", ROWS_TWO_METRICS_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_two:RowsTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    extra_num = metric_nums(conn, "rowp")["extra"]
    conn.close()

    # the plugin no longer has the "extra" metric
    mod("tpmod_rows_one", ROWS_ONE_METRIC_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rows_one:RowsTest")
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert set(metric_nums(conn, "rowp")) == {"count"}
        # no value references the dropped metric's number any more; that
        # number may be given to another metric later
        leftover = conn.execute(
            "SELECT COUNT(*) FROM source_values WHERE metric = ?", (extra_num,)
        ).fetchone()[0]
        assert leftover == 0
    finally:
        conn.close()


def test_second_failure_without_data_stays_no_data(tmp_path, monkeypatch, mod):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    mod("tpmod_nvd_fail", NVD_FAIL_FIRST_CODE)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_nvd_fail:NvdTest")
    feeds = build_feeds({2024: ["CVE-2024-0001"]})
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        assert source_row(conn, "nvdtest")["status"] == "no_data"
    finally:
        conn.close()

    # the feed changed, so the plugin runs and fails again
    feeds.years[2024] = ["CVE-2024-0001", "CVE-2024-0002"]
    refresh.refresh(tmp_path, session=feeds.build())

    conn = store.open_read(current_db(tmp_path))
    try:
        row = source_row(conn, "nvdtest")
        assert row["status"] == "no_data"  # stale only when there are values
        assert row["cves"] == 0
    finally:
        conn.close()
