"""Tests for the record framework (task 25, 1a): the record kinds and their
cleaning, check_plugin's records/fact/refresh_hours rules, the runner's
record_rows lifecycle (replace, stale, seed, remove, the guards), the
records read side, the general download options and the /sources records
field. No network: every download goes through a fake session.
"""

import importlib
import json
import sqlite3
import sys

import pytest
from .support import (
    EtagResponse,
    EtagSession,
    FakeFeeds,
    FakeResponse,
    FakeSession,
)

from cve_prioritizer_lib import refresh, service, sources, store
from cve_prioritizer_lib import plugins as plugins_pkg
from cve_prioritizer_lib.plugins import (
    Plugin,
    PluginContext,
    PluginError,
    check_plugin,
)
from cve_prioritizer_lib.plugins import records as records_module
from cve_prioritizer_lib.plugins import runner


# ---------------------------------------------------------------- helpers


@pytest.fixture
def mod(tmp_path, monkeypatch):
    """Write a plugin module into tmp_path and make it importable."""

    def _make(mod_name, code):
        (tmp_path / f"{mod_name}.py").write_text(code, encoding="utf-8")
        monkeypatch.syspath_prepend(str(tmp_path))
        importlib.invalidate_caches()
        return mod_name

    yield _make
    for name in list(sys.modules):
        if name.startswith("tpmod_"):
            sys.modules.pop(name, None)


def build_conn(tmp_path, name="build.db"):
    """An empty snapshot database under construction."""
    conn = sqlite3.connect(tmp_path / name)
    conn.row_factory = sqlite3.Row
    store.init_schema(conn)
    return conn


def run_phase(conn, tmp_path, *, prev_path=None,
              built_at="2026-12-22T00:00:00Z", session=None,
              years_built=(), messages=None):
    """run_plugin_phase with the defaults the tests keep changing."""
    return runner.run_plugin_phase(
        conn,
        data_dir=tmp_path,
        cache_dir=tmp_path / "cache",
        prev_path=prev_path,
        years_built=list(years_built),
        session=session if session is not None else FakeSession({}),
        log=(messages.append if messages is not None
             else (lambda message: None)),
        built_at=built_at,
    )


def current_db(tmp_path):
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    return tmp_path / name


# ---------------------------------------------------------------- record kinds


def test_packages_kind_is_the_only_one_now():
    assert records_module.PACKAGES.id == "packages"
    assert records_module.PACKAGES.label
    assert set(records_module.BY_ID) == {"packages"}
    assert records_module.kind("packages") is records_module.PACKAGES
    assert records_module.kind("nope") is None
    assert records_module.kind(None) is None


def test_packages_kind_cleans_pairs():
    clean = records_module.PACKAGES.clean
    assert clean(" npm ", " pkg-1 ") == ("npm", "pkg-1")
    # control characters are removed, lone surrogates become U+FFFD
    assert clean("np\x00m", "pkg\x7f\x1f1") == ("npm", "pkg1")
    assert clean("npm", "pkg\ud800") == ("npm", "pkg\ufffd")
    # the bounds themselves are fine
    assert clean("x" * 64, "x" * 214) == ("x" * 64, "x" * 214)


def test_packages_kind_rejects_bad_pairs():
    clean = records_module.PACKAGES.clean
    for key, value in (
        (None, "pkg"), ("npm", None), (123, "pkg"), ("npm", 5),
        (b"npm", "pkg"), ("npm", b"pkg"),
        ("", "pkg"), ("npm", ""), ("   ", "pkg"), ("npm", "   "),
        ("npm", "x" * 215), ("x" * 65, "pkg"),
    ):
        with pytest.raises(ValueError):
            clean(key, value)


# ---------------------------------------------------------------- check_plugin


def records_cls(pid="good", *, records=("packages",), **attrs):
    """A Plugin subclass that implements record_rows()."""
    namespace = {
        "id": pid,
        "name": "Good plugin",
        "metrics": (),
        "records": records,
        "record_rows": lambda self, ctx: iter(()),
    }
    namespace.update(attrs)
    return type("TestPlugin", (Plugin,), namespace)


def rows_cls(pid="good", **attrs):
    namespace = {
        "id": pid,
        "name": "Good plugin",
        "metrics": (plugins_pkg.Metric("score", "Score", "number"),),
        "rows": lambda self, ctx: iter(()),
    }
    namespace.update(attrs)
    return type("TestPlugin", (Plugin,), namespace)


def test_plugin_base_class_record_defaults():
    assert Plugin.records == ()
    assert Plugin.refresh_hours is None
    assert plugins_pkg.Metric("m", "M", "number").fact is None


def test_check_plugin_accepts_records_plugin_with_and_without_metrics(mod):
    check_plugin(records_cls()())  # no metrics at all is fine
    check_plugin(records_cls(
        metrics=(plugins_pkg.Metric("score", "Score", "number"),),
    )())


def test_check_plugin_rejects_records_plugin_without_kinds():
    with pytest.raises(PluginError, match="needs the record kinds"):
        check_plugin(records_cls(records=())())


def test_check_plugin_rejects_unknown_record_kind():
    with pytest.raises(PluginError, match="unknown record kind"):
        check_plugin(records_cls(records=("nope",))())
    with pytest.raises(PluginError, match="unknown record kind"):
        check_plugin(records_cls(records=(None,))())


def test_check_plugin_rejects_records_without_record_rows():
    with pytest.raises(PluginError,
                       match="declares records but does not implement"):
        check_plugin(rows_cls(records=("packages",))())
    # an nvd_values plugin too
    nvd_cls = type("N", (Plugin,), {
        "id": "good", "name": "Good",
        "metrics": (plugins_pkg.Metric("score", "Score", "number"),),
        "records": ("packages",),
        "nvd_values": lambda self, cve: {},
    })
    with pytest.raises(PluginError,
                       match="declares records but does not implement"):
        check_plugin(nvd_cls())


def test_check_plugin_rejects_two_download_methods():
    both = type("B", (Plugin,), {
        "id": "good", "name": "Good",
        "metrics": (plugins_pkg.Metric("score", "Score", "number"),),
        "records": ("packages",),
        "rows": lambda self, ctx: iter(()),
        "record_rows": lambda self, ctx: iter(()),
    })
    with pytest.raises(PluginError, match="exactly one"):
        check_plugin(both())


def fact_metric(fact, mtype):
    values = (("low", "Low"),) if mtype == "category" else ()
    return plugins_pkg.Metric("mm", "M", mtype, values=values, fact=fact)


def test_check_plugin_accepts_every_fact_with_its_type():
    for fact, mtype in (("automatable", "flag"), ("impact", "category"),
                        ("network", "flag"), ("weakness", "text")):
        check_plugin(rows_cls(metrics=(fact_metric(fact, mtype),))())


def test_check_plugin_rejects_unknown_fact():
    with pytest.raises(PluginError, match="unknown fact"):
        check_plugin(rows_cls(metrics=(fact_metric("exploited", "flag"),))())


def test_check_plugin_rejects_fact_with_the_wrong_type():
    for fact, mtype in (("automatable", "number"), ("impact", "text"),
                        ("network", "category"), ("weakness", "flag")):
        with pytest.raises(PluginError, match="needs type"):
            check_plugin(rows_cls(metrics=(fact_metric(fact, mtype),))())


def test_check_plugin_rejects_bad_refresh_hours():
    check_plugin(rows_cls(refresh_hours=None)())
    check_plugin(rows_cls(refresh_hours=1)())
    check_plugin(rows_cls(refresh_hours=168)())
    for bad in (0, -1, True, False, 1.5, 0.5, "24", [24]):
        with pytest.raises(PluginError, match="refresh_hours"):
            check_plugin(rows_cls(refresh_hours=bad)())


# ---------------------------------------------------------------- runner lifecycle


RECORDS_OK_CODE = """
import cve_prioritizer_lib.plugins as plugins


class RecTest(plugins.Plugin):
    id = "recp"
    name = "Records test"
    records = ("packages",)

    def record_rows(self, ctx):
        for i in range(N):
            yield "packages", f"CVE-2024-{i:04d}", "npm", f"pkg-{i}"
"""

RECORDS_FAIL_MID_CODE = """
import cve_prioritizer_lib.plugins as plugins


class RecTest(plugins.Plugin):
    id = "recp"
    name = "Records test"
    records = ("packages",)

    def record_rows(self, ctx):
        for i in range(N):
            if i == FAIL_AT:
                raise RuntimeError("boom in the middle")
            yield "packages", f"CVE-2024-{i:04d}", "npm", f"pkg-{i}"
"""

RECORDS_MIXED_CODE = """
import cve_prioritizer_lib.plugins as plugins


class RecTest(plugins.Plugin):
    id = "recp"
    name = "Records test"
    records = ("packages",)

    def record_rows(self, ctx):
        # GOOD good rows, then the bad ones, then a row with an unknown CVE
        for i in range(GOOD):
            yield "packages", f"CVE-2024-{i:04d}", "npm", f"pkg-{i}"
        yield "packages", "CVE-2024-9000", "npm", "x" * 215  # too long
        yield "packages", "CVE-2024-9001", "npm", 5  # not text
        yield "other", "CVE-2024-9002", "npm", "pkg"  # undeclared kind
        yield "packages", "not-a-cve", "npm", "pkg"  # bad id
        yield "packages", "CVE-2024-9003"  # not a 4-tuple
        yield 5  # not a row at all
"""

RECORDS_ONE_CODE = """
import cve_prioritizer_lib.plugins as plugins


class RecTest(plugins.Plugin):
    id = "recp"
    name = "Records test"
    records = ("packages",)

    def record_rows(self, ctx):
        yield "packages", "CVE-2024-0000", "npm", "pkg-0"
"""


def test_records_plugin_stores_records(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "3"))
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 3}
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "ok"
        assert row["cves"] == 3
        assert row["error"] is None
        manifest = json.loads(row["manifest"])
        assert manifest["records"] == [
            {"id": "packages", "label": "Package names"}
        ]
        assert manifest["metrics"] == []
        found = store.records(conn, "packages",
                              ["CVE-2024-0000", "CVE-2024-0001",
                               "CVE-2024-0002"])
        assert found == {
            "CVE-2024-0000": [("npm", "pkg-0")],
            "CVE-2024-0001": [("npm", "pkg-1")],
            "CVE-2024-0002": [("npm", "pkg-2")],
        }
        # the read side does not know which plugin delivered the records
        assert store.records(conn, "other_kind", ["CVE-2024-0000"]) == {}
    finally:
        conn.close()


def test_records_plugin_replaces_its_old_records(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "2"))
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path)
        # a second plugin with fewer records: the old ones are gone
        # (one CVE is not under half of two, so the guard stays quiet)
        monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_one:RecTest")
        mod("tpmod_rec_one", RECORDS_ONE_CODE)
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 1}
        found = store.records(conn, "packages",
                              [f"CVE-2024-{i:04d}" for i in range(2)])
        assert found == {"CVE-2024-0000": [("npm", "pkg-0")]}
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "ok"
        assert row["cves"] == 1
    finally:
        conn.close()


def test_failing_records_plugin_keeps_the_old_ones(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "3"))
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path)
        # the same plugin now fails mid-way: the savepoint rolls the
        # deletion back and the old records stay, status stale
        monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_fail:RecTest")
        mod("tpmod_rec_fail",
            RECORDS_FAIL_MID_CODE.replace("N", "3").replace("FAIL_AT", "1"))
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 3}  # the kept count
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "stale"
        assert row["error"]  # short safe text
        found = store.records(conn, "packages",
                              [f"CVE-2024-{i:04d}" for i in range(3)])
        assert len(found) == 3  # all three old records stayed
    finally:
        conn.close()


def test_first_records_failure_is_no_data(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_fail:RecTest")
    mod("tpmod_rec_fail", RECORDS_FAIL_MID_CODE.replace("N", "3"))
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 0}
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "no_data"
        assert row["error"]
        assert store.records(conn, "packages", ["CVE-2024-0000"]) == {}
    finally:
        conn.close()


def test_records_plugin_no_longer_named_is_removed(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "2"))
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path)
        assert store.get_source_row(conn, "recp") is not None
        # the plugin is dropped from THREAT_PLUGINS: row, records and meta go
        monkeypatch.setenv("THREAT_PLUGINS", "")
        run_phase(conn, tmp_path)
        assert store.get_source_row(conn, "recp") is None
        assert store.count_source_records(conn, "recp") == 0
        assert store.records(conn, "packages", ["CVE-2024-0000"]) == {}
        meta = store.get_meta(conn)
        assert "plugin_recp_skipped" not in meta
    finally:
        conn.close()


def test_records_plugin_counts_bad_rows_and_ids(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_mixed:RecTest")
    mod("tpmod_rec_mixed",
        RECORDS_MIXED_CODE.replace("GOOD", "6"))
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 6}
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "ok"
        meta = store.get_meta(conn)
        skipped = json.loads(meta["plugin_recp_skipped"])
        # bad values: one name too long, one not text, one undeclared kind,
        # one 3-tuple, one row that is not a row at all; bad ids: one
        assert skipped == {"values": 5, "ids": 1}
        found = store.records(conn, "packages",
                              [f"CVE-2024-{i:04d}" for i in range(6)])
        assert len(found) == 6
    finally:
        conn.close()


def test_records_plugin_more_than_half_bad_fails(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_mixed:RecTest")
    mod("tpmod_rec_mixed",
        RECORDS_MIXED_CODE.replace("GOOD", "1"))
    conn = build_conn(tmp_path)
    try:
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 0}
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "no_data"
        assert "more than half" in (row["error"] or "")
    finally:
        conn.close()


def test_records_plugin_under_half_the_previous_fails(tmp_path, monkeypatch,
                                                      mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "4"))
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path)
        # now only one CVE: under half of the previous four
        monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_one:RecTest")
        mod("tpmod_rec_one", RECORDS_ONE_CODE)
        counts = run_phase(conn, tmp_path)
        assert counts == {"recp": 4}  # the kept count
        row = store.get_source_row(conn, "recp")
        assert row["status"] == "stale"
        assert "under half" in (row["error"] or "")
        found = store.records(conn, "packages",
                              [f"CVE-2024-{i:04d}" for i in range(4)])
        assert len(found) == 4  # the old records stayed
    finally:
        conn.close()


# ---------------------------------------------------------------- refresh_hours


FRESH_ROWS_CODE = """
import cve_prioritizer_lib.plugins as plugins


class FreshRows(plugins.Plugin):
    id = "freshr"
    name = "Fresh rows test"
    refresh_hours = 168
    metrics = (plugins.Metric("count", "Count", "number"),)

    def rows(self, ctx):
        ctx.log("called")
        yield "CVE-2024-0001", {"count": 1}
"""

FRESH_NVD_CODE = """
import cve_prioritizer_lib.plugins as plugins


class FreshNvd(plugins.Plugin):
    id = "freshn"
    name = "Fresh nvd test"
    refresh_hours = 168
    metrics = (plugins.Metric("score", "Score", "number"),)

    def nvd_values(self, cve):
        return {"score": 1}
"""

FRESH_RECORDS_CODE = """
import cve_prioritizer_lib.plugins as plugins


class FreshRec(plugins.Plugin):
    id = "freshc"
    name = "Fresh records test"
    refresh_hours = 168
    records = ("packages",)

    def record_rows(self, ctx):
        ctx.log("called")
        yield "packages", "CVE-2024-0001", "npm", "pkg-1"
"""


def test_fresh_plugin_is_skipped_on_a_fast_build(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_rows:FreshRows")
    mod("tpmod_fresh_rows", FRESH_ROWS_CODE)
    conn = build_conn(tmp_path)
    first = []
    try:
        run_phase(conn, tmp_path, built_at="2026-12-22T00:00:00Z",
                  messages=first)
        assert any("called" in m for m in first)  # it ran the first time
        row = store.get_source_row(conn, "freshr")
        assert row["status"] == "ok"
        assert row["updated_at"] == "2026-12-22T00:00:00Z"

        # a fast build one hour later: the data is younger than 168 h
        second = []
        counts = run_phase(conn, tmp_path, built_at="2026-12-22T01:00:00Z",
                           messages=second)
        assert counts == {"freshr": 1}
        assert not any("called" in m for m in second)  # not called
        assert any("kept" in m for m in second)  # logged as kept
        row = store.get_source_row(conn, "freshr")
        assert row["status"] == "ok"  # the status stays ok
        assert row["updated_at"] == "2026-12-22T00:00:00Z"  # untouched
    finally:
        conn.close()


def test_fresh_records_plugin_is_skipped_too(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_rec:FreshRec")
    mod("tpmod_fresh_rec", FRESH_RECORDS_CODE)
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, built_at="2026-12-22T00:00:00Z")
        second = []
        counts = run_phase(conn, tmp_path, built_at="2026-12-22T01:00:00Z",
                           messages=second)
        assert counts == {"freshc": 1}
        assert not any("called" in m for m in second)
        assert store.get_source_row(conn, "freshc")["updated_at"] == (
            "2026-12-22T00:00:00Z"
        )
    finally:
        conn.close()


def test_full_refresh_ignores_refresh_hours(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_rows:FreshRows")
    mod("tpmod_fresh_rows", FRESH_ROWS_CODE)
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, built_at="2026-12-22T00:00:00Z")
        # a full refresh (prev_path set, here unreadable) calls the plugin
        # even when its data is young
        second = []
        run_phase(conn, tmp_path, prev_path=tmp_path / "not-here.db",
                  built_at="2026-12-22T01:00:00Z", messages=second)
        assert any("called" in m for m in second)
        assert store.get_source_row(conn, "freshr")["updated_at"] == (
            "2026-12-22T01:00:00Z"
        )
    finally:
        conn.close()


def test_data_just_old_enough_runs_again(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_rows:FreshRows")
    mod("tpmod_fresh_rows", FRESH_ROWS_CODE)
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, built_at="2026-12-22T00:00:00Z")
        # exactly 168 h old: not younger any more, the plugin runs
        second = []
        run_phase(conn, tmp_path, built_at="2026-12-29T00:00:00Z",
                  messages=second)
        assert any("called" in m for m in second)
        assert store.get_source_row(conn, "freshr")["updated_at"] == (
            "2026-12-29T00:00:00Z"
        )
    finally:
        conn.close()


def test_version_change_runs_a_fresh_plugin(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_v1:FreshRows")
    mod("tpmod_fresh_v1", FRESH_ROWS_CODE)
    conn = build_conn(tmp_path)
    try:
        run_phase(conn, tmp_path, built_at="2026-12-22T00:00:00Z")
        # the same plugin at version 2: the young data is of another
        # version, so it runs
        code_v2 = FRESH_ROWS_CODE.replace(
            '    refresh_hours = 168',
            '    version = 2\n    refresh_hours = 168',
        )
        monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_v2:FreshRows")
        mod("tpmod_fresh_v2", code_v2)
        second = []
        run_phase(conn, tmp_path, built_at="2026-12-22T01:00:00Z",
                  messages=second)
        assert any("called" in m for m in second)
        assert store.get_source_row(conn, "freshr")["version"] == 2
    finally:
        conn.close()


def test_stale_or_new_source_is_not_fresh(tmp_path, monkeypatch, mod):
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_rows:FreshRows")
    mod("tpmod_fresh_rows", FRESH_ROWS_CODE)
    conn = build_conn(tmp_path)
    try:
        # a source row that is not ok, or with no row at all, is never fresh
        store.set_source_row(
            conn, "freshr", "{}", 1, "stale", "2026-12-22T00:00:00Z", 1, None,
        )
        first = []
        run_phase(conn, tmp_path, built_at="2026-12-22T01:00:00Z",
                  messages=first)
        assert any("called" in m for m in first)  # stale: it ran
        assert store.get_source_row(conn, "freshr")["status"] == "ok"
    finally:
        conn.close()


def test_nvd_plugins_are_not_skipped_by_refresh_hours(tmp_path, monkeypatch,
                                                      mod):
    # the skip covers the plugins with their own download; an nvd_values
    # plugin's per-year hashes decide, whatever refresh_hours says
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_fresh_nvd:FreshNvd")
    mod("tpmod_fresh_nvd", FRESH_NVD_CODE)
    conn = build_conn(tmp_path)
    try:
        # young, ok, same version: fresh for the skip rule ...
        store.set_source_row(
            conn, "freshn", "{}", 1, "ok", "2026-12-22T00:00:00Z", 5, None,
        )
        # ... but the nvd_values plugin still runs (no year to process here,
        # so it just finalises: its updated_at becomes built_at)
        run_phase(conn, tmp_path, built_at="2026-12-22T05:00:00Z")
        assert store.get_source_row(conn, "freshn")["updated_at"] == (
            "2026-12-22T05:00:00Z"
        )
    finally:
        conn.close()


def test_records_plugin_through_refresh_and_fast_skip(tmp_path, monkeypatch,
                                                      mod):
    # end to end: a records plugin in a real refresh, then a fast refresh
    # that skips it because its data is younger than refresh_hours
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    code = """
import cve_prioritizer_lib.plugins as plugins


class RecE2E(plugins.Plugin):
    id = "rece"
    name = "Records e2e"
    records = ("packages",)
    refresh_hours = 168

    def record_rows(self, ctx):
        ctx.log("called")
        yield "packages", "CVE-2024-0001", "npm", "left-pad"
        yield "packages", "CVE-2024-0001", "PyPI", "requests"
"""
    mod("tpmod_rec_e2e", code)
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_e2e:RecE2E")
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    logs1 = []
    summary1 = refresh.refresh(tmp_path, session=feeds.build(),
                               log=logs1.append)
    assert summary1["plugin_cves"] == {"rece": 1}
    assert any("called" in m for m in logs1)  # it ran the first time
    conn = store.open_read(current_db(tmp_path))
    try:
        built1 = store.get_meta(conn)["built_at"]
        row = store.get_source_row(conn, "rece")
        assert row["status"] == "ok"
        assert row["cves"] == 1
        manifest = json.loads(row["manifest"])
        assert manifest["records"] == [
            {"id": "packages", "label": "Package names"}
        ]
    finally:
        conn.close()

    logs2 = []
    summary2 = refresh.refresh(tmp_path, session=feeds.build(),
                               log=logs2.append)
    assert summary2["fast"] is True
    assert summary2["plugin_cves"] == {"rece": 1}
    # the second refresh skipped the plugin: it was not called, and its
    # data was kept
    assert not any("called" in m for m in logs2)
    assert any("kept" in m for m in logs2)
    conn = store.open_read(current_db(tmp_path))
    try:
        row = store.get_source_row(conn, "rece")
        assert row["updated_at"] == built1  # not rewritten
        found = store.records(conn, "packages", ["CVE-2024-0001"])
        assert sorted(found["CVE-2024-0001"]) == [
            ("PyPI", "requests"), ("npm", "left-pad"),
        ]
    finally:
        conn.close()


# ---------------------------------------------------------------- the read side


def test_records_read_side(tmp_path):
    conn = build_conn(tmp_path)
    try:
        store.insert_records(conn, [
            ("s1", "packages", "CVE-2024-0001", "npm", "a"),
            ("s1", "packages", "CVE-2024-0001", "PyPI", "b"),
            ("s1", "packages", "CVE-2024-0002", "npm", "c"),
            ("s2", "packages", "CVE-2024-0001", "Go", "d"),
        ])
        conn.commit()
        assert store.records_present(conn) is True
        found = store.records(conn, "packages", ["CVE-2024-0001"])
        assert sorted(found["CVE-2024-0001"]) == [
            ("Go", "d"), ("PyPI", "b"), ("npm", "a"),
        ]
        assert store.records(conn, "packages", ["CVE-2024-9999"]) == {}
        assert store.records(conn, "no_kind", ["CVE-2024-0001"]) == {}
        assert store.count_source_records(conn, "s1") == 2
        assert store.count_source_records(conn, "nobody") == 0
        assert store.source_has_data(conn, "s1") is True
        store.delete_source_records(conn, "s1")
        conn.commit()
        assert store.count_source_records(conn, "s1") == 0
        assert store.source_has_data(conn, "s1") is False
        assert store.records(conn, "packages", ["CVE-2024-0001"]) == {
            "CVE-2024-0001": [("Go", "d")],
        }
    finally:
        conn.close()


def test_records_read_is_chunked(tmp_path):
    conn = build_conn(tmp_path)
    try:
        ids = [f"CVE-2024-{i:04d}" for i in range(600)]
        store.insert_records(conn, [
            ("s", "packages", cve, "npm", f"pkg-{i}")
            for i, cve in enumerate(ids)
        ])
        conn.commit()
        found = store.records(conn, "packages", ids)
        assert len(found) == 600
        assert found["CVE-2024-0599"] == [("npm", "pkg-599")]
    finally:
        conn.close()


def test_records_without_the_table(tmp_path):
    # a snapshot from before records: the read side works with fewer records
    conn = build_conn(tmp_path)
    try:
        conn.execute("DROP TABLE source_records")
        conn.commit()
        assert store.records_present(conn) is False
        assert store.records(conn, "packages", ["CVE-2024-0001"]) == {}
        assert store.count_source_records(conn, "s") == 0
        assert store.source_has_data(conn, "s") is False
    finally:
        conn.close()


def test_seed_source_records_from(tmp_path):
    conn1 = build_conn(tmp_path, "prev.db")
    conn2 = build_conn(tmp_path, "next.db")
    try:
        store.insert_records(conn1, [
            ("s1", "packages", "CVE-2024-0001", "npm", "a"),
            ("s2", "packages", "CVE-2024-0001", "npm", "b"),
        ])
        conn1.commit()
        store.seed_source_records_from(conn1, conn2, "s1")
        conn2.commit()
        found = store.records(conn2, "packages", ["CVE-2024-0001"])
        assert found == {"CVE-2024-0001": [("npm", "a")]}  # only s1
    finally:
        conn1.close()
        conn2.close()


def test_seed_previous_copies_records(tmp_path, monkeypatch, mod):
    # a full build seeds the records of the sources it knows
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_rec_ok:RecTest")
    mod("tpmod_rec_ok", RECORDS_OK_CODE.replace("N", "2"))
    prev = build_conn(tmp_path, "prev.db")
    try:
        run_phase(prev, tmp_path)
        assert store.count_source_records(prev, "recp") == 2
    finally:
        prev.close()

    monkeypatch.setenv("THREAT_PLUGINS", "")
    fresh = build_conn(tmp_path, "fresh.db")
    try:
        runner._seed_previous(
            fresh, tmp_path / "prev.db", {"recp"}, set(),
            lambda message: None,
        )
        fresh.commit()
        found = store.records(fresh, "packages",
                              ["CVE-2024-0000", "CVE-2024-0001"])
        assert len(found) == 2
    finally:
        fresh.close()


# ---------------------------------------------------------------- download options


URL = "https://example.com/all.zip"


def test_download_name_keeps_colliding_urls_apart(tmp_path):
    session = FakeSession({
        "https://example.com/npm/all.zip": b"npm",
        "https://example.com/pypi/all.zip": b"pypi",
    })
    cache = tmp_path / "cache"
    first = sources.download("https://example.com/npm/all.zip", cache,
                             session=session, use_cache=False,
                             name="npm-all.zip")
    second = sources.download("https://example.com/pypi/all.zip", cache,
                              session=session, use_cache=False,
                              name="pypi-all.zip")
    assert first.name == "npm-all.zip"
    assert second.name == "pypi-all.zip"
    assert first.read_bytes() == b"npm"
    assert second.read_bytes() == b"pypi"
    # without the option both URLs land on the same "all.zip"
    plain = sources.download("https://example.com/npm/all.zip",
                             tmp_path / "other", session=session,
                             use_cache=False)
    assert plain.name == "all.zip"


def test_download_name_is_flattened_to_one_file(tmp_path):
    session = FakeSession({URL: b"data"})
    path = sources.download(URL, tmp_path / "cache", session=session,
                            use_cache=False, name="../evil.zip")
    assert path.name == ".._evil.zip"
    assert path.parent == tmp_path / "cache"


def test_download_max_bytes(tmp_path):
    session = FakeSession({URL: b"x" * 50})
    with pytest.raises(sources.SourceError, match="exceeds"):
        sources.download(URL, tmp_path, session=session, use_cache=False,
                         max_bytes=10)
    path = sources.download(URL, tmp_path, session=session, use_cache=False,
                            max_bytes=50)
    assert path.read_bytes() == b"x" * 50


def test_download_etag_stores_and_reuses(tmp_path):
    session = EtagSession({URL: [
        EtagResponse(b"first", etag='"v1"'),
        EtagResponse(status_code=304),
    ]})
    path = sources.download(URL, tmp_path, session=session, use_cache=False,
                            etag=True)
    assert path.read_bytes() == b"first"
    sidecar = tmp_path / "all.zip.etag"
    assert sidecar.read_text(encoding="utf-8") == '"v1"'

    # the second download sends the ETag; a 304 keeps the cached file
    again = sources.download(URL, tmp_path, session=session, use_cache=False,
                             etag=True)
    assert session.calls[1] == {"If-None-Match": '"v1"'}
    assert again == path
    assert again.read_bytes() == b"first"
    assert sidecar.read_text(encoding="utf-8") == '"v1"'


def test_download_etag_changed_content(tmp_path):
    session = EtagSession({URL: [
        EtagResponse(b"first", etag='"v1"'),
        EtagResponse(b"second", etag='"v2"'),
    ]})
    sources.download(URL, tmp_path, session=session, use_cache=False,
                     etag=True)
    path = sources.download(URL, tmp_path, session=session, use_cache=False,
                            etag=True)
    assert session.calls[1] == {"If-None-Match": '"v1"'}
    assert path.read_bytes() == b"second"
    assert (tmp_path / "all.zip.etag").read_text(encoding="utf-8") == '"v2"'


def test_download_etag_dropped_when_the_server_sends_none(tmp_path):
    session = EtagSession({URL: [
        EtagResponse(b"first", etag='"v1"'),
        EtagResponse(b"second"),  # no ETag any more
    ]})
    sources.download(URL, tmp_path, session=session, use_cache=False,
                     etag=True)
    sources.download(URL, tmp_path, session=session, use_cache=False,
                     etag=True)
    assert session.calls[1] == {"If-None-Match": '"v1"'}
    assert not (tmp_path / "all.zip.etag").exists()


def test_download_etag_off_by_default(tmp_path):
    session = EtagSession({URL: [EtagResponse(b"data", etag='"v1"')]})
    sources.download(URL, tmp_path, session=session, use_cache=False)
    assert session.calls[0] == {}
    assert not (tmp_path / "all.zip.etag").exists()


def test_download_etag_no_conditional_request_without_a_file(tmp_path):
    # the sidecar alone is not enough: with the file gone, a full download
    # comes without If-None-Match
    session = EtagSession({URL: [
        EtagResponse(b"first", etag='"v1"'),
        EtagResponse(b"second", etag='"v2"'),
    ]})
    sources.download(URL, tmp_path, session=session, use_cache=False,
                     etag=True)
    (tmp_path / "all.zip").unlink()
    sources.download(URL, tmp_path, session=session, use_cache=False,
                     etag=True)
    assert session.calls[1] == {}
    assert (tmp_path / "all.zip").read_bytes() == b"second"


def test_download_keep_on_error_returns_the_last_good_file(tmp_path):
    session = FakeSession({URL: b"good"})
    path = sources.download(URL, tmp_path, session=session, use_cache=False)
    session.routes[URL] = ConnectionError("boom")
    again = sources.download(URL, tmp_path, session=session, use_cache=False,
                             keep_on_error=True)
    assert again == path
    assert again.read_bytes() == b"good"
    # without the option the same failure raises
    with pytest.raises(sources.SourceError):
        sources.download(URL, tmp_path, session=session, use_cache=False)


def test_download_keep_on_error_without_a_file_raises(tmp_path):
    session = FakeSession({URL: ConnectionError("boom")})
    with pytest.raises(sources.SourceError):
        sources.download(URL, tmp_path, session=session, use_cache=False,
                         keep_on_error=True)


def test_download_keep_on_error_also_on_404(tmp_path):
    session = FakeSession({URL: b"good"})
    path = sources.download(URL, tmp_path, session=session, use_cache=False)
    session.routes[URL] = FakeResponse(b"", status_code=404)
    again = sources.download(URL, tmp_path, session=session, use_cache=False,
                             keep_on_error=True)
    assert again == path
    # and without a cached file the 404 goes through
    with pytest.raises(sources.NotFoundError):
        sources.download(URL, tmp_path / "empty", session=session,
                         use_cache=False, keep_on_error=True)


def test_context_download_passes_the_general_options(tmp_path):
    session = EtagSession({URL: [EtagResponse(b"data", etag='"v1"')]})
    ctx = PluginContext("ctxp", tmp_path / "cache", session=session)
    path = ctx.download(URL, name="data.zip", etag=True)
    folder = tmp_path / "cache" / "plugins" / "ctxp"
    assert path == folder / "data.zip"
    assert path.read_bytes() == b"data"
    assert (folder / "data.zip.etag").read_text(encoding="utf-8") == '"v1"'


# ---------------------------------------------------------------- /sources records


def test_plugin_source_entry_lists_declared_records():
    row = {
        "id": "recp",
        "manifest": json.dumps({
            "id": "recp", "name": "Records", "description": "",
            "url": None, "licence": "", "version": 1, "metrics": [],
            "records": [{"id": "packages", "label": "Package names"}],
        }),
        "status": "ok", "updated_at": "2026-12-22T00:00:00Z", "cves": 2,
        "error": None,
    }
    entry = service._plugin_source_entry(row, None)
    assert entry["records"] == [{"id": "packages", "label": "Package names"}]


def test_plugin_source_entry_records_empty_and_tolerant():
    base = {
        "id": "rowp", "status": "ok",
        "updated_at": "2026-12-22T00:00:00Z", "cves": 1, "error": None,
    }
    # a manifest without records (a rows plugin, an old snapshot): []
    row = dict(base, manifest=json.dumps({"id": "rowp", "metrics": []}))
    assert service._plugin_source_entry(row, None)["records"] == []
    # garbage entries are dropped; a missing label falls back to the id
    row = dict(base, manifest=json.dumps({
        "id": "rowp", "metrics": [],
        "records": [{"id": "packages"}, "junk", {"label": "x"}, 5],
    }))
    assert service._plugin_source_entry(row, None)["records"] == [
        {"id": "packages", "label": "packages"},
    ]
