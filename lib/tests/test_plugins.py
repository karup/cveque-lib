"""Tests for the plugin interface (plugins/__init__.py) and loading (loader.py).

No network: downloads go through the fake session from conftest.
"""

import csv
import importlib
import sys
from pathlib import Path

import pytest
from .support import FakeSession

from cveque_lib import plugins, sources
from cveque_lib.plugins import Plugin, PluginContext, PluginError
from cveque_lib.plugins import clean_value, check_plugin, csv_source


# ---------------------------------------------------------------- helpers


def plugin_cls(pid="good", *, mid="score", mtype="number", rows=False,
               nvd=False, **attrs):
    """A Plugin subclass; give it exactly one method unless told otherwise."""
    namespace = {
        "id": pid,
        "name": "Good plugin",
        "metrics": (plugins.Metric(mid, "Score", mtype),),
    }
    if rows:
        namespace["rows"] = lambda self, ctx: iter(())
    if nvd:
        namespace["nvd_values"] = lambda self, cve: {}
    namespace.update(attrs)
    return type("TestPlugin", (Plugin,), namespace)


@pytest.fixture
def mod(tmp_path, monkeypatch):
    def _make(mod_name, code):
        (tmp_path / f"{mod_name}.py").write_text(code, encoding="utf-8")
        monkeypatch.syspath_prepend(str(tmp_path))
        importlib.invalidate_caches()
        return f"{mod_name}"
    yield _make
    for name in list(sys.modules):
        if name.startswith("tpmod_"):
            sys.modules.pop(name, None)


# ---------------------------------------------------------------- Metric / Plugin shape


def test_metric_defaults():
    metric = plugins.Metric("exploitation", "Exploitation", "category")
    assert metric.id == "exploitation"
    assert metric.label == "Exploitation"
    assert metric.type == "category"
    assert metric.help == ""
    assert metric.scale is None
    assert metric.values == ()


def test_plugin_base_class_defaults():
    assert Plugin.id == ""
    assert Plugin.name == ""
    assert Plugin.description == ""
    assert Plugin.url is None
    assert Plugin.licence == ""
    assert Plugin.version == 1
    assert Plugin.metrics == ()


# ---------------------------------------------------------------- check_plugin

GOOD_ROWS = (
    '    id = "good"\n'
    '    name = "Good"\n'
    '    metrics = (plugins.Metric("score", "Score", "number"),)\n'
    '    def rows(self, ctx): return iter(())'
)
GOOD_NVD = (
    '    id = "good"\n'
    '    name = "Good"\n'
    '    metrics = (plugins.Metric("score", "Score", "number"),)\n'
    '    def nvd_values(self, cve): return {}'
)


def test_check_plugin_accepts_rows_plugin(mod):
    mod_name = mod("tpmod_good1", "import cveque_lib.plugins as plugins\nclass P(plugins.Plugin):\n" + GOOD_ROWS)
    module = importlib.import_module(mod_name)
    check_plugin(module.P())  # must not raise


def test_check_plugin_accepts_nvd_plugin(mod):
    mod_name = mod("tpmod_good2", "import cveque_lib.plugins as plugins\nclass P(plugins.Plugin):\n" + GOOD_NVD)
    module = importlib.import_module(mod_name)
    check_plugin(module.P())  # must not raise


def test_check_plugin_rejects_bad_ids():
    for bad_id in ("", "a", "Abc", "1abc", "a-b", "a b", "a" * 33, "_abc", "ab cd"):
        with pytest.raises(PluginError):
            check_plugin(plugin_cls(bad_id, rows=True)())


def test_check_plugin_id_length_boundaries():
    check_plugin(plugin_cls("ab", rows=True)())          # 2 chars: ok
    check_plugin(plugin_cls("a" + "b" * 31, rows=True)())  # 32 chars: ok


def test_check_plugin_rejects_missing_name():
    with pytest.raises(PluginError, match="name"):
        check_plugin(plugin_cls("good", rows=True, name="")())


def test_check_plugin_rejects_zero_metrics():
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(rows=True, metrics=())())


def test_check_plugin_rejects_too_many_metrics():
    metrics = tuple(
        plugins.Metric(f"m{i}", f"Metric {i}", "number") for i in range(21)
    )
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(rows=True, metrics=metrics)())
    # 20 is fine
    check_plugin(plugin_cls(
        rows=True,
        metrics=tuple(plugins.Metric(f"m{i}", f"Metric {i}", "number") for i in range(20)),
    )())


def test_check_plugin_rejects_duplicate_metric_ids():
    with pytest.raises(PluginError, match="duplicate"):
        check_plugin(plugin_cls(
            rows=True,
            metrics=(plugins.Metric("aa", "A", "number"),
                     plugins.Metric("aa", "B", "number")),
        )())


def test_check_plugin_rejects_unknown_metric_type():
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(rows=True, mtype="boolean")())


def test_check_plugin_metric_ids_follow_the_same_rule():
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(rows=True, mid="Bad ID")())


def test_check_plugin_rejects_category_without_values():
    with pytest.raises(PluginError, match="values"):
        check_plugin(plugin_cls(rows=True, mtype="category")())


def test_check_plugin_accepts_category_with_values():
    check_plugin(plugin_cls(
        rows=True, mtype="category",
        metrics=(plugins.Metric("aa", "A", "category",
                                values=(("low", "Low"), ("high", "High"))),),
    )())


def test_check_plugin_rejects_long_label_and_help():
    with pytest.raises(PluginError, match="label"):
        check_plugin(plugin_cls(
            rows=True,
            metrics=(plugins.Metric("aa", "x" * 41, "number"),),
        )())
    with pytest.raises(PluginError, match="help"):
        check_plugin(plugin_cls(
            rows=True,
            metrics=(plugins.Metric("aa", "A", "number", help="x" * 201),),
        )())
    check_plugin(plugin_cls(
        rows=True,
        metrics=(plugins.Metric("aa", "x" * 40, "number", help="x" * 200),),
    )())


def test_check_plugin_rejects_non_https_url():
    with pytest.raises(PluginError, match="https"):
        check_plugin(plugin_cls(rows=True, url="http://example.com/x")())
    with pytest.raises(PluginError, match="https"):
        check_plugin(plugin_cls(rows=True, url="ftp://example.com/x")())
    check_plugin(plugin_cls(rows=True, url="https://example.com/x")())
    check_plugin(plugin_cls(rows=True, url=None)())


def test_check_plugin_rejects_both_methods():
    with pytest.raises(PluginError, match="exactly one"):
        check_plugin(plugin_cls(rows=True, nvd=True)())


def test_check_plugin_rejects_no_method():
    with pytest.raises(PluginError, match="exactly one"):
        check_plugin(plugin_cls()())


def test_check_plugin_rejects_non_metric_entries():
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(rows=True, metrics=("score",))())


def test_check_plugin_rejects_bad_scale():
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(
            rows=True,
            metrics=(plugins.Metric("aa", "A", "number", scale="sqrt"),),
        )())
    # scale only for number
    with pytest.raises(PluginError):
        check_plugin(plugin_cls(
            rows=True,
            metrics=(plugins.Metric("aa", "A", "category", scale="log",
                                    values=(("low", "Low"),)),),
        )())
    check_plugin(plugin_cls(
        rows=True,
        metrics=(plugins.Metric("aa", "A", "number", scale="log"),),
    )())


# ---------------------------------------------------------------- clean_value

NUM = plugins.Metric("n", "N", "number")
PCT = plugins.Metric("p", "P", "percent")
FLAG = plugins.Metric("f", "F", "flag")
DATE = plugins.Metric("d", "D", "date")
CAT = plugins.Metric("c", "C", "category", values=(("none", "None known"),))
TEXT = plugins.Metric("t", "T", "text")


def test_clean_value_none_is_no_value():
    for metric in (NUM, PCT, FLAG, DATE, CAT, TEXT):
        assert clean_value(metric, None) is None


def test_clean_number():
    assert clean_value(NUM, 3) == 3
    assert clean_value(NUM, 3.5) == 3.5
    assert clean_value(NUM, -2.5) == -2.5
    for bad in (True, False, "3", float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            clean_value(NUM, bad)


def test_clean_number_out_of_range_is_value_error_not_overflow():
    # 10**400 cannot become a float; 2**70 is outside the signed 64-bit
    # range SQLite stores. Both are one bad value (ValueError, skipped and
    # counted), never an OverflowError that would stop the whole refresh.
    for bad in (10**400, 2**70, 10**30, -(2**63) - 1):
        with pytest.raises(ValueError):
            clean_value(NUM, bad)
    with pytest.raises(ValueError):
        clean_value(PCT, 2**70)
    with pytest.raises(ValueError):
        clean_value(PCT, 10**400)
    # the boundaries of the signed 64-bit range are fine
    assert clean_value(NUM, 2**63 - 1) == 2**63 - 1
    assert clean_value(NUM, -(2**63)) == -(2**63)


def test_clean_percent():
    assert clean_value(PCT, 0) == 0
    assert clean_value(PCT, 0.5) == 0.5
    assert clean_value(PCT, 1) == 1
    for bad in (1.1, -0.1, True, "0.5", float("nan")):
        with pytest.raises(ValueError):
            clean_value(PCT, bad)


def test_clean_flag_is_bool_only():
    assert clean_value(FLAG, True) is True
    assert clean_value(FLAG, False) is False
    for bad in (1, 0, "yes", "true", "1"):
        with pytest.raises(ValueError):
            clean_value(FLAG, bad)


def test_clean_date_must_be_a_real_yyyy_mm_dd():
    assert clean_value(DATE, "2026-12-22") == "2026-12-22"
    for bad in ("2026-02-30", "2026-1-2", "2026-12-22T00:00:00", "22.12.2026",
                "", 20261222, "2026-13-01"):
        with pytest.raises(ValueError):
            clean_value(DATE, bad)


def test_clean_category_must_be_one_of_its_values():
    assert clean_value(CAT, "none") == "none"
    for bad in ("active", "", 5, None):
        if bad is None:
            assert clean_value(CAT, None) is None
            continue
        with pytest.raises(ValueError):
            clean_value(CAT, bad)


def test_clean_text_rules():
    assert clean_value(TEXT, "  hi  ") == "hi"
    assert clean_value(TEXT, "a\x00b\x1fc") == "abc"
    assert clean_value(TEXT, "a\x7fb") == "ab"
    with pytest.raises(ValueError):
        clean_value(TEXT, "")
    with pytest.raises(ValueError):
        clean_value(TEXT, "   ")
    with pytest.raises(ValueError):
        clean_value(TEXT, 5)
    assert len(clean_value(TEXT, "x" * 250)) == 200
    # unpaired surrogates are replaced, like service.utf8_safe does
    assert clean_value(TEXT, "\ud800x") == "\ufffdx"


# ---------------------------------------------------------------- PluginContext


def test_context_download_goes_to_its_own_folder(tmp_path):
    cache = tmp_path / "cache"
    session = FakeSession({"https://example.com/data.json": b"payload"})
    ctx = PluginContext("myplug", cache, session=session)
    path = ctx.download("https://example.com/data.json")
    assert path == cache / "plugins" / "myplug" / "data.json"
    assert path.read_bytes() == b"payload"


def test_context_download_refuses_non_https(tmp_path):
    ctx = PluginContext("myplug", tmp_path / "cache")
    with pytest.raises(sources.SourceError):
        ctx.download("http://example.com/data.json")


def test_context_download_never_uses_a_cached_copy(tmp_path):
    cache = tmp_path / "cache"
    session = FakeSession({"https://example.com/data.json": b"one"})
    ctx = PluginContext("myplug", cache, session=session)
    ctx.download("https://example.com/data.json")
    ctx.download("https://example.com/data.json")
    assert len(session.url_calls("data.json")) == 2  # downloaded twice


def test_context_log_forwards(tmp_path):
    lines = []
    ctx = PluginContext("myplug", tmp_path, log=lines.append)
    ctx.log("hello")
    assert lines == ["hello"]


def test_context_download_uses_the_size_limit(tmp_path, monkeypatch):
    # sources.download enforces MAX_DOWNLOAD_BYTES; the context must keep
    # it. Patch the limit instead of writing 500 MB (that one test alone
    # took 24 s of the suite).
    monkeypatch.setattr(sources, "MAX_DOWNLOAD_BYTES", 16)
    session = FakeSession({"https://example.com/big.bin": b"x" * 17})
    ctx = PluginContext("myplug", tmp_path / "cache", session=session)
    with pytest.raises(sources.SourceError):
        ctx.download("https://example.com/big.bin")


# ---------------------------------------------------------------- loader: spec parsing


def test_parse_specs_splits_and_strips():
    from cveque_lib.plugins import loader

    assert loader.parse_specs("a, b ,, c") == ("a", "b", "c")
    assert loader.parse_specs("") == ()
    assert loader.parse_specs("   ") == ()
    assert loader.parse_specs("nvd_extra") == ("nvd_extra",)
    assert loader.parse_specs("mypkg.mod:MyClass") == ("mypkg.mod:MyClass",)


def test_default_is_nvd_extra_and_osv():
    from cveque_lib.plugins import loader

    assert loader.DEFAULT_PLUGINS == "nvd_extra,osv"
    assert loader.read_specs_env({}) == ("nvd_extra", "osv")
    assert loader.read_specs_env({"THREAT_PLUGINS": ""}) == ()
    assert loader.read_specs_env({"THREAT_PLUGINS": "nvd_extra,metasploit"}) == (
        "nvd_extra", "metasploit",
    )


# ---------------------------------------------------------------- loader: shipped plugins


def test_shipped_dictionary_is_fixed():
    from cveque_lib.plugins import loader

    assert set(loader.SHIPPED) == {"nvd_extra", "metasploit", "osv"}
    for spec in loader.SHIPPED:
        module_path, class_name = loader.SHIPPED[spec]
        assert isinstance(module_path, str) and isinstance(class_name, str)


def test_load_shipped_plugins_without_network():
    from cveque_lib.plugins import loader

    lines = []
    loaded, _failed = loader.resolve_specs(
        ("nvd_extra", "metasploit", "osv"), log=lines.append,
    )
    found = [plugin for _spec, plugin in loaded]
    assert [p.id for p in found] == ["nvd_extra", "metasploit", "osv"]
    assert lines == []
    assert all(isinstance(p, Plugin) for p in found)
    # the instances pass check_plugin
    for plugin in found:
        check_plugin(plugin)


def test_shipped_nvd_extra_metadata():
    from cveque_lib.plugins import loader

    loaded, _failed = loader.resolve_specs(("nvd_extra",))
    _spec, plugin = loaded[0]
    assert plugin.name == "CISA assessment and links"
    assert plugin.version == 2  # task 68: the exploit_public metric is new
    metric_ids = {m.id for m in plugin.metrics}
    assert metric_ids == {"exploitation", "automatable", "impact", "exploit_link",
                          "patch_link", "network", "weakness", "exploit_public"}
    assert all(isinstance(m, plugins.Metric) for m in plugin.metrics)


def test_shipped_osv_metadata():
    from cveque_lib.plugins import loader

    loaded, _failed = loader.resolve_specs(("osv",))
    _spec, plugin = loaded[0]
    assert plugin.name == "OSV package names"
    assert plugin.url == "https://osv.dev"
    assert plugin.version == 1
    assert plugin.metrics == ()  # records only
    assert plugin.records == ("packages",)
    assert plugin.refresh_hours == 168  # at most once in 7 days


# ---------------------------------------------------------------- loader: failures


def test_load_unknown_plain_name_logs_and_continues(tmp_path):
    from cveque_lib.plugins import loader

    lines = []
    loaded, _failed = loader.resolve_specs(
        ("no_such_plugin_xyz",), log=lines.append,
    )
    assert loaded == []
    assert len(lines) == 1 and "no_such_plugin_xyz" in lines[0]


def test_load_import_failure_logs_and_continues(tmp_path, mod):
    from cveque_lib.plugins import loader

    mod_name = mod("tpmod_broken", "raise RuntimeError('cannot import')\n")
    lines = []
    loaded, _failed = loader.resolve_specs(
        (mod_name + ":Whatever",), log=lines.append,
    )
    assert loaded == []
    assert len(lines) == 1 and "tpmod_broken" in lines[0]


def test_load_check_failure_logs_and_continues(tmp_path, mod):
    from cveque_lib.plugins import loader

    code = (
        "import cveque_lib.plugins as plugins\n"
        "class Bad(plugins.Plugin):\n"
        "    id = 'badid'\n"
        "    name = ''\n"
        "    metrics = (plugins.Metric('aa', 'A', 'number'),)\n"
        "    def rows(self, ctx): return iter(())\n"
    )
    mod_name = mod("tpmod_badcheck", code)
    lines = []
    loaded, _failed = loader.resolve_specs(
        (mod_name + ":Bad",), log=lines.append,
    )
    assert loaded == []
    assert len(lines) == 1


def test_load_rejects_reserved_ids(tmp_path, mod):
    from cveque_lib.plugins import loader

    for reserved in ("nvd", "epss", "kev", "csv_mine"):
        mod_name = mod(f"tpmod_res_{reserved.replace('_', 'x')}",
                       f"import cveque_lib.plugins as plugins\n"
                       f"class P(plugins.Plugin):\n"
                       f"    id = '{reserved}'\n"
                       f"    name = 'P'\n"
                       f"    metrics = (plugins.Metric('aa', 'A', 'number'),)\n"
                       f"    def rows(self, ctx): return iter(())\n")
        lines = []
        loaded, _failed = loader.resolve_specs(
            (mod_name + ":P",), log=lines.append,
        )
        assert loaded == []
        assert len(lines) == 1 and reserved in lines[0]


def test_load_duplicate_ids_keep_the_first(tmp_path, mod):
    from cveque_lib.plugins import loader

    code = (
        "import cveque_lib.plugins as plugins\n"
        "class P(plugins.Plugin):\n"
        "    id = 'same'\n"
        "    name = 'P'\n"
        "    metrics = (plugins.Metric('aa', 'A', 'number'),)\n"
        "    def rows(self, ctx): return iter(())\n"
    )
    mod_name = mod("tpmod_dup", code)
    lines = []
    module = importlib.import_module(mod_name)
    sys.modules[mod_name] = module  # the fixture pops it later
    loaded, _failed = loader.resolve_specs(
        (mod_name + ":P", mod_name + ":P"), log=lines.append,
    )
    found = [plugin for _spec, plugin in loaded]
    assert len(found) == 1 and found[0].id == "same"
    assert len(lines) == 1


def test_load_package_module_class_spec(tmp_path, mod):
    from cveque_lib.plugins import loader

    code = (
        "import cveque_lib.plugins as plugins\n"
        "class Owner(plugins.Plugin):\n"
        "    id = 'owners'\n"
        "    name = 'Asset owner'\n"
        "    metrics = (plugins.Metric('owner', 'Owner', 'text'),)\n"
        "    def rows(self, ctx): return iter(())\n"
    )
    mod_name = mod("tpmod_pkg", code)
    loaded, _failed = loader.resolve_specs((mod_name + ":Owner",))
    found = [plugin for _spec, plugin in loaded]
    assert len(found) == 1
    assert found[0].id == "owners" and found[0].name == "Asset owner"


def test_load_empty_list_is_no_plugins():
    from cveque_lib.plugins import loader

    assert loader.resolve_specs(()) == ([], [])


# ---------------------------------------------------------------- THREAT_PLUGINS config


def test_settings_plugins_default_and_parsing():
    from cveque_lib.config import Settings, load_settings

    assert Settings().plugins == ("nvd_extra", "osv")
    assert load_settings({}).plugins == ("nvd_extra", "osv")
    assert load_settings({"THREAT_PLUGINS": ""}).plugins == ()
    assert load_settings({"THREAT_PLUGINS": "nvd_extra, metasploit"}).plugins == (
        "nvd_extra", "metasploit",
    )


@pytest.mark.parametrize("value", [
    "foo/bar", ":B", "a.b:", "a..b:C", "a b", "a;b:C", "a.b:C:D", "1abc",
    "a b:C",
])
def test_settings_plugins_bad_forms_raise_config_error(value):
    from cveque_lib.config import ConfigError, load_settings

    with pytest.raises(ConfigError) as exc_info:
        load_settings({"THREAT_PLUGINS": value})
    assert "THREAT_PLUGINS" in str(exc_info.value)
    assert "allowed" in str(exc_info.value)


def test_settings_plugins_good_forms():
    from cveque_lib.config import load_settings

    assert load_settings({"THREAT_PLUGINS": "a.b:C"}).plugins == ("a.b:C",)
    assert load_settings({"THREAT_PLUGINS": "my_pkg.mod_x:Cls_1"}).plugins == (
        "my_pkg.mod_x:Cls_1",
    )


def test_refresh_command_exits_2_on_bad_plugins_one_line(monkeypatch, capsys):
    from cveque_lib import refresh as refresh_module

    monkeypatch.setenv("THREAT_PLUGINS", "foo/bar")
    code = refresh_module.main([])
    assert code == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "THREAT_PLUGINS" in lines[0]


# The server command's exit on a bad THREAT_PLUGINS is covered in the API
# suite's test_settings.py, where the server __main__ lives.


# ---------------------------------------------------------------- CSV parsing


def csv_file(tmp_path, name, content):
    custom = tmp_path / "custom"
    custom.mkdir(exist_ok=True)
    path = custom / name
    data = content.encode("utf-8") if isinstance(content, str) else content
    path.write_bytes(data)
    return path


UTF8_MESSAGE = 'file is not UTF-8 (in Excel save as "CSV UTF-8")'


def test_csv_separator_chosen_from_the_header(tmp_path):
    # comma, semicolon and tab all work; the first cell must be "cve"
    for text, expected in [
        ("cve,Owner\nCVE-2024-0001,Acme\n", {"owner": "Acme"}),
        ("cve;Owner\nCVE-2024-0001;Acme\n", {"owner": "Acme"}),
        ("cve\tOwner\nCVE-2024-0001\tAcme\n", {"owner": "Acme"}),
    ]:
        path = csv_file(tmp_path, "a.csv", text)
        metrics, rows, stats = csv_source.parse_csv(path)
        assert [m.id for m in metrics] == ["owner"]
        assert list(rows) == [("CVE-2024-0001", expected)]
        assert stats["rows"] == 1


def test_csv_quoted_header_cell_still_works(tmp_path):
    path = csv_file(tmp_path, "a.csv", '"cve",Owner\nCVE-2024-0001,Acme\n')
    metrics, rows, stats = csv_source.parse_csv(path)
    assert list(rows) == [("CVE-2024-0001", {"owner": "Acme"})]


def test_csv_no_usable_separator_message(tmp_path):
    # a space is no separator: the first column is not "cve" with one of
    # comma, semicolon or tab
    path = csv_file(tmp_path, "a.csv", "cve Owner\nCVE-2024-0001 Acme\n")
    with pytest.raises(csv_source.CsvError) as exc:
        csv_source.parse_csv(path)
    assert str(exc.value) == (
        "first column must be cve (separator: comma, semicolon or tab)"
    )


def test_csv_first_column_must_be_cve(tmp_path):
    path = csv_file(tmp_path, "a.csv", "id,Owner\nCVE-2024-0001,Acme\n")
    with pytest.raises(csv_source.CsvError) as exc:
        csv_source.parse_csv(path)
    assert "first column must be cve" in str(exc.value)


def test_csv_decimal_comma_only_in_a_semicolon_file(tmp_path):
    path = csv_file(
        tmp_path, "a.csv",
        "cve;Cost:number;Rate:percent\nCVE-2024-0001;1,5;0,5\n",
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    assert list(rows) == [("CVE-2024-0001", {"cost": 1.5, "rate": 0.5})]
    assert stats["bad_values"] == 0


def test_csv_decimal_comma_is_bad_in_a_comma_file(tmp_path):
    # "1,5" quoted in a comma file stays a bad value (it could mean 1500)
    path = csv_file(
        tmp_path, "a.csv", 'cve,Cost:number\nCVE-2024-0001,"1,5"\n',
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    list(rows)
    assert stats["bad_values"] == 1


def test_csv_decimal_comma_is_bad_in_a_tab_file(tmp_path):
    path = csv_file(
        tmp_path, "a.csv", "cve\tCost:number\nCVE-2024-0001\t\"1,5\"\n",
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    list(rows)
    assert stats["bad_values"] == 1


def test_csv_european_thousands_form_is_bad(tmp_path):
    # 1.234,5 is not a number even in a semicolon file
    path = csv_file(
        tmp_path, "a.csv", "cve;Cost:number\nCVE-2024-0001;1.234,5\n",
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    list(rows)
    assert stats["bad_values"] == 1


def test_csv_not_utf8_in_the_header(tmp_path):
    path = csv_file(tmp_path, "a.csv", b"cve,\xff Owner\n")
    with pytest.raises(csv_source.CsvError) as exc:
        csv_source.parse_csv(path)
    assert str(exc.value) == UTF8_MESSAGE


def test_csv_not_utf8_in_the_middle(tmp_path):
    # a valid header and many valid rows, then a bad byte: the file is not
    # UTF-8 and the message names the encoding, wherever it surfaces
    lines = ["cve,Owner\n"]
    lines += [f"CVE-2024-{i:04d},Owner{i}\n" for i in range(600)]
    data = "".join(lines).encode("utf-8") + b"CVE-2024-0999,\xff\n"
    path = csv_file(tmp_path, "a.csv", data)
    with pytest.raises(csv_source.CsvError) as exc:
        metrics, rows, stats = csv_source.parse_csv(path)
        list(rows)
    assert str(exc.value) == UTF8_MESSAGE


def test_csv_cell_over_the_limit(tmp_path):
    limit = csv.field_size_limit()
    path = csv_file(
        tmp_path, "a.csv",
        "cve,Owner\nCVE-2024-0001," + "x" * (limit + 1) + "\n",
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    with pytest.raises(csv_source.CsvError) as exc:
        list(rows)
    assert str(exc.value) == "a cell is too long"


def test_csv_header_only_has_no_rows(tmp_path):
    path = csv_file(tmp_path, "a.csv", "cve,Owner\n")
    metrics, rows, stats = csv_source.parse_csv(path)
    with pytest.raises(csv_source.CsvError) as exc:
        list(rows)
    assert str(exc.value) == "file has no rows"


def test_csv_every_row_an_invalid_cve_id(tmp_path):
    path = csv_file(
        tmp_path, "a.csv", "cve,Owner\nnot-a-cve,Acme\nalso-bad,Globex\n",
    )
    metrics, rows, stats = csv_source.parse_csv(path)
    with pytest.raises(csv_source.CsvError) as exc:
        list(rows)
    assert str(exc.value) == "no valid CVE id"


def test_csv_file_outside_the_custom_folder_is_refused(tmp_path, monkeypatch):
    # a link to a place outside custom/ is not opened; resolve is patched
    # because Windows may not allow creating symlinks
    custom = tmp_path / "custom"
    custom.mkdir()
    path = custom / "a.csv"
    path.write_bytes(b"cve,Owner\nCVE-2024-0001,Acme\n")
    real_resolve = Path.resolve

    def fake_resolve(self, *args, **kwargs):
        if self.name == "a.csv":
            return tmp_path / "elsewhere" / "a.csv"
        return real_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    with pytest.raises(csv_source.CsvError) as exc:
        csv_source.parse_csv(path, custom_dir=custom)
    assert str(exc.value) == "file is outside the custom folder"


def test_csv_file_inside_the_custom_folder_is_kept(tmp_path):
    custom = tmp_path / "custom"
    custom.mkdir()
    path = custom / "a.csv"
    path.write_bytes(b"cve,Owner\nCVE-2024-0001,Acme\n")
    metrics, rows, stats = csv_source.parse_csv(path, custom_dir=custom)
    assert list(rows) == [("CVE-2024-0001", {"owner": "Acme"})]