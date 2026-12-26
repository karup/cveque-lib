"""The README example plugin is a test file too, so it keeps working.

The example in README.md ("Add your own data" > "A Python plugin") is
extracted, executed and run against a small data file; if the README
example breaks, this test fails.
"""

import re
import sys
from pathlib import Path

from cveque_lib import plugins
from cveque_lib.plugins import loader

README = Path(__file__).resolve().parent.parent.parent / "README.md"


def example_code() -> str:
    text = README.read_text(encoding="utf-8")
    parts = text.split("## Add your own data")
    assert len(parts) == 2, "README has no 'Add your own data' section"
    match = re.search(r"```python\n(.*?)```", parts[1], re.DOTALL)
    assert match is not None, "the section has no python example"
    return match.group(1)


def test_readme_example_plugin_works(tmp_path, monkeypatch):
    code = example_code()
    namespace = {"__name__": "readme_example"}
    exec(compile(code, "README.md", "exec"), namespace)
    plugin = namespace["OwnerPlugin"]()

    # the example passes the interface rules
    plugins.check_plugin(plugin)
    assert plugin.id == "owners"
    assert plugin.name == "Asset owner"
    assert plugin.version == 1

    # and it yields what the README says it yields
    monkeypatch.chdir(tmp_path)
    (tmp_path / "owners.txt").write_text(
        "CVE-2021-44228: Finance\n CVE-2024-3094 : Operations \n",
        encoding="utf-8",
    )
    lines = []

    class Ctx:
        def log(self, text):
            lines.append(text)

    rows = list(plugin.rows(Ctx()))
    assert rows == [
        ("CVE-2021-44228", {"owner": "Finance"}),
        ("CVE-2024-3094", {"owner": "Operations"}),
    ]
    assert lines  # the example logs through ctx

    # every value fits its metric
    metric = plugin.metrics[0]
    for _cve_id, values in rows:
        assert plugins.clean_value(metric, values["owner"]) == values["owner"]


def test_readme_example_plugin_loads_by_spec(tmp_path, monkeypatch):
    # the example also loads as a package.module:ClassName spec
    (tmp_path / "owners.py").write_text(example_code(), encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    import importlib

    importlib.invalidate_caches()
    try:
        loaded, _failed = loader.resolve_specs(("owners:OwnerPlugin",))
        found = [plugin for _spec, plugin in loaded]
        assert len(found) == 1
        assert found[0].id == "owners"
    finally:
        sys.modules.pop("owners", None)
