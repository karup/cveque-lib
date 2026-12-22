"""The README library example is a test file too, so it keeps working.

The example in README.md ("Use the library") is extracted and executed;
the download is replaced by the fake session of the test support, so the
example runs against a small snapshot without the network.
"""

import re
from pathlib import Path

from cve_prioritizer_lib import Library
from cve_prioritizer_lib import refresh as refresh_module

from .support import FakeFeeds

README = Path(__file__).resolve().parent.parent.parent / "README.md"


def example_code() -> str:
    text = README.read_text(encoding="utf-8")
    parts = text.split("## Use the library")
    assert len(parts) == 2, "README has no 'Use the library' section"
    match = re.search(r"```python\n(.*?)```", parts[1], re.DOTALL)
    assert match is not None, "the section has no python example"
    return match.group(1)


def test_readme_library_example(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # the example's data_dir="data" lands here
    monkeypatch.setattr(refresh_module, "FULL_BUILD_START_YEAR", 2021)

    feeds = FakeFeeds()
    feeds.years = {2021: ["CVE-2021-44228"]}

    def fake_refresh(self, log=None):
        return refresh_module.refresh(
            str(self.settings.data_dir), session=feeds.build(), log=log
        )

    monkeypatch.setattr(Library, "refresh", fake_refresh)

    namespace = {"__name__": "readme_example"}
    exec(compile(example_code(), "README.md", "exec"), namespace)

    out = capsys.readouterr().out
    # the refresh ran, and the score printed one row for the CVE
    assert "CVE-2021-44228" in out
    assert "P1+" in out  # the fixture CVE is in the KEV catalogue