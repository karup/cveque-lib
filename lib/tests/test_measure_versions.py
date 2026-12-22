"""The version-measurement tool's own logic, no snapshot and no network.

`tools/measure_versions.py` samples three versions from each product's rows and
asks the public lookup what they answer. These tests pin the parts that do not
need a snapshot: how the three versions are picked from the rows, how one
lookup system answer becomes affected/maybe/no, and how the report counts the
totals and flags the products over the maybe share. No network, no real data.
"""

import importlib.util
from pathlib import Path

import pytest

_TOOLS = Path(__file__).resolve().parent.parent.parent / "tools" / "measure_versions.py"


def _load():
    spec = importlib.util.spec_from_file_location("measure_versions", _TOOLS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mv = _load()


# ------------------------------------------------------------ sample_versions


def test_sample_versions_picks_old_middle_new():
    rows = [
        {"version": "", "start": "1.0", "end": "1.5"},
        {"version": "", "start": "2.0", "end": "2.9"},
        {"version": "", "start": "3.0", "end": "3.5"},
        {"version": "", "start": "4.0", "end": "4.9"},
    ]
    # eight distinct texts; the first, the middle and the last are taken
    assert mv.sample_versions(rows) == ["1.0", "3.0", "4.9"]


def test_sample_versions_orders_by_numbers_not_text():
    # "10" must come after "9", not after "1" as text would sort it
    rows = [
        {"version": "9", "start": "", "end": ""},
        {"version": "10", "start": "", "end": ""},
        {"version": "2", "start": "", "end": ""},
    ]
    assert mv.sample_versions(rows) == ["2", "9", "10"]


def test_sample_versions_fewer_than_three_gives_what_there_is():
    assert mv.sample_versions([{"version": "1.2", "start": "", "end": ""}]) \
        == ["1.2"]
    assert mv.sample_versions([
        {"version": "1.2", "start": "", "end": ""},
        {"version": "1.3", "start": "", "end": ""},
    ]) == ["1.2", "1.3"]


def test_sample_versions_skips_star_and_empty():
    rows = [
        {"version": "*", "start": "", "end": ""},
        {"version": "", "start": "", "end": ""},
        {"version": "1.0", "start": "", "end": ""},
    ]
    assert mv.sample_versions(rows) == ["1.0"]


def test_sample_versions_no_versions_is_empty():
    assert mv.sample_versions([{"version": "", "start": "", "end": ""}]) == []


# ------------------------------------------------------------ the verdict


def test_verdict_version_form_unknown_is_maybe_version_form():
    system = {"version_form": "unknown", "affected": [], "maybe": []}
    assert mv._verdict(system) == ("maybe", "version form")


def test_verdict_affected_wins_over_maybe():
    system = {
        "version_form": "ok",
        "affected": [{"cve": "CVE-2025-00001"}],
        "maybe": [{"cve": "CVE-2025-00002", "why": "update"}],
    }
    assert mv._verdict(system) == ("affected", None)


def test_verdict_maybe_carries_the_lookup_reason():
    system = {
        "version_form": "ok",
        "affected": [],
        "maybe": [{"cve": "CVE-2025-00001", "why": "platform"}],
    }
    assert mv._verdict(system) == ("maybe", "platform")


def test_verdict_nothing_listed_is_no():
    system = {"version_form": "ok", "affected": [], "maybe": []}
    assert mv._verdict(system) == ("no", None)


# ------------------------------------------------------------ cpe_products


def test_cpe_products_is_ordered_and_unique():
    data = {"products": [
        {"id": "a", "cpe": ["x:y", "x:z"]},
        {"id": "b", "cpe": ["x:y", "q:r"]},
        "not a dict",
        {"id": "c"},
    ]}
    assert mv.cpe_products(data) == ["x:y", "x:z", "q:r"]


# ------------------------------------------------------------ the report


def _result(product, *samples):
    return {
        "product": product,
        "samples": [
            {"version": v, "verdict": verdict, "reason": reason}
            for v, verdict, reason in samples
        ],
    }


def test_report_counts_totals():
    results = [
        _result("p1", ("1", "affected", None), ("2", "maybe", "update"),
                ("3", "no", None)),
        _result("p2", ("1", "affected", None), ("2", "affected", None),
                ("3", "affected", None)),
    ]
    text = "\n".join(mv.report(results))
    assert "2 products at 6 versions" in text
    assert "totals: 4 affected, 1 maybe, 1 no" in text


def test_report_flags_over_the_maybe_share_with_the_reason():
    results = [
        # 2 of 3 maybe: over the share, reasons shown
        _result("bad", ("1", "maybe", "version form"),
                ("2", "maybe", "version form"), ("3", "affected", None)),
        # 0 of 3 maybe: not flagged
        _result("good", ("1", "affected", None), ("2", "affected", None),
                ("3", "no", None)),
    ]
    lines = mv.report(results)
    text = "\n".join(lines)
    assert "1 products over 25% maybe:" in text
    flagged = [line for line in lines if line.strip().startswith("bad:")]
    assert len(flagged) == 1
    assert "2/3 maybe" in flagged[0]
    assert "version form x2" in flagged[0]
    assert "good" not in text.split("over 25% maybe:")[1]


def test_report_lists_products_it_could_not_look_up():
    results = [
        {"product": "big", "error": "too many rows", "samples": []},
        _result("ok", ("1", "affected", None)),
    ]
    text = "\n".join(mv.report(results))
    assert "1 products could not be looked up:" in text
    assert "big: too many rows" in text
