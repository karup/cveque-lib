import pytest

from cveque_lib.rules import (
    is_attacked,
    prioritize,
    select_cvss,
    severity_for,
)


# ---------------------------------------------------------------------------
# severity_for
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("version", ["3.1", "3.0", "4.0"])
def test_severity_for_v3_bands(version):
    assert severity_for(0, version) == "NONE"
    assert severity_for(3.9, version) == "LOW"
    assert severity_for(4.0, version) == "MEDIUM"
    assert severity_for(6.9, version) == "MEDIUM"
    assert severity_for(7.0, version) == "HIGH"
    assert severity_for(8.9, version) == "HIGH"
    assert severity_for(9.0, version) == "CRITICAL"
    assert severity_for(10.0, version) == "CRITICAL"


def test_severity_for_v2_uses_own_bands():
    assert severity_for(3.9, "2.0") == "LOW"
    assert severity_for(4.0, "2.0") == "MEDIUM"
    assert severity_for(7.0, "2.0") == "HIGH"
    assert severity_for(10.0, "2.0") == "HIGH"


def test_severity_for_none_score():
    assert severity_for(None, "3.1") == ""
    assert severity_for(None, "2.0") == ""


# ---------------------------------------------------------------------------
# select_cvss
# ---------------------------------------------------------------------------

def _metric(source=None, type_=None, score=5.0, severity=None, vector="CVSS:3.1/AV:N"):
    cvss_data = {"baseScore": score, "vectorString": vector}
    if severity is not None:
        cvss_data["baseSeverity"] = severity
    metric = {"cvssData": cvss_data}
    if source is not None:
        metric["source"] = source
    if type_ is not None:
        metric["type"] = type_
    return metric


def test_select_cvss_prefers_v31_list():
    metrics = {
        "cvssMetricV30": [_metric(score=9.8)],
        "cvssMetricV31": [_metric(score=7.5)],
    }
    selected = select_cvss(metrics, 3)
    assert selected["key"] == "cvssMetricV31"
    assert selected["version"] == "3.1"
    assert selected["score"] == 7.5


def test_select_cvss_falls_back_to_lists_without_numeric_scores():
    metrics = {
        "cvssMetricV31": [{"cvssData": {"vectorString": "CVSS:3.1/AV:N"}}],  # baseScore missing
        "cvssMetricV30": [_metric(score=5.5)],
    }
    selected = select_cvss(metrics, 3)
    assert selected["key"] == "cvssMetricV30"
    assert selected["version"] == "3.0"


def test_select_cvss_returns_none_when_no_numeric_score():
    assert select_cvss({"cvssMetricV31": [{"cvssData": {"vectorString": "CVSS:3.1/AV:N"}}]}, 3) is None
    assert select_cvss({}, 3) is None
    assert select_cvss(None, 3) is None


def test_select_cvss_prefers_nvd_source_over_earlier_entry():
    # CVE-2020-1472 shape: Microsoft's 5.5 comes first, NVD's 10.0 second,
    # both "Secondary". The NVD entry must win regardless of order.
    metrics = {
        "cvssMetricV31": [
            _metric(source="microsoft@security", type_="Secondary", score=5.5),
            _metric(source="nvd@nist.gov", type_="Secondary", score=10.0),
        ]
    }
    selected = select_cvss(metrics, 3)
    assert selected["score"] == 10.0
    assert selected["source"] == "nvd@nist.gov"


def test_select_cvss_prefers_primary_type():
    metrics = {
        "cvssMetricV31": [
            _metric(source="cve@mitre.org", type_="Secondary", score=9.0),
            _metric(source="other@org", type_="Primary", score=7.0),
        ]
    }
    selected = select_cvss(metrics, 3)
    assert selected["score"] == 7.0


def test_select_cvss_highest_score_wins_without_source_or_type():
    metrics = {
        "cvssMetricV31": [_metric(score=6.1), _metric(score=8.3), _metric(score=2.0)]
    }
    selected = select_cvss(metrics, 3)
    assert selected["score"] == 8.3


def test_select_cvss_cvss4_prefers_v40_list():
    metrics = {
        "cvssMetricV31": [_metric(score=9.8)],
        "cvssMetricV40": [_metric(score=5.0, vector="CVSS:4.0/AV:N/E:A")],
    }
    selected = select_cvss(metrics, 4)
    assert selected["key"] == "cvssMetricV40"
    assert selected["version"] == "4.0"


def test_select_cvss_cvss3_falls_back_to_v40_list():
    # ~2.5% of CVEs only carry a CVSS 4.0 score; in version-3 mode the V40
    # list must still be used instead of coming out Unscored
    metrics = {"cvssMetricV40": [_metric(score=5.0, vector="CVSS:4.0/AV:N")]}
    selected = select_cvss(metrics, 3)
    assert selected["key"] == "cvssMetricV40"
    assert selected["version"] == "4.0"


def test_select_cvss_v3_lists_still_come_before_v40():
    metrics = {
        "cvssMetricV40": [_metric(score=9.9)],
        "cvssMetricV31": [_metric(score=7.5)],
        "cvssMetricV30": [_metric(score=6.0)],
        "cvssMetricV2": [_metric(score=10.0)],
    }
    selected = select_cvss(metrics, 3)
    assert selected["key"] == "cvssMetricV31"


def test_select_cvss_v2_comes_after_v40_in_v3_mode():
    metrics = {
        "cvssMetricV40": [_metric(score=5.0)],
        "cvssMetricV2": [_metric(score=10.0)],
    }
    selected = select_cvss(metrics, 3)
    assert selected["key"] == "cvssMetricV40"


def test_select_cvss_null_vector_string_is_empty():
    metrics = {"cvssMetricV31": [_metric(score=7.0, vector=None)]}
    selected = select_cvss(metrics, 3)
    assert selected["vector"] == ""


def test_select_cvss_v2_severity_falls_back_to_metric_level():
    # V2 metrics carry baseSeverity on the metric itself, not in cvssData.
    metric = {
        "cvssData": {"baseScore": 6.8, "vectorString": "AV:N/AC:L/Au:S/C:P/I:P/A:P"},
        "baseSeverity": "MEDIUM",
        "version": "2.0",
    }
    selected = select_cvss({"cvssMetricV2": [metric]}, 3)
    assert selected["severity"] == "MEDIUM"
    assert selected["version"] == "2.0"


def test_select_cvss_severity_computed_when_absent():
    selected = select_cvss({"cvssMetricV31": [_metric(score=9.8)]}, 3)
    assert selected["severity"] == "CRITICAL"


def test_select_cvss_zero_score_is_kept():
    selected = select_cvss({"cvssMetricV31": [_metric(score=0.0)]}, 3)
    assert selected["score"] == 0.0


# ---------------------------------------------------------------------------
# is_attacked
# ---------------------------------------------------------------------------

def test_is_attacked_cvss4_trailing_ea():
    cvss = {"vector": "CVSS:4.0/AV:N/AC:L/E:A"}
    assert is_attacked(cvss, 4)


def test_is_attacked_cvss4_ea_not_last():
    cvss = {"vector": "CVSS:4.0/E:A/AV:N"}
    assert is_attacked(cvss, 4)


def test_is_attacked_rejects_substring_component():
    cvss = {"vector": "CVSS:4.0/AV:N/E:A2"}
    assert not is_attacked(cvss, 4)


def test_is_attacked_false_for_cvss3():
    cvss = {"vector": "CVSS:3.1/AV:N/E:A"}
    assert not is_attacked(cvss, 3)


def test_is_attacked_none_selection():
    assert not is_attacked(None, 4)


def test_is_attacked_null_vector_does_not_crash():
    assert not is_attacked({"vector": None}, 4)


# ---------------------------------------------------------------------------
# prioritize
# ---------------------------------------------------------------------------

def test_prioritize_kev_without_any_scores():
    priority, reason = prioritize(True, False, None, None)
    assert priority == "P1+"
    assert reason


def test_prioritize_attacked_without_any_scores():
    priority, reason = prioritize(False, True, None, None)
    assert priority == "P1+"


def test_prioritize_unscored_when_cvss_missing():
    priority, reason = prioritize(False, False, None, 0.5)
    assert priority == "Unscored"
    assert "CVSS" in reason


def test_prioritize_unscored_when_epss_missing():
    priority, reason = prioritize(False, False, 9.8, None)
    assert priority == "Unscored"
    assert "EPSS" in reason


@pytest.mark.parametrize(
    "cvss,epss,expected",
    [
        (9.8, 0.9, "P1"),
        (9.8, 0.01, "P2"),
        (4.0, 0.9, "P3"),
        (4.0, 0.01, "P4"),
    ],
)
def test_prioritize_ladder(cvss, epss, expected):
    priority, reason = prioritize(False, False, cvss, epss)
    assert priority == expected
    assert isinstance(reason, str) and reason


def test_prioritize_equality_meets_threshold():
    assert prioritize(False, False, 6.0, 0.2)[0] == "P1"


def test_prioritize_zero_scores_are_real():
    assert prioritize(False, False, 0.0, 0.0)[0] == "P4"


def test_prioritize_reason_sentence_example():
    _, reason = prioritize(False, False, 9.8, 0.031)
    assert reason == "CVSS 9.8 meets 6.0, but EPSS 3.1% is below 20%"


def test_prioritize_kev_reason():
    _, reason = prioritize(True, False, 9.8, 0.5)
    assert reason == "Listed in CISA KEV: attackers are known to use it"


@pytest.mark.parametrize(
    "epss,expected",
    [
        (0.031, "3.1%"),      # no trailing zeros
        (0.9, "90%"),
        (0.2, "20%"),
        (0.00001, "<0.01%"),  # below 0.01%
        (0.0, "<0.01%"),
        (0.99999, ">99.99%"),  # under 1, never "100%"
        (1.0, "100%"),        # exactly 1 may show 100%
    ],
)
def test_prioritize_epss_percentage_format(epss, expected):
    from cveque_lib.rules import _format_percent
    assert _format_percent(epss) == expected


def test_module_docstring_is_first_statement():
    # The docstring must be the module's first statement, or it is
    # not the module docstring: rules.__doc__ would be None and tools
    # lose the description.
    import ast
    from pathlib import Path
    from cveque_lib import rules

    source = Path(rules.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert isinstance(tree.body[0], ast.Expr)
    assert isinstance(tree.body[0].value, ast.Constant)
    assert rules.__doc__ is not None
