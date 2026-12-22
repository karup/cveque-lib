"""Tests for versions.py: comparison, the verdict table, best_of. No network."""

import pytest

from cveque_lib import versions


def row(**over):
    """One affects row; every column the judge reads, at its empty value."""
    base = {
        "version": "",
        "version_update": "",
        "start": "",
        "start_incl": 0,
        "end": "",
        "end_incl": 0,
        "platform": 0,
    }
    base.update(over)
    return base


# ------------------------------------------------------------ compare_versions


@pytest.mark.parametrize(
    "a, b, expected",
    [
        ("1.1.1k", "1.1.1l", -1),
        ("1.1.1l", "1.1.1k", 1),
        ("9", "10", -1),
        ("10", "9", 1),
        ("1.0", "1.0.0", 0),
        ("1.0.0", "1.0", 0),
        ("16.1", "16.1-rc1", None),
        ("16.1-rc1", "16.1", None),
        ("10.3(3.4)", "10.3.3.4", 0),
        ("10.3(3.4)", "10.3.4", -1),
        ("10.3\\(3.4\\)", "10.3(3.4)", 0),
        ("10.3(3.4)", "10.3(3.5)", -1),
        ("", "1.0", None),
        ("1.0", "", None),
        ("", "", None),
        ("*", "1.0", None),
        ("-", "1.0", None),
        ("1.0", "*", None),
        (None, "1.0", None),
        ("1.0", None, None),
        (1.0, "1.0", None),
        ("1.0", 1.0, None),
        ("1.25.3", "1.25.3", 0),
        ("1.26.3", "1.25.3", 1),
        ("2.0-beta9", "2.0", None),
        ("1.0", "1.0 ", 0),
        (" 1.0", "1.0", 0),
    ],
)
def test_compare_versions(a, b, expected):
    assert versions.compare_versions(a, b) == expected


def test_compare_versions_is_symmetric():
    for a, b in [("9", "10"), ("1.1.1k", "1.1.1l"), ("16.1", "16.1-rc1")]:
        first = versions.compare_versions(a, b)
        second = versions.compare_versions(b, a)
        assert first == -second if first is not None else second is None


def test_compare_versions_refuses_more_digits_than_int_takes():
    huge = "9" * 5000
    assert versions.compare_versions(huge, "10") is None
    assert versions.compare_versions("10", huge) is None
    # the same text still compares equal to itself, without raising
    assert versions.compare_versions(huge, huge) == 0
    assert versions.compare_versions("9" * 4301, "9" * 4300 + "1") is None


def test_normalize_version():
    assert versions.normalize_version("1.25.3") == "1.25.3"
    assert versions.normalize_version("  1.25.3  ") == "1.25.3"
    assert versions.normalize_version("v1.25.3") == "1.25.3"
    assert versions.normalize_version("V1.25.3") == "1.25.3"
    assert versions.normalize_version("v") == "v"
    assert versions.normalize_version("  v  9 ") == "v  9"
    assert versions.normalize_version("") is None
    assert versions.normalize_version("   ") is None
    assert versions.normalize_version(None) is None
    assert versions.normalize_version(7) is None


def test_version_line():
    # four numbers: the first three; otherwise the first two; a lone major
    assert versions.version_line("8.0.34") == "8.0"
    assert versions.version_line("15.3") == "15.3"
    assert versions.version_line("9") == "9"
    assert versions.version_line("10.0.26100.4000") == "10.0.26100"
    assert versions.version_line("1.2.3.4.5") == "1.2.3"
    assert versions.version_line(None) is None
    assert versions.version_line("") is None


def test_same_version_line():
    # the line of a four number build is its first three numbers
    assert versions.same_version_line("10.0.26100.1", "10.0.26100.4000")
    assert not versions.same_version_line("10.0.19045.1", "10.0.26100.4000")
    # a lone major meets every minor of that major
    assert versions.same_version_line("9.0.80", "9")
    assert versions.same_version_line("9.1.0", "9")
    assert not versions.same_version_line("10.0.1", "9")
    # otherwise the first two numbers
    assert versions.same_version_line("8.0.45", "8.0.34")
    assert versions.same_version_line("8.0", "8.0.0")
    assert not versions.same_version_line("8.4.0", "8.0.34")
    # nothing to compare against
    assert not versions.same_version_line("8.0.1", None)
    assert not versions.same_version_line(None, "8.0")


# ------------------------------------------------------------------ the table


def test_affected_exact_version():
    verdict = versions.judge(row(version="1.25.3"), "1.25.3")
    assert verdict == (versions.AFFECTED, None, None, None)


def test_affected_inside_a_range_with_fixed_in():
    verdict = versions.judge(
        row(version="*", start="1.11.4", start_incl=1, end="1.26.3", end_incl=0),
        "1.25.3",
    )
    assert verdict == (versions.AFFECTED, None, "1.26.3", None)


def test_affected_when_the_row_means_all_versions():
    assert versions.judge(row(version="*"), "1.0") == (versions.AFFECTED, None, None, None)
    assert versions.judge(row(version=""), "1.0") == (versions.AFFECTED, None, None, None)


def test_affected_without_any_version_given_for_all_versions():
    # the row decides on its own; no version was needed
    assert versions.judge(row(version="*"), None) == (versions.AFFECTED, None, None, None)


def test_maybe_platform():
    verdict = versions.judge(
        row(version="*", start="1.0", start_incl=1, platform=1), "1.5"
    )
    assert verdict == (versions.MAYBE, versions.WHY_PLATFORM, None, None)


def test_maybe_update_the_version_text_does_not_end_with():
    verdict = versions.judge(row(version="*", version_update="sp1"), "2003")
    assert verdict == (versions.MAYBE, versions.WHY_UPDATE, None, None)


def test_update_star_and_dash_name_no_update():
    assert versions.judge(row(version="*", version_update="*"), "2003") == (
        versions.AFFECTED,
        None,
        None,
        None,
    )
    assert versions.judge(row(version="*", version_update="-"), "2003") == (
        versions.AFFECTED,
        None,
        None,
        None,
    )


def test_version_that_ends_with_the_update_is_affected():
    verdict = versions.judge(row(version="*", version_update="sp1"), "1.0-sp1")
    assert verdict == (versions.AFFECTED, None, None, None)


def test_maybe_version_when_the_row_has_no_version_information():
    verdict = versions.judge(row(version="-"), "1.0")
    assert verdict == (versions.MAYBE, versions.WHY_VERSION, None, None)


def test_maybe_version_when_no_version_was_given():
    assert versions.judge(row(version="1.25.3"), None) == (
        versions.MAYBE,
        versions.WHY_VERSION,
        None,
        None,
    )
    assert versions.judge(row(start="1.0", start_incl=1, end="2.0"), None) == (
        versions.MAYBE,
        versions.WHY_VERSION,
        None,
        None,
    )


def test_maybe_version_when_the_versions_cannot_be_compared():
    verdict = versions.judge(row(version="16.1"), "16.1-rc1")
    assert verdict == (versions.MAYBE, versions.WHY_VERSION, None, None)


def test_no_when_outside_the_range():
    verdict = versions.judge(
        row(version="*", start="1.11.4", start_incl=1, end="1.26.3", end_incl=0),
        "1.27.0",
    )
    assert verdict == (versions.NO, None, None, None)


def test_no_when_the_exact_version_differs():
    assert versions.judge(row(version="1.2"), "1.25.3") == (versions.NO, None, None, None)


def test_no_when_one_limit_says_outside_and_the_other_is_none():
    verdict = versions.judge(row(start="3.0", start_incl=1, end="junk"), "2.0")
    assert verdict == (versions.NO, None, None, None)


def test_maybe_version_when_one_limit_cannot_be_compared():
    verdict = versions.judge(row(start="1.0", start_incl=1, end="junk"), "2.0")
    assert verdict == (versions.MAYBE, versions.WHY_VERSION, None, None)


def test_start_excluding():
    inside = row(start="1.0", start_incl=0, end="2.0", end_incl=0)
    assert versions.judge(inside, "1.0") == (versions.NO, None, None, None)
    assert versions.judge(inside, "1.1") == (versions.AFFECTED, None, "2.0", None)
    assert versions.judge(inside, "2.0") == (versions.NO, None, None, None)


def test_end_including():
    inside = row(start="1.0", start_incl=1, end="2.0", end_incl=1)
    assert versions.judge(inside, "2.0") == (
        versions.AFFECTED, None, None, "2.0"
    )
    assert versions.judge(inside, "2.1") == (versions.NO, None, None, None)


def test_a_range_wins_over_the_version_field_of_the_cpe():
    # the criteria names 1.0 but the range is what NVD means here
    verdict = versions.judge(
        row(version="1.0", start="0.9", start_incl=1, end="2.0", end_incl=0), "1.5"
    )
    assert verdict == (versions.AFFECTED, None, "2.0", None)


def test_platform_beats_update_and_version():
    verdict = versions.judge(
        row(version="*", version_update="sp1", platform=1), "1.0"
    )
    assert verdict == (versions.MAYBE, versions.WHY_PLATFORM, None, None)


def test_update_beats_version():
    verdict = versions.judge(row(version="*", version_update="sp1"), None)
    assert verdict == (versions.MAYBE, versions.WHY_UPDATE, None, None)


def test_fixed_in_is_only_from_an_excluding_end():
    # an inclusive end names no fix: the first version outside is unknown,
    # but it is the last affected version
    assert versions.judge(row(end="2.0", end_incl=1), "1.0") == (
        versions.AFFECTED,
        None,
        None,
        "2.0",
    )
    # an end that cannot be compared names no fix either
    assert versions.judge(row(start="1.0", start_incl=1, end="junk"), "2.0") == (
        versions.MAYBE,
        versions.WHY_VERSION,
        None,
        None,
    )


def test_last_affected_is_only_from_an_including_end():
    # an excluding end names no last affected version: that is fixed_in
    assert versions.judge(
        row(start="1.0", start_incl=1, end="2.0", end_incl=0), "1.5"
    ) == (versions.AFFECTED, None, "2.0", None)
    # an inclusive end at or above the version is the last affected one
    assert versions.judge(
        row(start="1.0", start_incl=1, end="2.0", end_incl=1), "1.5"
    ) == (versions.AFFECTED, None, None, "2.0")
    # an inclusive end below the version names nothing: the version is past
    assert versions.judge(
        row(start="1.0", start_incl=1, end="1.4", end_incl=1), "1.5"
    ) == (versions.NO, None, None, None)


def test_best_of_keeps_the_largest_last_affected():
    judgements = [
        versions.judge(
            row(start="1.0", start_incl=1, end="2.0", end_incl=1), "1.5"
        ),
        versions.judge(
            row(start="1.0", start_incl=1, end="1.8", end_incl=1), "1.5"
        ),
    ]
    # both inside; the widest inclusive end is the one kept
    assert versions.best_of(judgements) == (
        versions.AFFECTED, None, None, "2.0"
    )


def test_best_of_keeps_fixed_in_and_last_affected_together():
    judgements = [
        versions.judge(
            row(start="1.0", start_incl=1, end="3.0", end_incl=0), "1.5"
        ),
        versions.judge(
            row(start="1.0", start_incl=1, end="2.0", end_incl=1), "1.5"
        ),
    ]
    # one row gives the fix (3.0), the other the last affected (2.0)
    assert versions.best_of(judgements) == (
        versions.AFFECTED, None, "3.0", "2.0"
    )


# -------------------------------------------------------------------- best_of


def test_best_of_affected_beats_maybe_and_no():
    judgements = [
        versions.judge(row(version="1.0"), "1.0"),
        versions.judge(row(version="2.0", platform=1), "1.0"),
        versions.judge(row(version="3.0"), "1.0"),
    ]
    assert versions.best_of(judgements) == (versions.AFFECTED, None, None, None)


def test_best_of_takes_the_first_reason_in_contract_order():
    judgements = [
        versions.judge(row(version="-"), "1.0"),  # maybe/version
        versions.judge(row(version="*", version_update="sp1"), "1.0"),  # update
        versions.judge(row(version="*", platform=1), "1.0"),  # platform
    ]
    assert versions.best_of(judgements) == (versions.MAYBE, versions.WHY_PLATFORM, None, None)


def test_best_of_prefers_maybe_over_no():
    judgements = [
        versions.judge(row(version="9.0"), "1.0"),
        versions.judge(row(version="*", platform=1), "1.0"),
    ]
    assert versions.best_of(judgements) == (versions.MAYBE, versions.WHY_PLATFORM, None, None)


def test_best_of_no_when_every_row_is_no():
    judgements = [versions.judge(row(version="9.0"), "1.0")]
    assert versions.best_of(judgements) == (versions.NO, None, None, None)


def test_best_of_fixed_in_is_the_smallest_one_that_is_newer():
    judgements = [
        versions.judge(row(end="1.26.3", end_incl=0, start="1.0", start_incl=1), "1.25.3"),
        versions.judge(row(end="1.27.4", end_incl=0, start="1.27.0", start_incl=1), "1.25.3"),
    ]
    # the second row is outside the range for 1.25.3, so only the first fixes
    assert versions.best_of(judgements) == (versions.AFFECTED, None, "1.26.3", None)


def test_best_of_fixed_in_picks_the_smallest_of_several_matches():
    judgements = [
        versions.judge(row(end="2.0", end_incl=0, start="1.0", start_incl=1), "1.5"),
        versions.judge(row(end="1.6", end_incl=0, start="1.0", start_incl=1), "1.5"),
    ]
    assert versions.best_of(judgements) == (versions.AFFECTED, None, "1.6", None)


def test_best_of_empty_is_no():
    assert versions.best_of([]) == (versions.NO, None, None, None)


# ------------------------------------------------------------ version_form_fits


def test_version_form_fits_without_starts_takes_any_version():
    # no `starts` is no form to check against, so every text fits as it is
    assert versions.version_form_fits("anything", None, None) == (True, "anything")
    assert versions.version_form_fits("0.1.2", [], ["10.0."]) == (True, "0.1.2")


def test_version_form_fits_without_text_fits():
    # no version given: nothing to check, the caller judges with None
    assert versions.version_form_fits(None, ["10.0."], ["10.0."]) == (True, None)
    assert versions.version_form_fits("", ["10.0."], ["10.0."]) == (True, "")


def test_version_form_fits_takes_a_version_in_the_form_as_it_is():
    assert versions.version_form_fits(
        "10.0.20348.1000", ["10.0.20348."], ["10.0."]
    ) == (True, "10.0.20348.1000")


def test_version_form_fits_completes_a_short_version_and_returns_it():
    # "22631.3000", what winver shows, becomes "10.0.22631.3000"; the
    # completed text is returned, so the caller judges the completed one
    assert versions.version_form_fits(
        "22631.3000", ["10.0.22631."], ["10.0."]
    ) == (True, "10.0.22631.3000")
    # a version in the form is taken as it is, whatever the `add` texts are
    assert versions.version_form_fits(
        "1.8.0_301", ["1.8.0_", "1.7.0_"], ["6.", "1."]
    ) == (True, "1.8.0_301")


def test_version_form_fits_says_no_to_a_version_in_another_form():
    assert versions.version_form_fits(
        "2022", ["10.0.20348."], ["10.0."]
    ) == (False, None)
    assert versions.version_form_fits(
        "1.8.0_301", ["11", "17"], None
    ) == (False, None)
    # a build of another release does not fit either
    assert versions.version_form_fits(
        "10.0.20348.1000", ["10.0.19045."], ["10.0."]
    ) == (False, None)


def test_version_form_fits_ignores_odd_add_texts():
    # an `add` text that is not a text, or empty, is skipped, never raises
    assert versions.version_form_fits(
        "22631.3000", ["10.0.22631."], ["", None, 7, "10.0."]
    ) == (True, "10.0.22631.3000")

def test_better_keeps_the_only_fix_in_any_order():
    fixed = versions.Judgement(versions.AFFECTED, None, "8.1", None)
    reach = versions.Judgement(versions.AFFECTED, None, None, "8.0.5")
    for a, b in ((fixed, reach), (reach, fixed)):
        assert versions.best_of([a, b]) == ("affected", None, "8.1", "8.0.5")


def test_just_past_a_version_lies_above_an_equal_limit():
    row = {"version": "", "start": "", "end": "5.2.0", "end_incl": 1}
    assert versions.judge(row, "5.2.0").verdict == versions.AFFECTED
    assert versions.judge(row, "5.2.0", past=True).verdict == versions.NO
    row = {"version": "", "start": "5.2", "start_incl": 0, "end": "6"}
    assert versions.judge(row, "5.2").verdict == versions.NO
    assert versions.judge(row, "5.2", past=True).verdict == versions.AFFECTED
