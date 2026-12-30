"""Tests for versions.py: comparison, the verdict table, the fold of
better. No network."""

from functools import reduce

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


def test_fold_keeps_the_largest_last_affected():
    judgements = [
        versions.judge(
            row(start="1.0", start_incl=1, end="2.0", end_incl=1), "1.5"
        ),
        versions.judge(
            row(start="1.0", start_incl=1, end="1.8", end_incl=1), "1.5"
        ),
    ]
    # both inside; the widest inclusive end is the one kept
    assert reduce(versions.better, judgements) == (
        versions.AFFECTED, None, None, "2.0"
    )


def test_fold_keeps_fixed_in_and_last_affected_together():
    judgements = [
        versions.judge(
            row(start="1.0", start_incl=1, end="3.0", end_incl=0), "1.5"
        ),
        versions.judge(
            row(start="1.0", start_incl=1, end="2.0", end_incl=1), "1.5"
        ),
    ]
    # one row gives the fix (3.0), the other the last affected (2.0)
    assert reduce(versions.better, judgements) == (
        versions.AFFECTED, None, "3.0", "2.0"
    )


# ------------------------------------------------------------ the fold of better


def test_fold_affected_beats_maybe_and_no():
    judgements = [
        versions.judge(row(version="1.0"), "1.0"),
        versions.judge(row(version="2.0", platform=1), "1.0"),
        versions.judge(row(version="3.0"), "1.0"),
    ]
    assert reduce(versions.better, judgements) == (versions.AFFECTED, None, None, None)


def test_fold_takes_the_first_reason_in_contract_order():
    judgements = [
        versions.judge(row(version="-"), "1.0"),  # maybe/version
        versions.judge(row(version="*", version_update="sp1"), "1.0"),  # update
        versions.judge(row(version="*", platform=1), "1.0"),  # platform
    ]
    assert reduce(versions.better, judgements) == (
        versions.MAYBE, versions.WHY_PLATFORM, None, None
    )


def test_fold_prefers_maybe_over_no():
    judgements = [
        versions.judge(row(version="9.0"), "1.0"),
        versions.judge(row(version="*", platform=1), "1.0"),
    ]
    assert reduce(versions.better, judgements) == (
        versions.MAYBE, versions.WHY_PLATFORM, None, None
    )


def test_fold_no_when_every_row_is_no():
    judgements = [versions.judge(row(version="9.0"), "1.0")]
    assert reduce(versions.better, judgements) == (versions.NO, None, None, None)


def test_fold_fixed_in_is_the_smallest_one_that_is_newer():
    judgements = [
        versions.judge(row(end="1.26.3", end_incl=0, start="1.0", start_incl=1), "1.25.3"),
        versions.judge(row(end="1.27.4", end_incl=0, start="1.27.0", start_incl=1), "1.25.3"),
    ]
    # the second row is outside the range for 1.25.3, so only the first fixes
    assert reduce(versions.better, judgements) == (versions.AFFECTED, None, "1.26.3", None)


def test_fold_fixed_in_picks_the_smallest_of_several_matches():
    judgements = [
        versions.judge(row(end="2.0", end_incl=0, start="1.0", start_incl=1), "1.5"),
        versions.judge(row(end="1.6", end_incl=0, start="1.0", start_incl=1), "1.5"),
    ]
    assert reduce(versions.better, judgements) == (versions.AFFECTED, None, "1.6", None)


def test_fold_of_no_rows_is_no():
    # no rows at all: the callers fold from "no", the answer a CVE with
    # nothing to say about the version gets
    start = versions.Judgement(versions.NO, None, None, None)
    assert reduce(versions.better, [], start) == (versions.NO, None, None, None)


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


# ------------------------------------------------------------ is_model_number


@pytest.mark.parametrize(
    "version, known, expected",
    [
        # the model form: ONE number of 2 to 6 digits, at most two letters
        # directly behind it, at most "-" and one letter after that
        ("60F", 8, True),
        ("60f", 8, True),
        ("v60F", 8, True),      # a leading v is removed
        (" V60F ", 8, True),    # and the text is trimmed
        ("9300", 8, True),
        ("410", 8, True),
        ("2000s", 8, True),
        ("5506-x", 8, True),
        ("60FG", 8, True),      # two letters behind the number
        ("60F-x", 8, True),     # the letters and "-x"
        # a dot, a second number or other signs: a version, never a model
        ("9.0", 8, False),
        ("22h2", 8, False),
        ("8u351", 8, False),
        ("2024-10-05", 8, False),
        ("8", 8, False),        # one digit is no model form
        ("1234567", 8, False),  # seven digits
        ("60FGH", 8, False),    # three letters behind the number
        ("60F-xy", 8, False),   # two letters after the hyphen
        ("60F-x2", 8, False),   # a digit after the hyphen letter
        ("60 F", 8, False),     # a space is another sign
        # a bare year from 1990 to 2100 is a year, not a model; with a
        # letter or a "-x" behind it, it is no year
        ("2023", 10, False),
        ("1990", 10, False),
        ("2100", 10, False),
        ("2000", 10, False),
        ("2024", 10, False),
        ("2023-x", 10, True),
        # a number outside the years is no year either
        ("1989", 10, True),
        ("2101", 10, True),
        # the calibrations: a model, and versions that are no models
        ("60", 8, True),
        ("19c", 23, False),
        ("170", 159, False),
        ("30", 21, False),
        # the bounds: more than twice known, and at least 20 above it
        ("20", 0, True),
        ("19", 0, False),       # not at least 20 above 0
        ("28", 8, True),        # exactly 20 above 8
        ("27", 8, False),       # one below that
        ("60", 30, False),      # not more than twice 30
        ("61", 30, True),
        # no `known` number, no model
        ("60F", None, False),
        ("9300", None, False),
        ("60F", "8", False),    # known is a number, or no model
        # no text, no model
        (None, 8, False),
        ("", 8, False),
        ("   ", 8, False),
        (60, 8, False),
        # a very long text: no model, and no raise
        ("9" * 5000, 8, False),
        ("9" * 5000 + "F", 8, False),
    ],
)
def test_is_model_number(version, known, expected):
    assert versions.is_model_number(version, known) is expected


def test_better_keeps_the_only_fix_in_any_order():
    fixed = versions.Judgement(versions.AFFECTED, None, "8.1", None)
    reach = versions.Judgement(versions.AFFECTED, None, None, "8.0.5")
    for a, b in ((fixed, reach), (reach, fixed)):
        assert versions.better(a, b) == ("affected", None, "8.1", "8.0.5")


def test_just_past_a_version_lies_above_an_equal_limit():
    row = {"version": "", "start": "", "end": "5.2.0", "end_incl": 1}
    assert versions.judge(row, "5.2.0").verdict == versions.AFFECTED
    assert versions.judge(row, "5.2.0", past=True).verdict == versions.NO
    row = {"version": "", "start": "5.2", "start_incl": 0, "end": "6"}
    assert versions.judge(row, "5.2").verdict == versions.NO
    assert versions.judge(row, "5.2", past=True).verdict == versions.AFFECTED


# ------------------------------------------------------------ other_numbering


def test_other_numbering_build_and_version_both_ways():
    # a build number and the version it is a build of are another numbering,
    # in either order
    assert versions.other_numbering("11305", "11.3")
    assert versions.other_numbering("11.3", "11305")
    assert versions.other_numbering("6113", "6.1")
    assert versions.other_numbering("6.1", "6113")
    assert versions.other_numbering("10509", "11.3")


def test_other_numbering_small_version_against_a_big_limit():
    # text a small-numbered version, limit a first number of 1000 or more
    assert versions.other_numbering("11.3", "10509")
    assert versions.other_numbering("15.1.2", "2023.0.6")


def test_other_numbering_year_against_a_small_one_is_not():
    # a year numbering against an old small one is not in it: that "no" stays
    assert not versions.other_numbering("2023.1", "0.77")
    assert not versions.other_numbering("2023.0.6", "0.77")


def test_other_numbering_same_numbering_is_not():
    assert not versions.other_numbering("11.3", "11.4")
    assert not versions.other_numbering("11305", "11306")
    assert not versions.other_numbering("11305", "2023.0.6")
    assert not versions.other_numbering("1.2", "1.3")
    assert not versions.other_numbering("11.3", "11.3.1")


def test_other_numbering_needs_two_first_numbers():
    # not text, no first number, or a single number on one side: never in it
    assert not versions.other_numbering(None, "11.3")
    assert not versions.other_numbering("11.3", None)
    assert not versions.other_numbering("", "11.3")
    assert not versions.other_numbering("rc1.2", "11.3")  # no first number
    assert not versions.other_numbering("11305", "9")  # limit one number


def test_other_numbering_a_single_big_number_needs_a_two_number_limit():
    # one whole number of 1000 or more against a lone major is not in it
    assert not versions.other_numbering("11305", "11")


# ------------------------------------------------- letter case never decides


def test_compare_versions_letter_case_does_not_decide():
    assert versions.compare_versions("15.2(5)E", "15.2(5)e") == 0
    assert versions.compare_versions("15.2(5)e", "15.2(5)E") == 0
    assert versions.compare_versions("1.0-RC1", "1.0-rc1") == 0
    # different letters still order, and case still does not decide it
    assert versions.compare_versions("1.1.1k", "1.1.1l") == -1
    assert versions.compare_versions("1.1.1K", "1.1.1L") == -1


def test_judge_exact_row_letter_case_does_not_decide():
    # the same version written with a capital or a small letter is affected
    assert versions.judge(row(version="15.2(5)E"), "15.2(5)e") == (
        versions.AFFECTED, None, None, None
    )
    assert versions.judge(row(version="15.2(5)e"), "15.2(5)E") == (
        versions.AFFECTED, None, None, None
    )


# ------------------------------------------------- the leading build/version


def test_normalize_version_removes_a_leading_build_or_version():
    assert versions.normalize_version("Build 11305") == "11305"
    assert versions.normalize_version("build 11305") == "11305"
    assert versions.normalize_version("BUILD 11305") == "11305"
    assert versions.normalize_version("version 1.2") == "1.2"
    assert versions.normalize_version("VERSION 2.0") == "2.0"
    assert versions.normalize_version("build11305") == "11305"
    # a word with no digit after it is left alone, like a lone v
    assert versions.normalize_version("build") == "build"
    assert versions.normalize_version("version") == "version"


def test_normalize_version_leaves_the_second_form_and_it_is_never_no():
    # "11.3 build 11305" is left alone; it cannot be compared, so it is a
    # maybe, never a "no"
    assert versions.normalize_version("11.3 build 11305") == "11.3 build 11305"
    assert versions.judge(row(version="11.3"), "11.3 build 11305").verdict \
        == versions.MAYBE
    assert versions.judge(row(version="11.3", version_update="11305"),
                          "11.3 build 11305").verdict != versions.NO


# ------------------------------------------------------------ answer_version


def test_answer_version_cleans_the_text_for_the_answer():
    assert versions.answer_version("12.3.2.4465.") == "12.3.2.4465"
    assert versions.answer_version("15.2\\(6\\)e0a") == "15.2(6)e0a"
    assert versions.answer_version("15.2(6)") == "15.2(6)"  # parens stay
    assert versions.answer_version("1.2.3") == "1.2.3"
    assert versions.answer_version("12.3._") == "12.3"
    assert versions.answer_version(None) is None
    assert versions.answer_version(7) == 7


# ------------------------------------------------- judge with another numbering


def test_judge_exact_row_build_number_is_a_maybe():
    # a build number against the version it is a build of: a maybe, never a
    # wrong "no"
    assert versions.judge(row(version="11.3"), "11305").verdict \
        == versions.MAYBE
    assert versions.judge(row(version="11.3"), "11306").verdict \
        == versions.MAYBE


def test_judge_exact_row_update_matching_the_text_is_affected():
    # the row's update is exactly the text typed: the version is the one named
    assert versions.judge(
        row(version="11.3", version_update="11305"), "11305"
    ) == (versions.AFFECTED, None, None, None)
    # the other build of the same version is still only a maybe
    assert versions.judge(
        row(version="11.3", version_update="11305"), "11304"
    ).verdict == versions.MAYBE


def test_fold_build_not_among_the_named_updates_is_a_maybe():
    # the CVE names the builds 6100, 6101, 6106 and 6113 of the version 6.1;
    # the build typed (6114) is not among them, so every row is a maybe and
    # the best of them is a maybe, never a "no"
    judgements = [
        versions.judge(row(version="6.1", version_update=str(b)), "6114")
        for b in (6100, 6101, 6106, 6113)
    ]
    assert all(j.verdict == versions.MAYBE for j in judgements)
    assert reduce(versions.better, judgements)[0] == versions.MAYBE
    # the build the row names is the one named: affected
    assert versions.judge(
        row(version="6.1", version_update="6113"), "6113"
    ).verdict == versions.AFFECTED


def test_judge_exact_row_same_numbering_still_says_no():
    # in the same numbering a differing version is still outside
    assert versions.judge(row(version="11.3"), "11.4").verdict == versions.NO
    assert versions.judge(row(version="11305"), "11306").verdict \
        == versions.NO


def test_judge_year_numbering_against_a_small_one_stays_no():
    # a year version above an old small one is a real "no", not a maybe
    assert versions.judge(row(version="0.77"), "2023.1").verdict == versions.NO
    assert versions.judge(
        row(start="0.77", start_incl=1, end="1.0", end_incl=0), "2023.1"
    ).verdict == versions.NO


def test_judge_range_another_numbering_is_a_maybe():
    # one side: a version below a start that is a build number
    assert versions.judge(row(start="11305", start_incl=1), "11.3").verdict \
        == versions.MAYBE
    # one side: a build number above an end that is a version, exclusive
    assert versions.judge(row(end="11.3", end_incl=0), "11305").verdict \
        == versions.MAYBE
    # both sides, exclusive end
    assert versions.judge(
        row(start="1.0", start_incl=1, end="11.3", end_incl=0), "11305"
    ).verdict == versions.MAYBE
    # both sides, inclusive end
    assert versions.judge(
        row(start="1.0", start_incl=1, end="11.3", end_incl=1), "11305"
    ).verdict == versions.MAYBE


def test_judge_no_version_is_unchanged_by_another_numbering():
    # without a version the rows answer as they always did
    assert versions.judge(row(version="11.3"), None) \
        == (versions.MAYBE, versions.WHY_VERSION, None, None)
    assert versions.judge(row(start="1.0", start_incl=1, end="2.0"), None) \
        == (versions.MAYBE, versions.WHY_VERSION, None, None)


# ------------------------------------------------------------ the number with a mark
#
# A token of digits, 1 to 6 letters, digits ("7p1", "4rc1", "0u3") is a
# number with a mark. Where two tokens differ and at least one is of this
# kind and the other is of this kind, a whole number or a number with a
# letter, the rule below decides, but only after an earlier pair of tokens
# was compared and equal.


@pytest.mark.parametrize(
    "a, b, expected",
    [
        # rule 2: the leading numbers differ, they decide
        ("9.7p1", "9.6", 1),
        ("9.6", "9.7p1", -1),
        ("9.7p1", "9.8", -1),
        ("9.8", "9.7p1", 1),
        ("3.4rc1", "3.3", 1),
        ("6.0u3", "6.5", -1),
        ("4.2.8p15", "4.2.8p9", 1),   # NTP: a two-digit mark still orders
        # rule 3: equal leading numbers and the same letters, the last decides
        ("9.7p1", "9.7p2", -1),
        ("9.7p2", "9.7p1", 1),
        ("9.7p1", "9.7p10", -1),      # 1 before 10, as whole numbers
        # rule 4: everything else stays None
        ("9.7p1", "9.7", None),       # a mark against a whole number
        ("9.7", "9.7p1", None),
        ("3.4rc1", "3.4", None),
        ("3.4rc1", "3.4p1", None),    # different marks
        ("9.7p1", "9.7rc1", None),
        # rule 1: as the first token it stays None (another numbering)
        ("22h2", "10.0.19045", None),
        ("10.0.19045", "22h2", None),
        ("7p1", "7p2", None),         # a mark as the first token, no earlier pair
        # a mark against a letter-only or letters-then-digits token is not covered
        ("9.7p1", "9.beta", None),
        ("9.7p1", "9.rc1", None),
        # a token with more parts is not of this kind, so it stays None
        ("9.3f2a1b", "9.3", None),
        # letter case never decides the mark either
        ("9.7P1", "9.6", 1),
        ("9.7p1", "9.6", 1),
        # a mark in a later token, after an equal earlier pair, still decides
        ("1.7p1", "1.6", 1),
        ("2.0u3", "2.1", -1),       # leading 0 < 1, after the equal "2"
    ],
)
def test_compare_versions_number_with_a_mark(a, b, expected):
    assert versions.compare_versions(a, b) == expected


def test_compare_versions_mark_against_a_plain_number_in_a_later_place():
    # the mark decides on its leading number, but only against the token in
    # the same place; a mark against a plain number with an equal leading
    # number stays None even when a third token follows
    assert versions.compare_versions("2.0u3", "2.0") is None     # equal leading 0
    assert versions.compare_versions("2.0u3", "2.1") == -1       # 0 < 1
    assert versions.compare_versions("2.0u3", "2.0.1") is None   # "0u3" vs "0" first


def test_compare_versions_mark_is_antisymmetric_over_a_mixed_list():
    texts = [
        "9.7p1", "9.6", "9.8", "9.7", "9.7p2", "3.4rc1", "3.4", "6.0u3",
        "6.5", "4.2.8p15", "22h2", "10.0.19045", "1.25.3", "1.1.1k",
        "16.1-rc1", "0", "10", "1.0", "8u301", "2023.0.6", "11305",
    ]
    for a in texts:
        for b in texts:
            first = versions.compare_versions(a, b)
            second = versions.compare_versions(b, a)
            if first is None:
                assert second is None, (a, b)
            else:
                assert second == -first, (a, b)
            # a text is always equal to itself
            assert versions.compare_versions(a, a) == 0


def test_compare_versions_mark_reads_very_long_numbers_without_raising():
    # the leading and last numbers are whole numbers of any length; a very
    # long run of digits must not raise and must still order
    huge = "9" * 5000
    assert versions.compare_versions("1." + huge + "p1", "1.10") == 1
    assert versions.compare_versions("1.10", "1." + huge + "p1") == -1
    assert versions.compare_versions("1.7p" + huge, "1.7p10") == 1
    assert versions.compare_versions("1.7p10", "1.7p" + huge) == -1
    # equal length, differing digit: still ordered, no int() overflow
    long_a = "1.7p" + "9" * 4301
    long_b = "1.7p" + "9" * 4300 + "8"
    assert versions.compare_versions(long_a, long_b) == 1
    assert versions.compare_versions(long_b, long_a) == -1
    # a plain digit token too long for int() is still not comparable
    assert versions.compare_versions("1." + huge, "1.10") is None


# ------------------------------------------------- judge with the real rows
#
# The rows below are the real affects rows of the snapshot for the named
# CVEs (openbsd:openssh, sudo_project:sudo). They are folded with `better`
# exactly as the lookup folds them, so each verdict is what a user gets.


def _patched_bases(rows):
    """The version texts these rows name a patch (p<n>, patch<n>) for, in an
    exact row of their own; the same set the lookup hands `judge`."""
    out = set()
    for r in rows:
        if r.get("start") or r.get("end"):
            continue
        field = versions._text(r.get("version"))
        if field is None:
            continue
        up = versions._update_patch(versions._text(r.get("version_update")))
        if up is not None and up[0] == "p":
            out.add(field)
    return out


def _fold(rows, version, **kw):
    patched = _patched_bases(rows)
    best = versions.Judgement(versions.NO, None, None, None)
    for r in rows:
        best = versions.better(
            best, versions.judge(r, version, patched_bases=patched, **kw)
        )
    return best


_SSH_38408 = [
    row(end="9.3", end_incl=0),                                  # before 9.3
    row(version="9.3"),                                          # exact 9.3
    row(version="9.3", version_update="p1"),                     # 9.3 update p1
]
_SSH_6387 = [
    row(end="4.4", end_incl=0),                                  # before 4.4
    row(start="8.6", start_incl=1, end="9.8", end_incl=0),       # 8.6 to 9.8
    row(version="4.4"),                                          # exact 4.4
    row(version="8.5", version_update="p1"),                     # 8.5 update p1
]
_SSH_123158 = [
    row(end="10.6", end_incl=0, platform=1),                     # platform, before 10.6
    row(version="10.6", platform=1),                             # exact 10.6
    row(version="10.6", version_update="p1", platform=1),        # 10.6 update p1
]
_SUDO_3156 = [
    row(start="1.8.2", start_incl=1, end="1.8.32", end_incl=0),
    row(start="1.9.0", start_incl=1, end="1.9.5", end_incl=0),
    row(version="1.9.5"),                                        # exact 1.9.5
    row(version="1.9.5", version_update="patch1"),               # 1.9.5 patch1
    row(version="1.9.5", version_update="-"),                    # 1.9.5, no update
]


def test_cve_2023_38408_mark_versions():
    # 9.3p1 is the version the "9.3, update p1" row names: the patch number
    # is the same, so inside, affected
    verdict = _fold(_SSH_38408, "9.3p1")
    assert verdict.verdict == versions.AFFECTED
    # 9.2p1 is below the 9.3 end: affected, fixed in 9.3
    verdict = _fold(_SSH_38408, "9.2p1")
    assert verdict.verdict == versions.AFFECTED
    assert verdict.fixed_in == "9.3"
    # 9.7p1 is above every row: no
    assert _fold(_SSH_38408, "9.7p1").verdict == versions.NO
    # 9.3p2 is the next patch, not the one the row names, and the CVE names a
    # patch of 9.3, so the plain 9.3 row is outside too: no
    assert _fold(_SSH_38408, "9.3p2").verdict == versions.NO


def test_cve_2024_6387_mark_versions():
    # 9.7p1 is inside 8.6 to 9.8: affected, fixed in 9.8
    verdict = _fold(_SSH_6387, "9.7p1")
    assert verdict.verdict == versions.AFFECTED
    assert verdict.fixed_in == "9.8"
    # 9.8p1 is a patch after 9.8, and the range ends (exclusively) at 9.8, so
    # it is outside: no
    assert _fold(_SSH_6387, "9.8p1").verdict == versions.NO
    # 8.4p1 is below every row: no
    assert _fold(_SSH_6387, "8.4p1").verdict == versions.NO
    # 8.5p1 is the version the "8.5, update p1" row names: the patch number
    # is the same, so inside, affected
    assert _fold(_SSH_6387, "8.5p1").verdict == versions.AFFECTED


def test_cve_2026_123158_mark_version_is_a_platform_maybe():
    verdict = _fold(_SSH_123158, "9.7p1")
    assert verdict.verdict == versions.MAYBE
    assert verdict.why == versions.WHY_PLATFORM
    # 10.6p2 is a patch after 10.6; the range ends (exclusively) at 10.6 and
    # the CVE names a patch of 10.6, so it is outside even on a platform row
    assert _fold(_SSH_123158, "10.6p2").verdict == versions.NO


def test_cve_2021_3156_sudo_mark_versions():
    # 1.9.4p2 is inside 1.9.0 to 1.9.5: affected, fixed in 1.9.5
    verdict = _fold(_SUDO_3156, "1.9.4p2")
    assert verdict.verdict == versions.AFFECTED
    assert verdict.fixed_in == "1.9.5"
    # 1.9.5p1 is the version the "1.9.5, update patch1" row names: the patch
    # number is the same, so inside, affected
    assert _fold(_SUDO_3156, "1.9.5p1").verdict == versions.AFFECTED
    # 1.9.5p2 is the next patch, not the one the row names: no
    assert _fold(_SUDO_3156, "1.9.5p2").verdict == versions.NO
    # 1.9.6p1 is above every row: no
    assert _fold(_SUDO_3156, "1.9.6p1").verdict == versions.NO


# ------------------------------------------------- the base-and-patch rule
#
# The letter p in a version mark always means "patch, after the plain
# version" (OpenSSH 9.7p1, sudo 1.9.5p2, NTP 4.2.8p15, FreeBSD 13.2-p4,
# Adobe Commerce 2.4.7-p3). A version is "base and patch" when it ends in a
# number, the letter p and a number. One test per line of the rule table.


def test_patch_update_p_or_patch_n_same_inside_above_outside_below_maybe():
    # table line 1 (corrected): exact version equal to the base, update
    # p<n>/patch<n>: the same number is inside; the user's number above the
    # row's is outside; the user's number below it is a maybe (reason update)
    assert versions.judge(row(version="9.3", version_update="p1"),
                          "9.3p1").verdict == versions.AFFECTED
    # patch<n> is the same patch as p<n>, any case, zeros ignored
    assert versions.judge(row(version="9.3", version_update="patch1"),
                          "9.3p1").verdict == versions.AFFECTED
    assert versions.judge(row(version="9.3", version_update="P1"),
                          "9.3p1").verdict == versions.AFFECTED
    assert versions.judge(row(version="9.3", version_update="p01"),
                          "9.3p1").verdict == versions.AFFECTED
    # the user's patch above the row's: outside
    assert versions.judge(row(version="9.3", version_update="p1"),
                          "9.3p2").verdict == versions.NO
    # the user's patch below the row's: a maybe, reason update. The row can
    # mean "before p2", and p1 is then affected, so it is never a wrong "no"
    verdict = versions.judge(row(version="9.3", version_update="p2"),
                             "9.3p1")
    assert verdict.verdict == versions.MAYBE
    assert verdict.why == versions.WHY_UPDATE


def test_patch_update_with_a_suffix_above_outside_same_or_below_maybe():
    # table line 2 (corrected): update p<n>-<something> ("p2-rc1",
    # "p1-beta1"): the user's number above the row's is outside; the same or
    # a lower number a maybe, as today
    # above: outside
    assert versions.judge(row(version="9.3", version_update="p1-rc1"),
                          "9.3p2").verdict == versions.NO
    assert versions.judge(row(version="9.3", version_update="p1-beta1"),
                          "9.3p2").verdict == versions.NO
    # same: maybe, as today
    assert versions.judge(row(version="9.3", version_update="p1-rc1"),
                          "9.3p1").verdict == versions.MAYBE
    assert versions.judge(row(version="9.3", version_update="p1-beta1"),
                          "9.3p1").verdict == versions.MAYBE
    # below: maybe
    assert versions.judge(row(version="9.3", version_update="p2-rc1"),
                          "9.3p1").verdict == versions.MAYBE
    assert versions.judge(row(version="9.3", version_update="p2-beta1"),
                          "9.3p1").verdict == versions.MAYBE


def test_patch_exact_row_no_update_reads_the_other_rows():
    # table line 3: exact version equal to the base, no update: outside when
    # the CVE names a patch of this base in a row of its own, else a maybe
    assert versions.judge(row(version="9.3"), "9.3p1",
                          patched_bases={"9.3"}).verdict == versions.NO
    # a patch of another base does not make this row outside
    assert versions.judge(row(version="9.3"), "9.3p1",
                          patched_bases={"9.5"}).verdict == versions.MAYBE
    # no patch named at all: a maybe, as today
    assert versions.judge(row(version="9.3"), "9.3p1").verdict == versions.MAYBE


def test_patch_exact_row_any_other_update_is_as_today():
    # table line 4: any other update, as today (a maybe, reason update)
    verdict = versions.judge(row(version="9.3", version_update="sp1"), "9.3p1")
    assert verdict.verdict == versions.MAYBE
    assert verdict.why == versions.WHY_UPDATE


def test_patch_range_end_at_the_base_excluded_is_outside():
    # table line 5: an excluded end equal to the base: 10.6p2 comes after
    # 10.6, so it is outside; a platform row stays maybe unless outside, and
    # here it is outside
    assert versions.judge(row(end="10.6", end_incl=0),
                          "10.6p2").verdict == versions.NO
    assert versions.judge(row(end="10.6", end_incl=0, platform=1),
                          "10.6p2").verdict == versions.NO


def test_patch_range_end_at_the_base_included_is_a_maybe():
    # table line 6: an included end equal to the base: maybe, as today
    assert versions.judge(row(end="10.6", end_incl=1),
                          "10.6p2").verdict == versions.MAYBE


def test_patch_range_start_at_the_base_is_met():
    # table line 7: a start equal to the base, inclusive or excluded, is met
    assert versions.judge(row(start="10.6", start_incl=1),
                          "10.6p2").verdict == versions.AFFECTED
    assert versions.judge(row(start="10.6", start_incl=0),
                          "10.6p2").verdict == versions.AFFECTED


def test_patch_row_that_carries_the_patch_is_as_compared():
    # table line 8: an exact row whose version itself carries the patch is
    # compared as today; the patch rule does not reach it
    assert versions.judge(row(version="4.2.8p15"),
                          "4.2.8p15").verdict == versions.AFFECTED
    assert versions.judge(row(version="4.2.8p15"),
                          "4.2.8p1").verdict == versions.NO


# The correction's real rows: "before 4.2.8pN" is stored as rows naming the
# patches under the fix, so a patch below them is affected (a maybe) and a
# patch above them is past the fix (no).
_NTP_7427 = [
    row(version="4.2.8", version_update="p6"),
    row(version="4.2.8", version_update="p7"),
    row(version="4.2.8", version_update="p8"),
]
_NTP_15025 = [
    row(start="4.3.97", start_incl=1, end="4.3.101", end_incl=0),
    row(version="4.2.8", version_update="p11"),
    row(version="4.2.8", version_update="p12"),
    row(version="4.2.8", version_update="p13"),
    row(version="4.2.8", version_update="p14"),
]
_NTP_1548 = [row(version="4.2.8", version_update="p4")]


def test_ntp_patch_below_a_named_patch_is_maybe_above_is_no():
    # CVE-2016-7427 "before 4.2.8p9", CVE-2020-15025 "before 4.2.8p15",
    # CVE-2016-1548 "4.2.8p4 and earlier". 4.2.8p1 is below every named
    # patch, so it is affected (a maybe, reason update); 4.2.8p15 is above
    # them, so it is past the fix (no).
    for rows in (_NTP_7427, _NTP_15025, _NTP_1548):
        low = _fold(rows, "4.2.8p1")
        assert low.verdict == versions.MAYBE, low
        assert low.why == versions.WHY_UPDATE, low
        high = _fold(rows, "4.2.8p15")
        assert high.verdict == versions.NO, high


def test_ntp_patch_between_two_named_patches_is_maybe():
    # rows name p4 and p7, the user is on p5: above p4 (outside) but below
    # p7 (a maybe), so the CVE folds to a maybe, never a wrong "no"
    between = [row(version="4.2.8", version_update="p4"),
               row(version="4.2.8", version_update="p7")]
    verdict = _fold(between, "4.2.8p5")
    assert verdict.verdict == versions.MAYBE
    assert verdict.why == versions.WHY_UPDATE


_NTP_3405 = [
    row(version="4.2.8", version_update="p1"),
    row(version="4.2.8", version_update="p2"),
    row(version="4.2.8", version_update="p2-rc1"),
    row(version="4.3.0"),
]


def test_plain_versions_answer_as_before_over_the_fixtures():
    # the base-and-patch rule reaches only a version that ends in a number,
    # the letter p and a number. A plain version takes the path of today and
    # answers exactly as it did before the rule; these verdicts were checked
    # against the tree before this change over these same rows.
    ssh = _SSH_38408 + _SSH_6387
    for version, verdict in (
        ("9.3", versions.AFFECTED), ("9.7", versions.AFFECTED),
        ("10.6", versions.NO), ("8.5", versions.AFFECTED),
        ("9.8", versions.NO), ("4.4", versions.AFFECTED),
    ):
        assert _fold(ssh, version).verdict == verdict, version
    for version, verdict in (
        ("4.2.8", versions.MAYBE), ("4.3.0", versions.AFFECTED),
        ("4.2.7", versions.NO),
    ):
        assert _fold(_NTP_3405, version).verdict == verdict, version
    for version, verdict in (
        ("1.9.5", versions.AFFECTED), ("1.9.4", versions.AFFECTED),
        ("1.8.31", versions.AFFECTED), ("1.9.6", versions.NO),
    ):
        assert _fold(_SUDO_3156, version).verdict == verdict, version


def test_a_patch_number_of_any_length_never_raises():
    row = {"version": "9.7", "version_update": "p1"}
    long_row = {"version": "9.7", "version_update": "p" + "1" * 5000}
    assert versions.judge(row, "9.7p" + "1" * 5000).verdict != versions.AFFECTED
    assert versions.judge(long_row, "9.7p1").verdict == versions.MAYBE


# ------------------------------------------------- the package part
#
# A package version carries the number of its package after a hyphen that
# is followed by a digit ("2.4.52-1ubuntu4", "2.4.52-3.el9",
# "2.4.52-1~deb12u1"). That part is not the program's: a row that
# holds the version the package was made from cannot put the version
# outside, because whether the package holds the repair cannot be known.
# One test per column of the table, over the eleven texts below.

_PACKAGE_TEXTS = [
    "2.4.52-1ubuntu4", "2.4.52-1ubuntu4.7", "2.4.52-1", "2.4.52-2+deb11u1",
    "2.4.52-3.el9_1.2", "2.4.52-1~deb12u1", "2.4.52", "2.4.52.1", "2.4.52a",
    "2.4.51-9", "2.4.53-1",
]

# the texts whose base is the end itself: only the package part lifts them
# above an inclusive end at 2.4.52
_PACKAGE_AT_BASE = {
    "2.4.52-1ubuntu4", "2.4.52-1ubuntu4.7", "2.4.52-1", "2.4.52-2+deb11u1",
    "2.4.52-3.el9_1.2", "2.4.52-1~deb12u1",
}


def _package_range(end, end_incl, **over):
    """One range row over 2.4.0 to `end`, the shape of the table."""
    return row(version="*", start="2.4.0", start_incl=1, end=end,
               end_incl=end_incl, **over)


def test_package_base_reads_the_version_before_a_hyphen_and_a_digit():
    assert versions._package_base("2.4.52-1ubuntu4") == "2.4.52"
    assert versions._package_base("2.4.52-3.el9_1.2") == "2.4.52"
    assert versions._package_base("2.4.52-1~deb12u1") == "2.4.52"
    # no hyphen before a digit: no package part
    assert versions._package_base("2.4.52") is None
    assert versions._package_base("2.4.52.1") is None
    assert versions._package_base("2.4.52a") is None
    assert versions._package_base("2.4.7-p3") is None      # a patch mark
    assert versions._package_base("16.1-rc1") is None      # a pre-release
    assert versions._package_base("-1ubuntu4") is None     # no base at all
    assert versions._package_base("2024-10-05") is None    # a date
    assert versions._package_base("2024-10") is None
    assert versions._package_base("2024-10-05-2") == "2024-10-05"
    assert versions._package_base("2024.1-2") == "2024.1"
    assert versions._package_base(None) is None
    assert versions._package_base(7) is None


@pytest.mark.parametrize("text", _PACKAGE_TEXTS)
def test_package_version_against_an_inclusive_end_at_the_base(text):
    # the end at the base: a version above the end only because of its
    # package part is a maybe (reason update); a text that is the base,
    # below it or really above it answers as before
    verdict = versions.judge(_package_range("2.4.52", 1), text)
    if text in _PACKAGE_AT_BASE:
        assert verdict == (versions.MAYBE, versions.WHY_UPDATE, None, None)
    elif text in ("2.4.52", "2.4.51-9"):
        # the base itself and a base below the end: affected, as before
        assert verdict == (versions.AFFECTED, None, None, "2.4.52")
    else:
        # 2.4.52.1, 2.4.52a and 2.4.53-1 are really above the end
        assert verdict == (versions.NO, None, None, None)


@pytest.mark.parametrize("text", _PACKAGE_TEXTS)
def test_package_version_against_an_inclusive_end_below(text):
    # the end below every base here: every text is really above it, a "no"
    # as before (the rule never turns a real "no" into a maybe)
    assert versions.judge(_package_range("2.4.50", 1), text) == (
        versions.NO, None, None, None
    )


@pytest.mark.parametrize("text", _PACKAGE_TEXTS)
def test_package_version_against_an_inclusive_end_above(text):
    # the end above the base: inside, affected as before; "2.4.53-1" meets
    # the rule from above (its base is the end), so it is a maybe
    verdict = versions.judge(_package_range("2.4.53", 1), text)
    if text == "2.4.53-1":
        assert verdict == (versions.MAYBE, versions.WHY_UPDATE, None, None)
    else:
        assert verdict == (versions.AFFECTED, None, None, "2.4.53")


@pytest.mark.parametrize("text", _PACKAGE_TEXTS)
def test_package_version_against_an_exclusive_end_at_the_base(text):
    # an exclusive end is not touched: "2.4.52-1ubuntu4" is outside "before
    # 2.4.52", because 2.4.52 is; only a base below the end stays inside
    verdict = versions.judge(_package_range("2.4.52", 0), text)
    if text == "2.4.51-9":
        assert verdict == (versions.AFFECTED, None, "2.4.52", None)
    else:
        assert verdict == (versions.NO, None, None, None)


@pytest.mark.parametrize("text", _PACKAGE_TEXTS)
def test_package_version_against_an_exact_row_at_the_base(text):
    # an exact row at the packaged version cannot say "no" either; where
    # `begins_whole` already made it a maybe the reason stays "version"
    expected = {
        "2.4.52-1ubuntu4": (versions.MAYBE, versions.WHY_UPDATE, None, None),
        "2.4.52-1ubuntu4.7": (versions.MAYBE, versions.WHY_UPDATE, None, None),
        "2.4.52-1": (versions.MAYBE, versions.WHY_VERSION, None, None),
        "2.4.52-2+deb11u1": (versions.MAYBE, versions.WHY_UPDATE, None, None),
        "2.4.52-3.el9_1.2": (versions.MAYBE, versions.WHY_UPDATE, None, None),
        "2.4.52-1~deb12u1": (versions.MAYBE, versions.WHY_UPDATE, None, None),
        "2.4.52": (versions.AFFECTED, None, None, None),
        "2.4.52.1": (versions.MAYBE, versions.WHY_VERSION, None, None),
        "2.4.52a": (versions.NO, None, None, None),
        "2.4.51-9": (versions.NO, None, None, None),
        "2.4.53-1": (versions.NO, None, None, None),
    }
    assert versions.judge(row(version="2.4.52"), text) == expected[text]


def test_package_version_on_a_platform_row_is_a_platform_maybe():
    # the platform reason decides first, as today
    verdict = versions.judge(
        _package_range("2.4.52", 1, platform=1), "2.4.52-1ubuntu4"
    )
    assert verdict == (versions.MAYBE, versions.WHY_PLATFORM, None, None)


def test_package_version_with_a_lower_limit_outside_stays_no():
    # a lower limit that says outside still wins over the uncertain end
    verdict = versions.judge(
        row(version="*", start="2.4.53", start_incl=1,
            end="2.4.52", end_incl=1),
        "2.4.52-1ubuntu4",
    )
    assert verdict == (versions.NO, None, None, None)


@pytest.mark.parametrize("bounds, inside, outside", [
    ({"start": "13.1", "start_incl": 1, "end": "13.1-49.15"},
     "13.1-49.13", "13.1-51.15"),
    ({"end": "7.1.1-15", "end_incl": 1}, "7.1.1-15", "7.1.1-20"),
])
def test_a_maker_who_writes_the_hyphen_is_compared_as_before(
        bounds, inside, outside):
    # NetScaler and ImageMagick count behind the hyphen: a repaired version
    # stays repaired, although the version before the hyphen is inside
    held = row(version="*", **bounds)
    assert versions.judge(held, inside).verdict == versions.AFFECTED
    assert versions.judge(held, outside).verdict == versions.NO


def test_a_hyphen_behind_another_version_does_not_decide():
    # Synology: 7.1-42661 came before 7.1.1-42962, though 42661 is above 1
    held = row(version="*", start="7.1", start_incl=1, end="7.1.1-42962")
    assert versions.judge(held, "7.1-42661") == (
        versions.MAYBE, versions.WHY_UPDATE, None, None)
    assert versions.judge(held, "7.1.1-42962").verdict == versions.NO
    assert versions.judge(held, "7.2-64570").verdict == versions.NO


def test_package_version_judged_past_stays_as_it_was():
    # past=True (the update advice) is untouched: an inclusive end at the
    # version is outside for a version just after it
    assert versions.judge(
        _package_range("2.4.52", 1), "2.4.52-1ubuntu4", past=True
    ) == (versions.NO, None, None, None)


def test_base_and_patch_version_with_a_package_part():
    # "8.9p1-3ubuntu0.6" against an inclusive end of "8.9p1": never "not
    # affected" only because of the package part
    assert versions.judge(
        _package_range("8.9p1", 1) | {"start": "8.9"}, "8.9p1-3ubuntu0.6"
    ) == (versions.MAYBE, versions.WHY_UPDATE, None, None)
    # an exclusive end is untouched
    assert versions.judge(
        _package_range("8.9p1", 0) | {"start": "8.9"}, "8.9p1-3ubuntu0.6"
    ) == (versions.NO, None, None, None)
    # the same idea from the patch side: "9.7p1-3" against "9.7p1"
    assert versions.judge(
        _package_range("9.7p1", 1) | {"start": "9.7"}, "9.7p1-3"
    ) == (versions.MAYBE, versions.WHY_UPDATE, None, None)


def test_base_and_patch_row_with_an_update_stays_a_maybe():
    # "8.9" with update "p1" against "8.9p1-3ubuntu0.6": the row already
    # answered a maybe (reason update) before the rule, and it still does
    assert versions.judge(
        row(version="8.9", version_update="p1"), "8.9p1-3ubuntu0.6"
    ) == (versions.MAYBE, versions.WHY_UPDATE, None, None)
    # the plain "8.9p1" against the same row stays affected (the patch rule)
    assert versions.judge(row(version="8.9", version_update="p1"), "8.9p1") \
        == (versions.AFFECTED, None, None, None)
