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
