"""Tests for reported.py (task 67): the product data of the reporter's
`affected` field, and how sources.py calls it. No network, small feeds
written in the test."""

import json
import random
from functools import reduce
from pathlib import Path

import pytest

from cveque_lib import operations, reported, service, sources, store, versions

# The names file the tests use: the hand part of the task and nothing
# learned (the learned part is tested through the shipped file and the
# tool's own rules, below).
NAMES = {
    "hand": {
        "linux:linux": "linux:linux_kernel",
        "the_gnu_c_library:glibc": "gnu:glibc",
    },
    "products": {},
    "vendors": {},
}

EMPTY_NAMES = {"hand": {}, "products": {}, "vendors": {}}


def shape(row):
    """The version part of one row, for a short assertion."""
    assert row["version_update"] == "" and row["platform"] == 0
    return (row["version"], row["start"], row["start_incl"],
            row["end"], row["end_incl"])


def shapes(rows):
    return [shape(row) for row in rows]


def cve_with(*entries):
    return {"id": "CVE-2026-00001",
            "affected": [{"source": "test", "affectedData": list(entries)}]}


def rows_of(cve, names=NAMES):
    return reported.reported_rows(cve, names)


# ---------------------------------------------------------------- 3a: reading
# One version object into an interval with a status.


@pytest.mark.parametrize("word", ["0", "", "*", "n/a", "unspecified", "unknown"])
def test_open_start_words_with_a_bound(word):
    # "0", "", "*", "n/a", "unspecified", "unknown" with a bound: open start
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": word, "lessThan": "2.0",
                           "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("", "", 0, "2.0", 0)]


def test_less_than_is_exclusive_and_less_than_or_equal_inclusive():
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [
                 {"version": "1.0", "lessThan": "2.0", "status": "affected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [("", "1.0", 1, "2.0", 0)]
    entry["versions"] = [
        {"version": "1.0", "lessThanOrEqual": "2.0", "status": "affected"},
    ]
    assert shapes(rows_of(cve_with(entry))) == [("", "1.0", 1, "2.0", 1)]


@pytest.mark.parametrize("key", ["lessThan", "lessThanOrEqual"])
def test_a_star_bound_is_an_open_end(key):
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.0", key: "*", "status": "affected"}]}
    # The range has no end: the absent default adds the unsure row.
    assert shapes(rows_of(cve_with(entry))) == [("", "1.0", 1, "", 0),
                                                ("-", "", 0, "", 0)]


def test_star_suffix_bounds():
    # lessThanOrEqual "6.1.*": end 6.2 exclusive; lessThan "6.1.*": the
    # same as lessThan "6.1".
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "0", "lessThanOrEqual": "6.1.*",
                           "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("", "", 0, "6.2", 0)]
    entry["versions"] = [{"version": "0", "lessThan": "6.1.*",
                          "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("", "", 0, "6.1", 0)]
    entry["versions"] = [{"version": "6.1.195", "lessThanOrEqual": "6.1.*",
                          "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("", "6.1.195", 1, "6.2", 0)]
    # the last number before ".*" plus one, whatever the width
    entry["versions"] = [{"version": "0", "lessThanOrEqual": "6.*",
                          "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("", "", 0, "7", 0)]
    entry["versions"] = [{"version": "0", "lessThanOrEqual": "1.2.3.*",
                          "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("", "", 0, "1.2.4", 0)]


@pytest.mark.parametrize("word", ["0", "n/a", "unspecified", "unknown", "-", "*"])
def test_an_exact_unsure_word_is_unsure(word):
    # Neither bound: one exact version; an exact "0", "n/a",
    # "unspecified", "unknown", "-" or "*": unsure.
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": word, "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_a_comparison_held_in_the_version_text():
    unsure = ("-", "", 0, "", 0)
    cases = [
        ("< 10.1.2", [("", "", 0, "10.1.2", 0)]),
        (">= 2.2.1, < 2.4.1", [("", "2.2.1", 1, "2.4.1", 0)]),
        ("> 1.0, <= 2.0", [("", "1.0", 0, "2.0", 1)]),
        # An exact version has no end: the absent default adds the unsure.
        ("= 3.3.4", [("3.3.4", "", 0, "", 0), unsure]),
        ("1.2.3 and earlier", [("", "", 0, "1.2.3", 1)]),
        ("1.2.3 and prior", [("", "", 0, "1.2.3", 1)]),
        ("1.2.3 AND OLDER", [("", "", 0, "1.2.3", 1)]),
        ("prior to 2.0", [("", "", 0, "2.0", 0)]),
        ("all stable versions prior to 2.0", [("", "", 0, "2.0", 0)]),
        ("before 2.0", [("", "", 0, "2.0", 0)]),
        ("ALL STABLE VERSIONS BEFORE 2.0", [("", "", 0, "2.0", 0)]),
    ]
    for text, want in cases:
        entry = {"vendor": "Acme", "product": "Widget",
                 "versions": [{"version": text, "status": "affected"}]}
        assert shapes(rows_of(cve_with(entry))) == want, text


def test_nothing_else_is_parsed_from_text():
    # "1.0 and later" holds no form of the task: unreadable, and a bare
    # affected default is unsure. "All Versions Before 2.0" has no word
    # between "all" and "versions": also unreadable.
    for text in ["1.0 and later", "All Versions Before 2.0", "2.0 unless"]:
        entry = {"vendor": "Acme", "product": "Widget",
                 "defaultStatus": "affected",
                 "versions": [{"version": text, "status": "affected"}]}
        assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)], text


def test_readability_of_a_version_text():
    # At most 64 characters, no spaces, a digit or v + digit at the start
    # (the v removed).
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "v1.2.3", "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("1.2.3", "", 0, "", 0),
                                                ("-", "", 0, "", 0)]
    long_version = "1" + ".0" * 32  # 65 characters
    assert len(long_version) == 65
    entry["versions"] = [{"version": long_version, "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    entry["versions"] = [{"version": "1.2 3", "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    entry["versions"] = [{"version": "abc", "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_a_hash_is_not_readable():
    # versionType "git", or 7 to 40 characters of 0-9a-f with a letter and
    # no dot.
    for version in ["abcdef1", "d829e9c4112b52f4f00195900fd4c685f61365ab",
                    "0123456789abcdef"]:
        entry = {"vendor": "Acme", "product": "Widget",
                 "versions": [{"version": version, "status": "affected"}]}
        assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)], version
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.2.3", "versionType": "git",
                           "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    # All digits is a version, not a hash; a dot keeps it out of the hash.
    entry["versions"] = [{"version": "1234567", "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("1234567", "", 0, "", 0),
                                                ("-", "", 0, "", 0)]


def test_a_package_version_is_not_readable():
    # versionType "rpm" or "dpkg", or an epoch: the version of a package,
    # not of the product.
    for over in [{"versionType": "rpm"}, {"versionType": "dpkg"}]:
        obj = {"version": "1.2.3-1.el9", "status": "affected"}
        obj.update(over)
        entry = {"vendor": "Acme", "product": "Widget", "versions": [obj]}
        assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "0:1.2-3.el9", "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_changes_cut_the_interval_in_order():
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "2.0", "lessThan": "3.0",
                           "status": "affected",
                           "changes": [{"at": "2.5", "status": "unaffected"}]}]}
    # The affected part is [2.0, 2.5); the unaffected part is no row here
    # (the absent default reads the affected intervals).
    assert shapes(rows_of(cve_with(entry))) == [("", "2.0", 1, "2.5", 0)]
    entry["versions"][0]["changes"] = [
        {"at": "2.5", "status": "unaffected"},
        {"at": "2.7", "status": "affected"},
    ]
    assert shapes(rows_of(cve_with(entry))) == [
        ("", "2.0", 1, "2.5", 0), ("", "2.7", 1, "3.0", 0),
    ]


def test_an_unreadable_at_makes_the_entry_unsure():
    # A readable interval and an unreadable `at`: the entry is unsure.
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "2.0", "lessThan": "3.0",
                           "status": "affected",
                           "changes": [{"at": "2.5 with Helm",
                                        "status": "unaffected"}]}]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    # Even under "unaffected", where the entry would otherwise give no row.
    entry["defaultStatus"] = "unaffected"
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


# ---------------------------------------------------------------- 3b: the defaults


# CVE-2026-145930 word for word, from the 2026 feed.
LINUX_CVE = {
    "id": "CVE-2026-145930",
    "vulnStatus": "Received",
    "affected": [
        {
            "source": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
            "affectedData": [
                {
                    "vendor": "Linux",
                    "product": "Linux",
                    "defaultStatus": "unaffected",
                    "programFiles": ["net/tls/tls_sw.c"],
                    "repo": "https://git.kernel.org/pub/scm/linux/kernel/"
                            "git/stable/linux.git",
                    "versions": [
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "6d1faf94e3126a07d23a9de37452ec41a5944988",
                         "versionType": "git", "status": "affected"},
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "755292ce52d3f58ca2b120a6ced0b5148aeeb3d2",
                         "versionType": "git", "status": "affected"},
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "97ae4cfa3f287c2e5ed151a3e3de77f79bab975d",
                         "versionType": "git", "status": "affected"},
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "77c9d3270972304ee0b961fd1f83a99b53999b2c",
                         "versionType": "git", "status": "affected"},
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "8e14e50420794e31475a25531b0fd63a87fabf3e",
                         "versionType": "git", "status": "affected"},
                        {"version": "d829e9c4112b52f4f00195900fd4c685f61365ab",
                         "lessThan": "80a141905909ae1f46938180e7fb8c7291363c9a",
                         "versionType": "git", "status": "affected"},
                    ],
                },
                {
                    "vendor": "Linux",
                    "product": "Linux",
                    "defaultStatus": "affected",
                    "programFiles": ["net/tls/tls_sw.c"],
                    "repo": "https://git.kernel.org/pub/scm/linux/kernel/"
                            "git/stable/linux.git",
                    "versions": [
                        {"version": "4.20", "status": "affected"},
                        {"version": "0", "lessThan": "4.20",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "6.1.195", "lessThanOrEqual": "6.1.*",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "6.6.165", "lessThanOrEqual": "6.6.*",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "6.12.122", "lessThanOrEqual": "6.12.*",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "6.18.68", "lessThanOrEqual": "6.18.*",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "7.3.9", "lessThanOrEqual": "7.3.*",
                         "versionType": "semver", "status": "unaffected"},
                        {"version": "7.4", "lessThanOrEqual": "*",
                         "versionType": "original_commit_for_fix",
                         "status": "unaffected"},
                    ],
                },
            ],
        }
    ],
}


def test_the_linux_example_word_for_word():
    rows = rows_of(LINUX_CVE)
    assert {(row["vendor"], row["product"]) for row in rows} == {
        ("linux", "linux_kernel")
    }
    assert shapes(rows) == [
        ("", "4.20", 1, "6.1.195", 0),
        ("", "6.2", 1, "6.6.165", 0),
        ("", "6.7", 1, "6.12.122", 0),
        ("", "6.13", 1, "6.18.68", 0),
        ("", "6.19", 1, "7.3.9", 0),
    ]


def test_the_linux_example_judged_version_by_version():
    rows = rows_of(LINUX_CVE)
    best = lambda version: reduce(  # noqa: E731
        versions.better, [versions.judge(row, version) for row in rows]
    )
    assert best("6.12.121")[:2] == ("affected", None)
    assert best("6.12.121")[2] == "6.12.122"  # the fixed_in
    assert best("6.12.122")[0] == "no"
    assert best("6.12.130")[0] == "no"
    assert best("6.13.0")[0] == "affected"
    assert best("4.19.300")[0] == "no"
    assert best("7.4")[0] == "no"
    assert best(None)[0] == "maybe"


def test_default_affected_reads_the_readable_affected_when_no_unaffected():
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected",
             "versions": [
                 {"version": "1.0", "status": "affected"},
                 {"version": "2.0", "status": "affected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [
        ("1.0", "", 0, "", 0), ("2.0", "", 0, "", 0),
    ]


def test_default_affected_bare_is_unsure():
    # "a bare 'affected' is what people leave standing"
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected"}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    entry["versions"] = []
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_mixed_readable_and_unreadable_unaffected_is_unsure_as_a_whole():
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected",
             "versions": [
                 {"version": "0", "lessThan": "2.0", "status": "unaffected"},
                 {"version": "abcdef1", "versionType": "git",
                  "status": "unaffected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_an_exact_affected_version_inside_a_row_adds_nothing():
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected",
             "versions": [
                 {"version": "0", "lessThan": "2.0", "status": "unaffected"},
                 {"version": "1.5", "status": "affected"},
             ]}
    # The complement of [0, 2.0) is the row above 2.0; the exact 1.5 sits
    # inside the unaffected part and adds nothing.
    assert shapes(rows_of(cve_with(entry))) == [("", "2.0", 1, "", 0)]


def test_default_unaffected_gives_only_the_affected_intervals():
    entry = {"vendor": "Acme", "product": "Widget",
             "defaultStatus": "unaffected",
             "versions": [
                 {"version": "1.0", "lessThan": "2.0", "status": "affected"},
                 {"version": "3.0", "lessThan": "4.0", "status": "unaffected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [("", "1.0", 1, "2.0", 0)]


def test_default_unaffected_with_nothing_readable_gives_no_row():
    # The Linux git entry: "unaffected" over git hashes gives no row, so
    # the product is named as not affected.
    entry = {"vendor": "Linux", "product": "Linux",
             "defaultStatus": "unaffected",
             "versions": [
                 {"version": "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2",
                  "lessThan": "7ec192d753a5f0dbe36f4f16b3dbcccef49db3fc",
                  "versionType": "git", "status": "affected"},
             ]}
    assert rows_of(cve_with(entry)) == []


def test_default_unknown_adds_one_unsure_row():
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "unknown",
             "versions": [
                 {"version": "1.0", "lessThan": "2.0", "status": "affected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [
        ("", "1.0", 1, "2.0", 0), ("-", "", 0, "", 0),
    ]


def test_default_absent_adds_an_unsure_row_without_an_end():
    # A range has an end: no unsure row.
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.0", "lessThan": "2.0",
                           "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("", "1.0", 1, "2.0", 0)]
    # A list of exact versions says nothing about the others.
    entry["versions"] = [{"version": "1.0", "status": "affected"}]
    assert shapes(rows_of(cve_with(entry))) == [("1.0", "", 0, "", 0),
                                                ("-", "", 0, "", 0)]
    # No versions at all.
    entry["versions"] = []
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_no_versions_by_default():
    cases = {"affected": [("-", "", 0, "", 0)],
             "unknown": [("-", "", 0, "", 0)],
             None: [("-", "", 0, "", 0)],
             "unaffected": []}
    for default, want in cases.items():
        entry = {"vendor": "Acme", "product": "Widget"}
        if default is not None:
            entry["defaultStatus"] = default
        assert shapes(rows_of(cve_with(entry))) == want, default


# ---------------------------------------------------------------- 3c: comparing


def test_a_comparison_that_cannot_be_made_makes_the_entry_unsure():
    # "1.0" and "1.x1" cannot be compared, so sorting the unaffected
    # intervals fails: the entry is unsure.
    entry = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected",
             "versions": [
                 {"version": "1.0", "lessThan": "1.5", "status": "unaffected"},
                 {"version": "1.x1", "lessThan": "1.9", "status": "unaffected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


def test_an_interval_whose_start_is_above_its_end_names_no_version():
    # Garbage a feed can hold: "6.12" lessThanOrEqual "6.1" is empty.
    # Under the absent default it leaves no affected interval with an
    # end, so the entry is unsure.
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "6.12", "lessThanOrEqual": "6.1",
                           "status": "affected"}]}
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]
    # As an unaffected interval it subtracts nothing: the complement of
    # the one real interval stands.
    entry = {"vendor": "Acme", "product": "Widget",
             "defaultStatus": "affected",
             "versions": [
                 {"version": "0", "lessThan": "2.0", "status": "unaffected"},
                 {"version": "6.12", "lessThanOrEqual": "6.1",
                  "status": "unaffected"},
             ]}
    assert shapes(rows_of(cve_with(entry))) == [("", "2.0", 1, "", 0)]


# ---------------------------------------------------------------- 3d: together


def test_the_entries_of_one_product_are_put_together_same_rows_once():
    one = {"vendor": "Acme", "product": "Widget",
           "versions": [{"version": "1.0", "status": "affected"}]}
    two = {"vendor": "Acme", "product": "Widget",
           "versions": [{"version": "1.0", "status": "affected"},
                        {"version": "2.0", "status": "affected"}]}
    rows = rows_of(cve_with(one, two))
    # The rows of the first entry stand where they stand; the second adds
    # only what is new (the same rows once).
    assert shapes(rows) == [("1.0", "", 0, "", 0), ("-", "", 0, "", 0),
                            ("2.0", "", 0, "", 0)]


def test_a_weak_unsure_row_is_dropped_when_another_entry_gave_a_readable_row():
    hashes = {"vendor": "Acme", "product": "Widget",
              "defaultStatus": "affected",
              "versions": [{"version": "abcdef1", "versionType": "git",
                            "status": "affected"}]}
    readable = {"vendor": "Acme", "product": "Widget",
                "versions": [{"version": "1.0", "lessThan": "2.0",
                              "status": "affected"}]}
    # Alone, the hash entry's unsure row stands.
    assert shapes(rows_of(cve_with(hashes))) == [("-", "", 0, "", 0)]
    # Together with a readable entry, it is dropped.
    assert shapes(rows_of(cve_with(hashes, readable))) == [
        ("", "1.0", 1, "2.0", 0),
    ]
    # The order of the entries does not matter.
    assert shapes(rows_of(cve_with(readable, hashes))) == [
        ("", "1.0", 1, "2.0", 0),
    ]
    # A package version is weak the same way.
    package = {"vendor": "Acme", "product": "Widget",
               "defaultStatus": "affected",
               "versions": [{"version": "0:1.2-3.el9", "versionType": "rpm",
                             "status": "affected"}]}
    assert shapes(rows_of(cve_with(package, readable))) == [
        ("", "1.0", 1, "2.0", 0),
    ]


def test_an_unsure_row_not_from_hashes_or_packages_stays():
    bare = {"vendor": "Acme", "product": "Widget", "defaultStatus": "affected"}
    readable = {"vendor": "Acme", "product": "Widget",
                "versions": [{"version": "1.0", "lessThan": "2.0",
                              "status": "affected"}]}
    # The bare "affected" entry is unsure, and it is not from hashes: it
    # stays even beside a readable entry (the entries keep their order).
    assert shapes(rows_of(cve_with(bare, readable))) == [
        ("-", "", 0, "", 0), ("", "1.0", 1, "2.0", 0),
    ]


def test_more_than_200_rows_become_one_unsure_row():
    versions = [{"version": f"{i}.0", "status": "affected"}
                for i in range(1, 200)]
    entry = {"vendor": "Acme", "product": "Widget", "versions": versions}
    # 199 exacts and the unsure row of the absent default: 200 rows, kept.
    assert len(rows_of(cve_with(entry))) == 200
    entry["versions"].append({"version": "200.0", "status": "affected"})
    # 200 exacts and the unsure row: more than 200, one unsure instead.
    assert shapes(rows_of(cve_with(entry))) == [("-", "", 0, "", 0)]


# ---------------------------------------------------------------- section 4: the product id


def test_the_cpes_field_gives_the_product():
    entry = {"cpes": ["cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*:*"],
             "versions": [{"version": "1.0", "status": "affected"}]}
    rows = rows_of(cve_with(entry))
    assert {(row["vendor"], row["product"]) for row in rows} == {
        ("redhat", "enterprise_linux")
    }
    # The version field of the CPE is not used: the rows are the entry's.
    assert shapes(rows) == [("1.0", "", 0, "", 0), ("-", "", 0, "", 0)]


def test_both_cpe_spellings_and_several_products():
    entry = {"cpes": ["cpe:/a:redhat:logging:5",
                      "cpe:2.3:a:redhat:logging:5:*:*:*:*:*:*:*",
                      "cpe:2.3:o:gnu:glibc:2.39:*:*:*:*:*:*:*"],
             "versions": [{"version": "1.0", "status": "affected"}]}
    rows = rows_of(cve_with(entry))
    assert {(row["vendor"], row["product"]) for row in rows} == {
        ("redhat", "logging"), ("gnu", "glibc")
    }
    # One product each, all with the rows of the entry.
    assert len(rows) == 4


def test_hardware_only_gives_no_row():
    # Parts a and o only; an entry with only hardware (h) gives no row,
    # whatever the vendor and product fields say.
    entry = {"vendor": "F5", "product": "BIG-IP",
             "cpes": ["cpe:2.3:h:f5:big_ip:-:*:*:*:*:*:*:*"],
             "versions": [{"version": "1.0", "status": "affected"}]}
    assert rows_of(cve_with(entry)) == []


def test_an_escaped_colon_stays_inside_the_name():
    entry = {"cpes": [r"cpe:2.3:a:ruby\-lang:net\:\:imap:1.0:*:*:*:*:*:*:*"],
             "versions": [{"version": "1.0", "status": "affected"}]}
    rows = rows_of(cve_with(entry))
    assert {(row["vendor"], row["product"]) for row in rows} == {
        ("ruby-lang", "net::imap")
    }


def test_the_names_table_rule_two():
    names = {
        "hand": {"the_gnu_c_library:glibc": "gnu:glibc",
                 "dup:pair": "hand:wins"},
        "products": {"getsol:eopkg": "getsolus:eopkg",
                     "dup:pair": "products:loses"},
        "vendors": {"red_hat": "redhat"},
    }
    cases = [
        ("The GNU C Library", "glibc", ("gnu", "glibc")),       # hand
        ("getsol", "eopkg", ("getsolus", "eopkg")),             # products
        ("dup", "pair", ("hand", "wins")),                      # hand wins
        ("Red Hat", "Logging Subsystem", ("redhat", "logging_subsystem")),
        ("Other", "Thing", ("other", "thing")),                 # rule 3
    ]
    for vendor, product, want in cases:
        entry = {"vendor": vendor, "product": product,
                 "versions": [{"version": "1.0", "status": "affected"}]}
        rows = reported.reported_rows(cve_with(entry), names)
        got = {(row["vendor"], row["product"]) for row in rows}
        assert got == {want}, (vendor, product)


def test_the_clean_names_rule_three():
    cases = [
        ("D-Link", "DSL-2640B", ("d_link", "dsl_2640b")),
        ("  Red   Hat  ", "Thing", ("red_hat", "thing")),
        ("a.b", "c+d.e", ("a.b", "c+d.e")),   # "." and "+" stay
        ("_x_y_", "z", ("x_y", "z")),         # no "_" at the ends
        ("A B\tC", "D", ("a_b_c", "d")),      # a run of any kind is one "_"
    ]
    for vendor, product, want in cases:
        entry = {"vendor": vendor, "product": product,
                 "versions": [{"version": "1.0", "status": "affected"}]}
        rows = rows_of(cve_with(entry), EMPTY_NAMES)
        got = {(row["vendor"], row["product"]) for row in rows}
        assert got == {want}, (vendor, product)
    # At most 100 characters.
    entry = {"vendor": "A" * 150, "product": "p",
             "versions": [{"version": "1.0", "status": "affected"}]}
    rows = rows_of(cve_with(entry), EMPTY_NAMES)
    vendor = rows[0]["vendor"]
    assert len(vendor) == 100 and set(vendor) == {"a"}


def test_a_missing_or_placeholder_vendor_is_the_products_clean_name():
    for vendor in [None, "n/a", "unknown", "-", "*", "", 42]:
        entry = {"product": "Widget",
                 "versions": [{"version": "1.0", "status": "affected"}]}
        if vendor is not None:
            entry["vendor"] = vendor
        rows = rows_of(cve_with(entry), EMPTY_NAMES)
        assert {(row["vendor"], row["product"]) for row in rows} == {
            ("widget", "widget")
        }, vendor


def test_a_placeholder_product_gives_no_row():
    for product in [None, "n/a", "unknown", "-", "*", "", 42]:
        entry = {"vendor": "Acme",
                 "versions": [{"version": "1.0", "status": "affected"}]}
        if product is not None:
            entry["product"] = product
        assert rows_of(cve_with(entry), EMPTY_NAMES) == [], product


# ---------------------------------------------------------------- garbage types


def test_garbage_types_never_raise():
    garbage = [
        {},
        {"affected": "no"},
        {"affected": {}},
        {"affected": [None, "x", 5]},
        {"affected": [{"source": "s", "affectedData": "no"}]},
        {"affected": [{"affectedData": [None, "x", []]}]},
        {"affected": [{"affectedData": [
            {"vendor": 5, "product": [], "defaultStatus": 7, "cpes": "x",
             "packageName": 3, "versions": "no"},
            {"vendor": "Acme", "product": "Widget",
             "versions": [None, "x", 5, {"version": 5},
                          {"version": [1], "status": "affected"},
                          {"status": "affected"},
                          {"version": "1.0", "status": "affected",
                           "changes": "no"},
                          {"version": "1.0", "status": "affected",
                           "changes": [None, {"at": 5},
                                       {"at": "1.0", "status": 7}]}]},
        ]}]},
        {"affected": [{"affectedData": [
            {"vendor": "Acme", "product": "Widget", "defaultStatus": "no",
             "versions": [{"version": "1.0", "lessThan": 5,
                           "lessThanOrEqual": "x", "versionType": 9,
                           "status": "affected"}]},
        ]}]},
    ]
    for cve in garbage:
        rows = reported.reported_rows(cve, NAMES)  # must not raise
        for row in rows:
            assert isinstance(row, dict)
    assert reported.reported_rows(None, NAMES) == []
    assert reported.reported_rows("x", NAMES) == []
    assert reported.reported_rows({}, NAMES) == []


# ---------------------------------------------------------------- sources wiring


def test_affects_rows_reads_the_reporter_when_no_cpe_match():
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.0", "lessThan": "2.0",
                           "status": "affected"}]}
    cve = {"id": "CVE-2026-00002", "affected": [
        {"source": "test", "affectedData": [entry]}]}
    rows, broken = sources.affects_rows(cve)
    assert broken == 0
    assert len(rows) == 1
    assert (rows[0]["vendor"], rows[0]["product"]) == ("acme", "widget")
    assert shape(rows[0]) == ("", "1.0", 1, "2.0", 0)


def test_affects_rows_nvd_data_wins_and_is_never_mixed():
    # A CVE with a cpeMatch gives the CPE rows only, whatever the
    # reporter's field says.
    cve = {"id": "CVE-2026-00003",
           "configurations": {"nodes": [{"cpeMatch": [
               {"criteria": "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"}]}]},
           "affected": [{"source": "test", "affectedData": [
               {"vendor": "Acme", "product": "Widget",
                "versions": [{"version": "1.0", "status": "affected"}]}]}]}
    rows, broken = sources.affects_rows(cve)
    assert broken == 0
    assert [(row["vendor"], row["product"]) for row in rows] == [("f5", "nginx")]


def test_affects_rows_rejected_gets_no_reported_rows():
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.0", "status": "affected"}]}
    cve = {"id": "CVE-2026-00004", "vulnStatus": "Rejected",
           "affected": [{"source": "test", "affectedData": [entry]}]}
    rows, broken = sources.affects_rows(cve)
    assert rows == [] and broken == 0


def test_vendor_product_gives_the_first_reported_product():
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "1.0", "status": "affected"}]}
    cve = {"id": "CVE-2026-00005",
           "affected": [{"source": "test", "affectedData": [entry]}]}
    row = sources.cve_row(cve, 2026)
    assert row["vendor"] == "acme" and row["product"] == "widget"
    # A rejected CVE gets none; a CVE with no affected field none.
    cve["vulnStatus"] = "Rejected"
    assert sources.vendor_product(cve) == (None, None)
    assert sources.vendor_product({"id": "CVE-2026-00006"}) == (None, None)


def test_vendor_product_with_a_cpe_is_unchanged():
    cve = {"id": "CVE-2026-00007",
           "configurations": {"nodes": [{"cpeMatch": [
               {"criteria": "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"}]}]},
           "affected": [{"source": "test", "affectedData": [
               {"vendor": "Acme", "product": "Widget",
                "versions": [{"version": "1.0", "status": "affected"}]}]}]}
    assert sources.vendor_product(cve) == ("f5", "nginx")


# ---------------------------------------------------------------- the lookup


def _build_lookup(tmp_path, cve, version):
    """The snapshot of one CVE, asked through the public lookup."""
    conn = store.connect_new(tmp_path / "build.db")
    try:
        store.insert_cves(conn, [sources.cve_row(cve, 2026)])
        rows, broken = sources.affects_rows(cve)
        assert broken == 0
        numbers = {}
        for row in rows:
            num = store.product_number(
                conn, numbers, row["vendor"], row["product"])
            store.insert_affects(conn, [(
                num, cve["id"], row["version"], row["version_update"],
                row["start"], row["start_incl"], row["end"], row["end_incl"],
                row["platform"],
            )])
        store.finish_products(conn)
        systems = operations.lookup_systems(
            [{"ref": "t", "products": ["linux:linux_kernel"],
              "version": version}]
        )
        return service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
    finally:
        conn.close()


@pytest.mark.parametrize("version,verdict,fixed_in", [
    ("6.12.121", "affected", "6.12.122"),
    ("6.13.0", "affected", None),
    ("6.12.122", "absent", None),
    ("6.12.130", "absent", None),
    ("4.19.300", "absent", None),
    ("7.4", "absent", None),
    (None, "maybe", None),
])
def test_the_linux_example_through_lookup(tmp_path, version, verdict, fixed_in):
    answer = _build_lookup(tmp_path, LINUX_CVE, version)
    system = answer["systems"][0]
    cve_id = "CVE-2026-145930"
    if verdict == "affected":
        affected = [item for item in system["affected"] if item["cve"] == cve_id]
        assert len(affected) == 1
        if fixed_in is not None:
            assert affected[0]["fixed_in"] == fixed_in
        assert not [item for item in system["maybe"] if item["cve"] == cve_id]
    elif verdict == "maybe":
        maybe = [item for item in system["maybe"] if item["cve"] == cve_id]
        assert len(maybe) == 1
        assert maybe[0]["why"] == "version"
        assert not [item for item in system["affected"] if item["cve"] == cve_id]
    else:  # absent
        assert not [item for item in system["affected"] if item["cve"] == cve_id]
        assert not [item for item in system["maybe"] if item["cve"] == cve_id]
        assert system["not_affected"] >= 1


# ---------------------------------------------------------------- the property test


GRID = ["1.0", "1.2", "2.0", "2.2", "3.0", "3.2", "4.0", "4.2"]


def _random_entry(rng):
    """One random entry: readable versions only, so the plain check can
    read it version by version. A change, when it comes, has an `at`
    strictly inside the interval it cuts."""
    default = rng.choice(["affected", "unaffected", "unknown", None])
    versions_list = []
    for _ in range(rng.randint(0, 4)):
        obj = {"status": rng.choice(["affected", "unaffected"])}
        bounded = rng.random() >= 0.3
        if bounded:
            if rng.random() < 0.5:
                obj["version"] = "0"  # an open start
                obj["lessThan"] = rng.choice(GRID + ["*"])
            else:
                obj["version"] = rng.choice(GRID)
                bound = rng.choice(GRID + ["*"])
                if rng.random() < 0.5:
                    obj["lessThan"] = bound
                else:
                    obj["lessThanOrEqual"] = bound
            end = obj.get("lessThan", obj.get("lessThanOrEqual"))
            if rng.random() < 0.3 and end != "*":
                inside = [g for g in GRID
                          if (obj["version"] == "0"
                              or versions.compare_versions(
                                  g, obj["version"]) > 0)
                          and versions.compare_versions(g, end) < 0]
                if inside:
                    obj["changes"] = [{
                        "at": rng.choice(inside),
                        "status": rng.choice(["affected", "unaffected"]),
                    }]
        else:
            obj["version"] = rng.choice(GRID)  # an exact version
        versions_list.append(obj)
    entry = {"vendor": "Acme", "product": "Widget", "versions": versions_list}
    if default is not None:
        entry["defaultStatus"] = default
    return entry


def _in_interval(version, start, start_incl, end, end_incl):
    """True when the version is inside the interval (plain membership)."""
    if start is not None:
        found = versions.compare_versions(version, start)
        assert found is not None
        if found < 0 or (found == 0 and not start_incl):
            return False
    if end is not None:
        found = versions.compare_versions(version, end)
        assert found is not None
        if found > 0 or (found == 0 and not end_incl):
            return False
    return True


def _plain_empty(iv):
    """The plain check's reading of an interval that names no version:
    its start sits above its end."""
    _status, _kind, start, start_incl, end, end_incl = iv
    if start is None or end is None:
        return False
    found = versions.compare_versions(start, end)
    assert found is not None
    if found > 0:
        return True
    return found == 0 and not (start_incl and end_incl)


def _plain_intervals(entry):
    """The intervals of the entry, read plainly: (status, kind, start,
    start_incl, end, end_incl), the one change of every object already
    cut. Kind is "exact" for a version without a bound, "range" else."""
    out = []
    for obj in entry.get("versions", []):
        status = obj["status"]
        if "lessThan" in obj or "lessThanOrEqual" in obj:
            kind = "range"
            start = None if obj["version"] == "0" else obj["version"]
            if status == "affected" and obj.get("lessThan") == start:
                start = None  # "X" lessThan "X": everything before X
            start_incl = 0 if start is None else 1
            if "lessThan" in obj:
                end = None if obj["lessThan"] == "*" else obj["lessThan"]
                end_incl = 0
            else:
                end = (None if obj["lessThanOrEqual"] == "*"
                       else obj["lessThanOrEqual"])
                end_incl = 1
        else:
            kind = "exact"
            start = end = obj["version"]
            start_incl = end_incl = 1
        change = (obj.get("changes") or [None])[0]
        if change is not None:
            at, new_status = change["at"], change["status"]
            # The `at` sits strictly inside: the piece splits in two.
            out.append((status, kind, start, start_incl, at, 0))
            out.append((new_status, "range", at, 1, end, end_incl))
        else:
            out.append((status, kind, start, start_incl, end, end_incl))
    return [iv for iv in out if not _plain_empty(iv)]


def _plain_verdict(entry, version):
    """The verdict the entry's own words give for one version, checked
    version by version: "affected", "maybe" or "no"."""
    default = entry.get("defaultStatus")
    intervals = _plain_intervals(entry)
    affected = [iv for iv in intervals if iv[0] == "affected"]
    unaffected = [iv for iv in intervals if iv[0] == "unaffected"]
    inside_affected = any(
        _in_interval(version, iv[2], iv[3], iv[4], iv[5]) for iv in affected
    )
    if (
        default is None
        and not affected
        and any(iv[1] == "range" and iv[4] is None for iv in unaffected)
    ):
        # No default, no affected claim, an unaffected interval with an
        # open end: the reporter names the repaired versions, so the entry
        # reads as default "affected" (task 67, round 2).
        default = "affected"
    if default == "unaffected":
        return "affected" if inside_affected else "no"
    if default == "affected":
        if unaffected:
            for iv in unaffected:
                if _in_interval(version, iv[2], iv[3], iv[4], iv[5]):
                    return "no"
            return "affected"
        if not intervals:
            return "maybe"  # nothing readable: the entry is unsure
        return "affected" if inside_affected else "no"
    if default == "unknown":
        return "affected" if inside_affected else "maybe"
    # Absent: the affected intervals, plus one unsure row when no affected
    # interval has an end.
    if inside_affected:
        return "affected"
    if any(iv[1] == "range" and iv[4] is not None for iv in affected):
        return "no"
    return "maybe"


def test_random_intervals_against_a_plain_check():
    rng = random.Random(20261225)
    for case in range(300):
        entry = _random_entry(rng)
        cve = cve_with(entry)
        rows = reported.reported_rows(cve, EMPTY_NAMES)
        for version in GRID:
            want = _plain_verdict(entry, version)
            # the fold starts at "no": an entry that gives no rows at all
            got = reduce(
                versions.better,
                [versions.judge(row, version) for row in rows],
                versions.Judgement(versions.NO, None, None, None),
            )[0]
            assert got == want, (case, entry, version, got, want)


# --------------------------------------- task 67 round 2: the new reads


def test_rc_compare_orders_pre_releases():
    # The one helper in front of reported.py's comparisons (round 2, task 67
    # section 1): compare_versions says None for a pre-release, then the
    # numbers decide; equal numbers put the rc below the one without it, and
    # two rc's below each other by their number. Nothing else becomes
    # comparable.
    assert reported._rc_compare("7.4-rc1", "7.4") == -1
    assert reported._rc_compare("7.4", "7.4-rc1") == 1
    assert reported._rc_compare("7.4-rc1", "7.4-rc2") == -1
    assert reported._rc_compare("7.4-rc2", "7.4-rc1") == 1
    assert reported._rc_compare("7.4-rc1", "7.4-rc1") == 0
    assert reported._rc_compare("7.4", "7.4") == 0
    assert reported._rc_compare("6.12.100", "7.0") == -1
    assert reported._rc_compare("foo", "bar") is None


@pytest.mark.parametrize("default", [None, "unaffected", "affected", "unknown"])
def test_a_range_that_ends_where_it_starts_is_everything_before(default):
    # Google Chrome writes "150.0.1" lessThan "150.0.1": before 150.0.1
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "150.0.1", "lessThan": "150.0.1",
                           "status": "affected"}]}
    if default:
        entry["defaultStatus"] = default
    assert ("", "", 0, "150.0.1", 0) in shapes(rows_of(cve_with(entry)))
    # with an inclusive end it is that one version, as written
    entry["versions"][0] = {"version": "8.1", "lessThanOrEqual": "8.1",
                            "status": "affected"}
    assert ("", "8.1", 1, "8.1", 1) in shapes(rows_of(cve_with(entry)))


def test_absent_default_with_an_open_unaffected_reads_as_affected():
    # Round 2, task 67 section 2b: no defaultStatus, no affected claim at
    # all, and an unaffected interval with an open end: the reporter names
    # the repaired versions, so the entry reads as default "affected". Below
    # them is affected; without the rule it would be one unsure row.
    entry = {"vendor": "Acme", "product": "Widget",
             "versions": [{"version": "2.0", "lessThanOrEqual": "*",
                           "status": "unaffected"}]}
    rows = rows_of(cve_with(entry))
    best = lambda v: reduce(  # noqa: E731
        versions.better, [versions.judge(row, v) for row in rows])
    assert best("1.0")[0] == "affected"
    assert best("2.0")[0] == "no"
    assert best("3.0")[0] == "no"


def test_a_lone_unsure_row_with_a_cpe_version_becomes_a_package_row():
    # Round 2, task 67 section 3: a bare "affected" is one unsure row, but
    # the CPE it came from names the release, so the row carries that release
    # as its version with version_update "package". judge then says "no" for
    # another release and a maybe (reason update) for this one.
    entry = {"cpes": ["cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*:*"],
             "defaultStatus": "affected"}
    rows = rows_of(cve_with(entry))
    assert len(rows) == 1
    row = rows[0]
    assert (row["vendor"], row["product"]) == ("redhat", "enterprise_linux")
    assert row["version"] == "9"
    assert row["version_update"] == "package"
    assert row["start"] == "" and row["end"] == ""
    best = lambda v: reduce(versions.better, [versions.judge(row, v)])  # noqa: E731
    assert best("8")[0] == "no"
    assert best("9")[:2] == ("maybe", "update")
    assert best("9.4")[:2] == ("maybe", "update")
    assert best(None)[0] == "maybe"


def test_several_cpe_versions_give_one_package_row_each():
    # Round 2, task 67 section 3: an entry with several CPE versions gives
    # one package row per version.
    entry = {"cpes": ["cpe:/o:redhat:enterprise_linux:8",
                      "cpe:/o:redhat:enterprise_linux:9"],
             "defaultStatus": "affected"}
    rows = rows_of(cve_with(entry))
    by_version = {}
    for row in rows:
        by_version.setdefault(row["version"], []).append(row["version_update"])
    assert by_version == {"8": ["package"], "9": ["package"]}


# ---------------------------------------------------------------- the names file


def test_the_shipped_names_file_is_valid_sorted_and_not_empty():
    path = Path(reported.__file__).resolve().parent / "reported_names.json"
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert isinstance(data, dict)
    assert list(data.keys()) == ["hand", "products", "vendors"]
    for part in ("hand", "products", "vendors"):
        table = data[part]
        assert isinstance(table, dict), part
        keys = list(table.keys())
        assert keys == sorted(keys), f"{part} keys are not sorted"
        for key, value in table.items():
            assert isinstance(key, str) and key, (part, key)
            if part == "hand" and isinstance(value, list):
                # A hand entry may be a list of ids (task 67, round 2).
                assert value, (part, key)
                for item in value:
                    assert isinstance(item, str) and item, (part, key, item)
                    vendor, sep, product = item.partition(":")
                    assert sep and vendor and product, (part, key, item)
                continue
            assert isinstance(value, str) and value, (part, key)
            if part != "vendors":
                # hand and products hold a whole product id
                vendor, sep, product = value.partition(":")
                assert sep and vendor and product, (part, key, value)
    # The two hand entries of the task are there.
    assert data["hand"]["linux:linux"] == "linux:linux_kernel"
    assert data["hand"]["the_gnu_c_library:glibc"] == "gnu:glibc"
    # The task 67 round 2 hand entries are there, with their real targets.
    assert data["hand"]["apple:ios_and_ipados"] == ["apple:iphone_os",
                                                    "apple:ipados"]
    assert (data["hand"]["citrix:netscaler_adc"] ==
            "citrix:netscaler_application_delivery_controller")
    assert data["hand"]["wikimedia_foundation:mediawiki"] == "mediawiki:mediawiki"


def test_the_shipped_names_file_answers_the_linux_pair():
    # The file the refresh reads turns the Linux pair into the product
    # the lookup knows.
    rows = reported.reported_rows(LINUX_CVE)  # the shipped file
    assert rows and {(row["vendor"], row["product"]) for row in rows} == {
        ("linux", "linux_kernel")
    }


def test_load_names_tolerates_a_missing_or_broken_file(tmp_path):
    missing = reported.load_names(tmp_path / "no-such-file.json")
    assert missing == {"hand": {}, "products": {}, "vendors": {}}
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert reported.load_names(broken) == {
        "hand": {}, "products": {}, "vendors": {}
    }
    wrong_types = tmp_path / "wrong.json"
    wrong_types.write_text(
        json.dumps({"hand": {"a:b": 5, "c:d": None}, "products": "no",
                    "vendors": ["x"]}),
        encoding="utf-8",
    )
    assert reported.load_names(wrong_types) == {
        "hand": {}, "products": {}, "vendors": {}
    }