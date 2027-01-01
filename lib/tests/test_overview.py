"""The overview: anchors, windows, priorities, first, dots, names, ways,
kinds, descriptions, packages, the weakness fact and storage.

The fixtures go through the real store API, the real environment data
(places, does) and the real scoring rules, so a rule or data change shows
up here. Nothing here names a plugin: the packages come from records of
any source, the weakness from the fact "weakness" of any manifest.
"""

import copy
import json
import sqlite3

import pytest

from cveque_lib import (
    Library,
    LibraryError,
    environment,
    operations,
    overview,
    service,
    store,
)
from cveque_lib.config import Settings

# NVD 2.0 metrics, the shape select_cvss reads
VECTOR_DIRECT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def metrics(score, vector):
    return json.dumps({
        "cvssMetricV31": [{
            "source": "nvd@nist.gov",
            "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "vectorString": vector,
                "baseScore": score,
                "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
            },
        }],
    })


# The fixture rows. The anchor is 2026-12-20 (the newest published date),
# so the week window starts 2026-12-13 (inclusive).
ROWS = [
    # id, published, kev added, kev vendor/project, kev product,
    # vendor, product, description, score, vector, epss
    ("CVE-2026-0001", "2026-12-10T10:00:00Z", "2026-12-14", "Apache",
     "Tomcat", "apache", "tomcat",
     "A remote code execution flaw in Apache Tomcat.",
     9.8, VECTOR_DIRECT, 0.9),
    ("CVE-2026-0002", "2026-12-20T10:00:00Z", None, None, None,
     "microsoft", "windows_server_2019",
     "An elevation of privilege in Windows Server.",
     9.8, VECTOR_DIRECT, 0.7),
    ("CVE-2026-0003", "2026-12-14T10:00:00Z", None, None, None,
     "git", "git", "A path traversal issue in Git.",
     7.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", 0.1),
    ("CVE-2026-0004", "2026-12-13T10:00:00Z", None, None, None,
     None, None, "A documentation issue.", None, None, None),
    ("CVE-2026-0005", "2026-12-16T10:00:00Z", None, None, None,
     "rejected", "stuff", "REJECTED: not a vulnerability.",
     9.8, VECTOR_DIRECT, 0.9),  # rejected: never counted
    ("CVE-2026-0006", "2026-12-01T10:00:00Z", None, None, None,
     "old", "stuff", "An old flaw, outside the week.",
     9.8, VECTOR_DIRECT, 0.9),  # published before the week window
    ("CVE-2026-0007", "2025-06-01T10:00:00Z", "2026-12-15", "Mitel",
     "MiCollab", None, None,
     "A command injection in Mitel MiCollab.",
     9.6, VECTOR_DIRECT, 0.8),  # counted by its KEV date, not published
    ("CVE-2026-0008", "2026-12-18T10:00:00Z", None, None, None,
     None, None, "Another unscored issue.", None, None, None),
    ("CVE-2026-0009", "2026-12-17T10:00:00Z", None, None, None,
     "php", "php", "A minor issue in PHP.",
     5.0, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 0.05),
]


@pytest.fixture
def db(tmp_path):
    """The fixture snapshot, built through the real store API. The file
    name matches the pointer pattern, so the Library can find it."""
    conn = store.connect_new(tmp_path / "threat-20261222T000000Z.db")
    store.insert_cves(conn, [
        {
            "id": row[0],
            "feed_year": 2026,
            "status": "rejected" if row[0] == "CVE-2026-0005" else "ok",
            "published": row[1],
            "modified": row[1],
            "vendor": row[5],
            "product": row[6],
            "description": row[7],
            "metrics": metrics(row[8], row[9]) if row[8] is not None else None,
            "kev_added": None,  # replace_kev syncs it
        }
        for row in ROWS
    ])
    store.replace_epss(conn, [
        (row[0], row[10], row[10]) for row in ROWS if row[10] is not None
    ])
    store.replace_kev(conn, [
        {
            "id": row[0], "added": row[2], "due": "2027-01-01",
            "ransomware": 0, "name": f"{row[3]} {row[4]}",
            "vendor_project": row[3], "product": row[4],
        }
        for row in ROWS if row[2] is not None
    ])
    return conn


@pytest.fixture
def env():
    """The (Places, does) of the shipped environment data."""
    return overview.from_environment(environment.load_environment())


def answer_for(conn, env, period="week"):
    places, does = env
    return overview.compute_period(
        conn, period, places=places, does=does
    )


def by_id(answer):
    return {entry["cve"]: entry for entry in answer["first"]}


# ---------------------------------------------------------------- anchor


def test_anchor_is_the_newest_date(db):
    assert store.snapshot_anchor(db) == "2026-12-20"


def test_anchor_from_the_kev_date_alone(tmp_path):
    conn = store.connect_new(tmp_path / "kev-only.db")
    store.insert_cves(conn, [{
        "id": "CVE-2026-0001", "feed_year": 2026, "status": "ok",
        "published": None, "modified": None, "vendor": None,
        "product": None, "description": None, "metrics": None,
    }])
    store.replace_kev(conn, [{
        "id": "CVE-2026-0001", "added": "2026-12-15", "due": None,
        "ransomware": 0, "name": None,
    }])
    assert store.snapshot_anchor(conn) == "2026-12-15"


def test_window_boundaries(db, env):
    assert answer_for(db, env, "week")["since"] == "2026-12-13"
    assert answer_for(db, env, "month")["since"] == "2026-11-20"
    assert answer_for(db, env, "year")["since"] == "2025-12-20"


def test_empty_snapshot_still_answers(tmp_path, env):
    conn = store.connect_new(tmp_path / "empty.db")
    answer = answer_for(conn, env)
    assert answer == {
        "period": "week", "since": None, "total": 0, "unscored": 0,
        "counts": {"P1+": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0},
        "first_total": 0, "first": [], "next_total": 0, "next": [],
        "dots": [],
    }


def test_unknown_period_raises(db, env):
    with pytest.raises(ValueError):
        answer_for(db, env, "decade")


# ---------------------------------------------------------------- window


def test_week_counts_the_window_only(db, env):
    answer = answer_for(db, env, "week")
    # 0001 (KEV date), 0002, 0003, 0004 (published on the since day),
    # 0007 (KEV date), 0008, 0009: seven; 0005 rejected, 0006 too old
    assert answer["total"] == 7
    assert answer["unscored"] == 2
    assert answer["counts"] == {
        "P1+": 2, "P1": 1, "P2": 1, "P3": 0, "P4": 1,
    }
    assert answer["counts"]["P1+"] + answer["counts"]["P1"] \
        + answer["counts"]["P2"] + answer["counts"]["P3"] \
        + answer["counts"]["P4"] + answer["unscored"] == answer["total"]


def day_snapshot(tmp_path, published, kev):
    """A snapshot of plain rows: {id: publication time}, {id: KEV day}."""
    conn = store.connect_new(tmp_path / "day.db")
    store.insert_cves(conn, [{
        "id": cve, "feed_year": 2026, "status": "ok", "published": when,
        "modified": when, "vendor": None, "product": None,
        "description": "A flaw.", "metrics": metrics(9.8, VECTOR_DIRECT),
    } for cve, when in published.items()])
    store.replace_epss(conn, [(cve, 0.9, 0.9) for cve in published])
    store.replace_kev(conn, [{
        "id": cve, "added": added, "due": None, "ransomware": 0, "name": None,
    } for cve, added in kev.items()])
    return conn


def test_day_counts_24_hours_not_whole_days(tmp_path, env):
    conn = day_snapshot(tmp_path, {
        "CVE-2026-0001": "2026-12-31T17:15:09.120",  # the newest
        "CVE-2026-0002": "2026-12-30T17:15:09.120",  # 24 hours before it
        "CVE-2026-0003": "2026-12-30T17:15:09.119",  # just too old
        "CVE-2024-0004": "2024-03-01T10:00:00.000",  # old, CISA's day counts
        "CVE-2024-0005": "2024-03-01T10:00:00.000",  # old, listed too early
    }, {"CVE-2024-0004": "2026-12-30", "CVE-2024-0005": "2026-12-29"})
    answer = answer_for(conn, env, "day")
    assert answer["since"] == "2026-12-30"  # a day, as in every period
    assert answer["total"] == 3
    assert [e["cve"] for e in answer["first"]] == [
        "CVE-2024-0004", "CVE-2026-0001", "CVE-2026-0002",
    ]
    # each period holds the one before it
    assert answer_for(conn, env, "week")["total"] == 5


def test_day_over_new_year_and_a_later_kev_day(tmp_path, env):
    conn = day_snapshot(tmp_path, {
        "CVE-2027-0001": "2027-01-01T03:00:00.000",
        "CVE-2024-0002": "2024-03-01T10:00:00.000",
    }, {"CVE-2024-0002": "2027-01-02"})
    answer = answer_for(conn, env, "day")
    assert (answer["since"], answer["total"]) == ("2026-12-31", 2)


def test_day_without_a_publication_time_uses_whole_days(tmp_path, env):
    conn = day_snapshot(
        tmp_path, {"CVE-2026-0001": None}, {"CVE-2026-0001": "2026-12-15"}
    )
    answer = answer_for(conn, env, "day")
    assert (answer["since"], answer["total"]) == ("2026-12-14", 1)
    empty = store.connect_new(tmp_path / "empty.db")
    assert answer_for(empty, env, "day")["since"] is None


def test_month_and_year_add_the_older_cve(db, env):
    # 0006 (published 2026-12-01) joins from the month on
    assert answer_for(db, env, "month")["total"] == 8
    assert answer_for(db, env, "year")["total"] == 8


def test_rejected_never_counts(db, env):
    # the month total is 8 with 0006 in and 0005 (rejected) out
    month = answer_for(db, env, "month")
    assert month["total"] == 8
    assert "CVE-2026-0005" not in [e["cve"] for e in month["first"]]


def test_kev_date_counts_an_old_cve(db, env):
    # 0007 was published in 2025 but added to KEV on 2026-12-15
    answer = answer_for(db, env, "week")
    assert "CVE-2026-0007" in [e["cve"] for e in answer["first"]]


# ---------------------------------------------------------------- first


def test_first_holds_p1_plus_then_p1_by_epss(db, env):
    answer = answer_for(db, env, "week")
    # P1+ first (0001 epss 0.9, then 0007 epss 0.8), then P1 (0002)
    assert [e["cve"] for e in answer["first"]] == [
        "CVE-2026-0001", "CVE-2026-0007", "CVE-2026-0002",
    ]
    assert [e["priority"] for e in answer["first"]] == ["P1+", "P1+", "P1"]
    assert answer["first_total"] == 3


def test_first_order_within_a_priority_is_epss_high_to_low(tmp_path, env):
    conn = store.connect_new(tmp_path / "order.db")
    store.insert_cves(conn, [
        {
            "id": cve_id, "feed_year": 2026, "status": "ok",
            "published": "2026-12-15T10:00:00Z", "modified": None,
            "vendor": None, "product": None, "description": None,
            "metrics": metrics(9.0, VECTOR_DIRECT),
        }
        for cve_id in ("CVE-2026-1001", "CVE-2026-1002")
    ])
    store.replace_epss(conn, [
        ("CVE-2026-1001", 0.4, 0.4), ("CVE-2026-1002", 0.8, 0.8),
    ])
    answer = answer_for(conn, env)
    assert [e["cve"] for e in answer["first"]] == [
        "CVE-2026-1002", "CVE-2026-1001",
    ]


def test_first_capped_and_first_total_kept(db, env, monkeypatch):
    monkeypatch.setattr(overview, "FIRST_MAX", 2)
    answer = answer_for(db, env, "week")
    assert len(answer["first"]) == 2
    assert answer["first_total"] == 3  # the full number, not the shown


def test_first_entry_shape(db, env):
    answer = answer_for(db, env, "week")
    entry = by_id(answer)["CVE-2026-0001"]
    assert set(entry) == {
        "cve", "priority", "name", "product", "kind", "way", "packages",
        "packages_total", "can", "weakness", "cvss", "epss",
        "kev_added", "exploit", "description",
    }
    # "product" comes right after "name", as the contract shows
    assert [key for key in entry][:4] == ["cve", "priority", "name", "product"]
    # "exploit" sits between "kev_added" and "description", as the contract shows
    assert list(entry)[-3:] == ["kev_added", "exploit", "description"]
    assert entry["cvss"] == 9.8
    assert entry["epss"] == 0.9
    assert entry["kev_added"] == "2026-12-14"
    assert entry["exploit"] is None  # no exploit fact in the snapshot
    assert entry["weakness"] is None  # no weakness fact in the snapshot
    assert entry["can"] is None  # never invented
    # the fixture snapshot names no product for this CVE: null, never
    # invented from the name
    assert entry["product"] is None
    assert entry["packages"] == []
    assert entry["packages_total"] == 0


# ---------------------------------------------------------------- dots


def test_dots_shape_and_values(db, env):
    answer = answer_for(db, env, "week")
    # 0003 (P2, 7.0, epss 0.1) and 0009 (P4, 5.0, epss 0.05)
    assert sorted(map(tuple, answer["dots"])) == [
        (2, 70, 102, 1), (4, 50, 81, 1),
    ]


def test_dots_hold_the_rest_only(db, env):
    answer = answer_for(db, env, "week")
    dot_total = sum(entry[3] for entry in answer["dots"])
    rest = (answer["counts"]["P2"] + answer["counts"]["P3"]
            + answer["counts"]["P4"])
    assert dot_total == rest
    for entry in answer["dots"]:
        assert len(entry) == 4
        assert 2 <= entry[0] <= 4  # the priority index, P2 to P4


# ---------------------------------------------------------------- ways


def test_way_of_the_vectors():
    base = "CVSS:3.1/AV:{av}/AC:L/PR:{pr}/UI:{ui}/S:U/C:H/I:H/A:H"
    assert overview.way_of({"vector": base.format(av="N", pr="N", ui="N")}) \
        == "direct"
    assert overview.way_of({"vector": base.format(av="N", pr="L", ui="N")}) \
        == "account"
    assert overview.way_of({"vector": base.format(av="N", pr="N", ui="R")}) \
        == "click"
    assert overview.way_of({"vector": base.format(av="A", pr="N", ui="N")}) \
        == "near"
    assert overview.way_of({"vector": base.format(av="L", pr="N", ui="N")}) \
        == "in"
    assert overview.way_of({"vector": base.format(av="L", pr="N", ui="R")}) \
        == "open"


def test_way_of_no_vector():
    assert overview.way_of(None) == "none"
    assert overview.way_of({"vector": None}) == "none"
    assert overview.way_of({"vector": "garbage"}) == "none"
    assert overview.way_of({"vector": "CVSS:3.1/AC:L"}) == "none"


def test_way_of_reads_the_vector_through_the_one_reader(monkeypatch):
    # The overview reads a CVSS vector through the one reader:
    # facts.parse_vector; way_of holds no copy of the rule.
    from cveque_lib import facts

    seen = []

    def fake(vector):
        seen.append(vector)
        return {"AV": "N", "UI": "N", "PR": "N"}

    monkeypatch.setattr(facts, "parse_vector", fake)
    assert overview.way_of({"vector": "CVSS:3.1/AV:N/PR:N/UI:N"}) == "direct"
    assert seen == ["CVSS:3.1/AV:N/PR:N/UI:N"]


def test_first_entries_ways(db, env):
    entries = by_id(answer_for(db, env, "week"))
    # all three first entries are network, no UI, no PR: direct
    assert entries["CVE-2026-0001"]["way"] == "direct"
    assert entries["CVE-2026-0007"]["way"] == "direct"
    assert entries["CVE-2026-0002"]["way"] == "direct"


# ---------------------------------------------------------------- can


def test_can_of_reads_the_does_table(env):
    _places, does = env
    assert overview.can_of("CWE-89", does) == "read or change the database"
    assert overview.can_of("CWE-285", does) \
        == "do things they have no right to"
    assert overview.can_of("CWE-94", does) == "run their own code"


def test_can_of_unknown_is_null(env):
    _places, does = env
    assert overview.can_of("CWE-9999", does) is None
    assert overview.can_of(None, does) is None
    assert overview.can_of("", does) is None
    assert overview.can_of("no number here", does) is None


def test_weakness_fact_reaches_the_first_entry(db, env):
    # a manifest written before the fact field: the legacy table in
    # plugins/loader.py keeps answering it
    manifest = json.dumps({
        "id": "nvd_extra", "name": "NVD extra", "description": "",
        "url": None, "licence": "", "version": 1,
        "metrics": [{"id": "weakness", "label": "Weakness",
                     "type": "text", "help": ""}],  # no "fact" key
        "records": [],
    })
    store.set_source_row(db, "nvd_extra", manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(db, "nvd_extra", {"weakness": None})
    db.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2026-0001", nums["weakness"], "CWE-89"),
    )
    db.commit()
    entry = by_id(answer_for(db, env, "week"))["CVE-2026-0001"]
    assert entry["weakness"] == "CWE-89"
    assert entry["can"] == "read or change the database"


def test_exploit_fact_reaches_the_first_entry(db, env):
    # a manifest metric that declares fact="exploit": the entry shows true
    # for the CVE it answers, and null for the others, never false
    manifest = json.dumps({
        "id": "nvd_extra", "name": "NVD extra", "description": "",
        "url": None, "licence": "", "version": 2,
        "metrics": [{"id": "exploit_public", "label": "Exploit public",
                     "type": "flag", "help": "", "fact": "exploit"}],
        "records": [],
    })
    store.set_source_row(db, "nvd_extra", manifest, 2, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(
        db, "nvd_extra", {"exploit_public": None}
    )
    db.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2026-0001", nums["exploit_public"], 1),
    )
    db.commit()
    answer = by_id(answer_for(db, env, "week"))
    assert answer["CVE-2026-0001"]["exploit"] is True
    # the other first entries have no exploit value: null, never false
    assert answer["CVE-2026-0002"]["exploit"] is None
    assert answer["CVE-2026-0007"]["exploit"] is None


def test_exploit_stored_false_is_null_in_the_entry(db, env):
    # a flag stored false (0) is not "true": the entry shows null, the same
    # way the facts do (the exploit fact is never false)
    manifest = json.dumps({
        "id": "nvd_extra", "name": "NVD extra", "description": "",
        "url": None, "licence": "", "version": 2,
        "metrics": [{"id": "exploit_public", "label": "Exploit public",
                     "type": "flag", "help": "", "fact": "exploit"}],
        "records": [],
    })
    store.set_source_row(db, "nvd_extra", manifest, 2, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(
        db, "nvd_extra", {"exploit_public": None}
    )
    db.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2026-0001", nums["exploit_public"], 0),
    )
    db.commit()
    entry = by_id(answer_for(db, env, "week"))["CVE-2026-0001"]
    assert entry["exploit"] is None


def test_served_does_gives_the_same_words_as_the_can_of_every_row(db, env):
    """The does table GET /environment serves, read through can_of, gives
    the same words as the can of every first entry of every period."""
    _places, does = env
    # the served body's does is the environment's does, as it is
    served_body = environment.served(environment.load_environment())
    assert served_body["does"] == does

    manifest = json.dumps({
        "id": "nvd_extra", "name": "NVD extra", "description": "",
        "url": None, "licence": "", "version": 1,
        "metrics": [{"id": "weakness", "label": "Weakness",
                     "type": "text", "help": "", "fact": "weakness"}],
        "records": [],
    })
    store.set_source_row(db, "nvd_extra", manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(db, "nvd_extra", {"weakness": None})
    cwes = ["CWE-89", "CWE-79", "CWE-94", "CWE-9999", None]
    for i, cve_id in enumerate(sorted(by_id(answer_for(db, env, "year")))):
        if cwes[i % len(cwes)] is not None:
            db.execute(
                "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
                (cve_id, nums["weakness"], cwes[i % len(cwes)]),
            )
    db.commit()

    checked = 0
    for period in overview.PERIODS:
        answer = answer_for(db, env, period)
        for entry in answer["first"]:
            weakness = entry["weakness"]
            # the rule: the first number of the weakness text; unknown
            # (no number, or a number the table does not have) is no
            # sentence. The served does, read through can_of, gives the
            # same words as the overview's can.
            expected = overview.can_of(weakness, served_body["does"])
            assert entry["can"] == expected
            checked += 1
    assert checked > 0  # the rows were really read


# ---------------------------------------------------------------- names


def test_name_from_the_kev_fields(env):
    places, _ = env
    assert places.product_name("Apache", "Tomcat", None, None) \
        == "Apache Tomcat"
    assert places.product_name("Mitel", "MiCollab", None, None) \
        == "Mitel MiCollab"


def test_name_multiple_products_is_the_vendor(env):
    places, _ = env
    assert places.product_name("Apple", "Multiple Products", None, None) \
        == "Apple"


def test_name_empty_product_is_the_vendor(env):
    places, _ = env
    assert places.product_name("Apache", None, None, None) == "Apache"
    assert places.product_name("Apache", "", None, None) == "Apache"


def test_name_prefix_overlap_is_not_doubled(env):
    places, _ = env
    assert places.product_name("PHP Group", "PHP", None, None) == "PHP"
    assert places.product_name("Acronis", "Acronis Backup", None, None) \
        == "Acronis Backup"


def test_name_exception_table(env):
    places, _ = env
    assert places.product_name("Vercel", "Next.js", None, None) == "Next.js"


def test_name_from_the_cpe_pair_when_no_kev(env):
    places, _ = env
    assert places.product_name(None, None, "apache", "tomcat") == "Tomcat"
    assert places.product_name(
        None, None, "microsoft", "windows_server_2019"
    ) == "Windows Server 2019"


def test_name_when_nothing_is_named(env):
    places, _ = env
    assert places.product_name(None, None, None, None) == "No product named"
    assert places.product_name("", "", None, None) == "No product named"


def test_first_entry_names(db, env):
    entries = by_id(answer_for(db, env, "week"))
    assert entries["CVE-2026-0001"]["name"] == "Apache Tomcat"
    assert entries["CVE-2026-0007"]["name"] == "Mitel MiCollab"
    assert entries["CVE-2026-0002"]["name"] == "Windows Server 2019"


# ---------------------------------------------------------------- kinds


def test_kind_from_the_entities_and_patterns(env):
    places, _ = env
    assert places.place(
        "Apache Tomcat", [], "", cpe="apache:tomcat"
    ) == ("web", "Tomcat")
    assert places.place("Mitel MiCollab", [], "") == ("calls", "MiCollab")


def test_kind_from_packages(env):
    places, _ = env
    assert places.place("", ["log4j"], "") == ("lib-log", "log4j")
    assert places.place("", ["next.js"], "") == ("lib-frame", "next.js")


def test_kind_from_the_description_is_a_kind_never_a_job(env):
    places, _ = env
    # a description naming a library never makes it a library with a job
    assert places.place("", [], "a log4j flaw in the description") \
        == (None, None)
    assert places.place("", [], "WordPress plugin for stuff") == (
        "cms", "WordPress",
    )


def test_kind_none_is_honest(env):
    places, _ = env
    assert places.place("nonexistent-product-xyz", [], "") == (None, None)


def test_first_entry_kinds(db, env):
    entries = by_id(answer_for(db, env, "week"))
    assert entries["CVE-2026-0001"]["kind"] == "web"
    assert entries["CVE-2026-0007"]["kind"] == "calls"
    assert entries["CVE-2026-0002"]["kind"] == "laptop"


# ---------------------------------------------------------------- description


def test_description_is_the_cves_description(db, env):
    entries = by_id(answer_for(db, env, "week"))
    assert entries["CVE-2026-0001"]["description"] \
        == "A remote code execution flaw in Apache Tomcat."


def test_description_capped_at_330(env):
    places, does = env
    entry = overview._first_entry(
        {
            "id": "CVE-2026-9999", "kev_vendor": None, "kev_product": None,
            "cve_vendor": None, "cve_product": None,
            "description": "x" * 500, "kev_added": None,
        },
        1, 9.0, 0.5, {"vector": None}, places, does, {}, {}, {},
    )
    assert len(entry["description"]) == 330


def test_description_utf8_safe(env):
    places, does = env
    entry = overview._first_entry(
        {
            "id": "CVE-2026-9998", "kev_vendor": None, "kev_product": None,
            "cve_vendor": None, "cve_product": None,
            "description": "bad \ud800 surrogate", "kev_added": None,
        },
        1, 9.0, 0.5, {"vector": None}, places, does, {}, {}, {},
    )
    assert "\ud800" not in entry["description"]
    entry["description"].encode("utf-8")  # does not raise


# ---------------------------------------------------------------- packages


def test_packages_from_records_of_any_source(db, env):
    # an invented source: the overview must not know or care which one
    store.insert_records(db, [
        ("madeup", "packages", "CVE-2026-0001", "pypi", "django"),
        ("madeup", "packages", "CVE-2026-0001", "npm", "express"),
        ("madeup", "packages", "CVE-2026-0001", "npm", "zod"),
        ("madeup", "packages", "CVE-2026-0001", "go", "module/x"),
        ("madeup", "packages", "CVE-2026-0001", "go", "module/y"),
    ])
    db.commit()
    entry = by_id(answer_for(db, env, "week"))["CVE-2026-0001"]
    # sorted by (ecosystem, name), at most four shown, total counts all
    assert entry["packages"] == [
        {"ecosystem": "go", "name": "module/x"},
        {"ecosystem": "go", "name": "module/y"},
        {"ecosystem": "npm", "name": "express"},
        {"ecosystem": "npm", "name": "zod"},
    ]
    assert entry["packages_total"] == 5


def test_packages_absent_is_empty(db, env):
    entry = by_id(answer_for(db, env, "week"))["CVE-2026-0002"]
    assert entry["packages"] == []
    assert entry["packages_total"] == 0


# ---------------------------------------------------------------- storage


def test_build_and_load_round_trip(db, env):
    answers = overview.build_overviews(db, places=env[0], does=env[1])
    assert set(answers) == {"day", "week", "month", "year"}
    for period in answers:
        loaded = store.load_overview(db, period)
        assert loaded is not None
        assert loaded == answers[period]
        assert loaded["period"] == period


def test_load_overview_without_the_table(tmp_path):
    # a snapshot from before the overview: None, not an error
    conn = sqlite3.connect(tmp_path / "old.db")
    conn.execute("CREATE TABLE cves (id TEXT PRIMARY KEY)")
    conn.execute("CREATE TABLE kev (id TEXT PRIMARY KEY)")
    conn.commit()
    assert store.load_overview(conn, "week") is None
    conn.close()


def test_compute_period_works_without_the_table(db, env):
    db.execute("DROP TABLE overview")
    db.commit()
    answer = answer_for(db, env, "week")
    assert answer["period"] == "week"
    assert answer["total"] == 7


# ---------------------------------------------------------------- the library


def write_pointer(tmp_path, db_file):
    (tmp_path / "current.txt").write_text(db_file.name, encoding="utf-8")


def test_library_overview_served_from_the_snapshot(tmp_path, db, env):
    overview.build_overviews(db, places=env[0], does=env[1])
    db.close()
    db_file = tmp_path / "threat-20261222T000000Z.db"
    write_pointer(tmp_path, db_file)
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    answer = lib.overview("week")
    assert answer["period"] == "week"
    assert answer["total"] == 7
    assert [e["cve"] for e in answer["first"]][0] == "CVE-2026-0001"


def test_library_overview_computes_for_an_old_snapshot(tmp_path, db, env):
    db.execute("DROP TABLE overview")
    db.commit()
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    answer = lib.overview("week")
    assert answer["period"] == "week"
    assert answer["total"] == 7
    # computed once and kept: the second call answers from the cache
    assert lib.overview("week") == answer


def test_library_overview_default_period(tmp_path, db):
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    assert lib.overview()["period"] == "week"


def test_library_overview_period_validated(tmp_path, db):
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    with pytest.raises(LibraryError) as excinfo:
        lib.overview("decade")
    assert excinfo.value.code == "validation"


def test_library_overview_without_a_snapshot(tmp_path):
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    with pytest.raises(LibraryError) as excinfo:
        lib.overview("week")
    assert excinfo.value.code == "no_data"


# ---------------------------------------------------------------- operations


def test_operations_knows_the_overview():
    from cveque_lib import operations
    op = operations.operation("overview")
    assert op is not None
    assert op.method == "overview"
    assert operations.overview_period(None) == "week"
    assert operations.overview_period("month") == "month"
    assert operations.overview_period("year") == "year"
    with pytest.raises(LibraryError):
        operations.overview_period("decade")


def test_a_cvss_2_vector_gives_no_way():
    """CVSS 2 does not say whether someone has to click: no guess."""
    assert overview.way_of({"vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}) == "none"


# ---------------------------------------------------------------- tags and aliases


def _strip_tags_and_aliases(env_data):
    """A copy of the environment data with every `tags` and `aliases`
    field removed, entities and products alike."""
    stripped = copy.deepcopy(env_data)
    for key in ("entities", "products"):
        for item in stripped.get(key, []):
            if isinstance(item, dict):
                item.pop("tags", None)
                item.pop("aliases", None)
    return stripped


def test_tags_and_aliases_influence_no_priority(db):
    """The task's rule: tags and aliases are what a person types or how a
    team groups things; they change no priority. The overview's priority
    comes from `prioritize`, which never sees the environment, and the
    environment reaches the overview only through `Places`, which reads
    the cpe, the name and the role, never a tag or an alias. So the
    counts and every priority are the same with and without them."""
    env_data = environment.load_environment()
    places, does = overview.from_environment(env_data)
    with_tags = overview.compute_period(db, "week", places=places, does=does)

    stripped = _strip_tags_and_aliases(env_data)
    places2, does2 = overview.from_environment(stripped)
    without = overview.compute_period(db, "week", places=places2, does=does2)

    assert with_tags["counts"] == without["counts"]
    assert [e["priority"] for e in with_tags["first"]] == [
        e["priority"] for e in without["first"]
    ]
    # the placement is the same too: Places never reads a tag or an alias
    assert with_tags["first"] == without["first"]


# ---------------------------------------------------------------- products

# The fixture rows of the product tests: id, KEV vendor/project, KEV
# product, CPE vendor, CPE product, the products the snapshot lists for
# the CVE (vendor:product, as the affects rows name them).
PRODUCT_ROWS = [
    ("CVE-2026-1001", None, None, "apache", "tomcat",
     ["apache:tomcat"]),
    ("CVE-2026-1002", None, None, "microsoft", "windows_server_2019",
     ["microsoft:edge", "microsoft:windows_server",
      "microsoft:windows_10_1607"]),
    ("CVE-2026-1003", "Vercel", "Next.js", None, None, ["zeit:next.js"]),
    ("CVE-2026-1004", None, None, "cisco", "asa", []),
    ("CVE-2026-1005", "Apache", "Tomcat", None, None,
     ["apache:airflow", "tomcat:tomcat"]),
]


def build_products_snapshot(conn):
    """The PRODUCT_ROWS CVEs into the snapshot, with their product data
    written the way the build writes it: one affects row per product,
    every version."""
    store.insert_cves(conn, [
        {
            "id": row[0], "feed_year": 2026, "status": "ok",
            "published": "2026-12-15T10:00:00Z", "modified": None,
            "vendor": row[3], "product": row[4],
            "description": f"A flaw in {row[3] or 'something'}.",
            "metrics": metrics(9.8, VECTOR_DIRECT),
            "kev_added": None,
        }
        for row in PRODUCT_ROWS
    ])
    store.replace_epss(conn, [(row[0], 0.9, 0.9) for row in PRODUCT_ROWS])
    store.replace_kev(conn, [
        {
            "id": row[0], "added": "2026-12-15", "due": None,
            "ransomware": 0, "name": f"{row[1]} {row[2]}",
            "vendor_project": row[1], "product": row[2],
        }
        for row in PRODUCT_ROWS if row[1] is not None
    ])
    numbers = {}
    affects = []
    for row in PRODUCT_ROWS:
        for product_id in row[5]:
            vendor, _, product = product_id.partition(":")
            num = store.product_number(conn, numbers, vendor, product)
            affects.append((num, row[0], "", "", "", 0, "", 0, 0))
    store.insert_affects(conn, affects)
    store.finish_products(conn)
    conn.commit()


@pytest.fixture
def db_products(tmp_path):
    """The fixture snapshot with product data: one CVE per product rule."""
    conn = store.connect_new(tmp_path / "products-20261222T000000Z.db")
    build_products_snapshot(conn)
    return conn


def product_answer(db_products, env, *, same_of=None):
    return overview.compute_period(
        db_products, "week", places=env[0], does=env[1], same_of=same_of,
    )


def test_product_is_the_pair_the_snapshot_lists(db_products, env):
    entries = by_id(product_answer(db_products, env))
    # the CVE's own vendor/product pair is listed for it: that id
    assert entries["CVE-2026-1001"]["product"] == "apache:tomcat"


def test_product_is_the_one_sharing_most_words(db_products, env):
    entries = by_id(product_answer(db_products, env))
    # "Windows Server 2019" shares two words with windows_server, one
    # with windows_10_1607 and none with edge: the most wins
    assert entries["CVE-2026-1002"]["product"] == "microsoft:windows_server"


def test_product_ties_go_by_id(db_products, env):
    entries = by_id(product_answer(db_products, env))
    # "Apache Tomcat" shares one word with each listed product, so the
    # smaller id wins and the answer is stable
    assert entries["CVE-2026-1005"]["product"] == "apache:airflow"


def test_product_is_none_when_nothing_is_listed(db_products, env):
    entries = by_id(product_answer(db_products, env))
    # CVE-2026-1004 is the hardware-only CVE: its CPEs are all hardware,
    # and the build keeps only the software and OS parts, so the snapshot
    # lists no product for it. The name still shows; the product is never
    # invented from it.
    assert entries["CVE-2026-1004"]["product"] is None
    assert entries["CVE-2026-1004"]["name"] == "Asa"


def test_product_of_a_joined_name_is_the_group_id(db_products, env):
    same_of = environment.joined_maps(
        environment.load_environment()
    )["same_of"]
    joined = by_id(product_answer(db_products, env, same_of=same_of))
    # "zeit:next.js" stands in the vercel:next.js group, so the group's
    # id answers, as GET /products gives it
    assert joined["CVE-2026-1003"]["product"] == "vercel:next.js"
    # without the joined map the listed name stays as the snapshot wrote
    # it: the group is the environment data's, not the snapshot's
    plain = by_id(product_answer(db_products, env))
    assert plain["CVE-2026-1003"]["product"] == "zeit:next.js"


class CountingConn:
    """Wraps a connection and counts every query; everything else passes
    through, so compute_period works with it."""

    def __init__(self, conn):
        self._conn = conn
        self.queries = 0

    def execute(self, sql, *args, **kwargs):
        self.queries += 1
        return self._conn.execute(sql, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _count_queries(tmp_path, name, n_rows, env):
    """The query count of one computed period over n_rows first rows."""
    conn = store.connect_new(tmp_path / name)
    store.insert_cves(conn, [
        {
            "id": f"CVE-2026-{i:04d}", "feed_year": 2026, "status": "ok",
            "published": "2026-12-15T10:00:00Z", "modified": None,
            "vendor": "apache", "product": "tomcat",
            "description": "A flaw.",
            "metrics": metrics(9.8, VECTOR_DIRECT),
            "kev_added": None,
        }
        for i in range(n_rows)
    ])
    store.replace_epss(
        conn, [(f"CVE-2026-{i:04d}", 0.9, 0.9) for i in range(n_rows)]
    )
    counter = CountingConn(conn)
    answer = overview.compute_period(
        counter, "week", places=env[0], does=env[1]
    )
    conn.close()
    return counter.queries, len(answer["first"])


def test_product_query_count_does_not_grow_with_the_rows(tmp_path, env):
    # one batch query for all the first ids, never one per CVE: three
    # rows and thirty rows ask the same number of queries
    small, n_small = _count_queries(tmp_path, "small.db", 3, env)
    big, n_big = _count_queries(tmp_path, "big.db", 30, env)
    assert (n_small, n_big) == (3, 30)  # the rows really are there
    assert small == big


def test_every_product_looks_its_cve_up(db_products, env):
    """The consistency the contract promises: for every first entry with
    a product, a lookup of that product without a version returns that
    CVE in affected or maybe."""
    joined = environment.joined_maps(environment.load_environment())
    answer = product_answer(db_products, env, same_of=joined["same_of"])
    checked = 0
    for entry in answer["first"]:
        product = entry["product"]
        if product is None:
            continue  # nothing the page could ask with
        systems = operations.lookup_systems(
            [{"ref": "t", "products": [product]}]
        )
        result = service.lookup(
            db_products, systems,
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
            joined=joined,
        )
        system = result["systems"][0]
        named = {item["cve"] for item in system["affected"]} | {
            item["cve"] for item in system["maybe"]
        }
        assert entry["cve"] in named, (
            f"{entry['cve']} is not found by a lookup of {product}"
        )
        checked += 1
    assert checked == 4  # every product row of the fixture was asked


# ---------------------------------------------------------------- next

def _lead_source(conn, source_id="cisa"):
    """A source whose manifest declares the automatable and impact facts,
    so its stored values answer those two questions, as the lookup tests
    of the P2 order do it."""
    manifest = json.dumps({
        "id": source_id, "name": source_id, "description": "",
        "url": None, "licence": "", "version": 1,
        "metrics": [
            {"id": "automatable", "label": "Automatable", "type": "flag",
             "help": "", "fact": "automatable"},
            {"id": "impact", "label": "Impact", "type": "category",
             "help": "", "fact": "impact"},
        ],
        "records": [],
    })
    store.set_source_row(conn, source_id, manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 0, None)


def _store_lead_values(conn, source_id, cve_id, values):
    """{metric id: value} stored for one CVE, through the store's own
    tables."""
    nums = store.register_source_metrics(conn, source_id, values)
    conn.executemany(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        [(cve_id, nums[name], value) for name, value in values.items()],
    )
    conn.commit()


def _next_snapshot(tmp_path, name, specs):
    """A snapshot for the "next" tests: one CVE per spec, keys id,
    score, epss, kev_added (or None), vector (default VECTOR_DIRECT)
    and lead (None, or {metric id: value} stored for the CVE). The lead
    source is registered once; every CVE is published inside the week
    window of the anchor 2026-12-15."""
    conn = store.connect_new(tmp_path / name)
    _lead_source(conn)
    store.insert_cves(conn, [
        {
            "id": spec["id"], "feed_year": 2026, "status": "ok",
            "published": "2026-12-15T10:00:00Z", "modified": None,
            "vendor": "apache", "product": "tomcat",
            "description": "A flaw.",
            "metrics": metrics(
                spec["score"], spec.get("vector", VECTOR_DIRECT)
            ) if spec["score"] is not None else None,
            "kev_added": None,  # replace_kev syncs it
        }
        for spec in specs
    ])
    store.replace_epss(conn, [
        (spec["id"], spec["epss"], spec["epss"])
        for spec in specs if spec.get("epss") is not None
    ])
    store.replace_kev(conn, [
        {
            "id": spec["id"], "added": spec.get("kev_added"),
            "due": "2027-01-01", "ransomware": 0, "name": "Apache Tomcat",
            "vendor_project": "Apache", "product": "Tomcat",
        }
        for spec in specs if spec.get("kev_added") is not None
    ])
    nums = store.register_source_metrics(
        conn, "cisa", {"automatable": 1, "impact": "total"}
    )
    conn.executemany(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        [
            (spec["id"], nums[metric], value)
            for spec in specs
            for metric, value in (spec.get("lead") or {}).items()
        ],
    )
    conn.commit()
    return conn


def test_next_holds_only_the_leading_p2(tmp_path, env):
    conn = _next_snapshot(tmp_path, "next-lead.db", [
        # every CVE carries the two lead facts; only the P2 one leads
        {"id": "CVE-2026-3001", "score": 9.8, "epss": 0.9,
         "kev_added": "2026-12-15",
         "lead": {"automatable": 1, "impact": "total"}},  # P1+
        {"id": "CVE-2026-3002", "score": 9.8, "epss": 0.9,
         "lead": {"automatable": 1, "impact": "total"}},  # P1
        {"id": "CVE-2026-3003", "score": 9.8, "epss": 0.1,
         "lead": {"automatable": 1, "impact": "total"}},  # P2
        {"id": "CVE-2026-3004", "score": 5.0, "epss": 0.9,
         "lead": {"automatable": 1, "impact": "total"}},  # P3
        {"id": "CVE-2026-3005", "score": 5.0, "epss": 0.1,
         "lead": {"automatable": 1, "impact": "total"}},  # P4
    ])
    answer = answer_for(conn, env, "week")
    # the P1+ and the P1 stay in "first", the P3 and the P4 out of both;
    # only the leading P2 is in "next"
    assert [e["cve"] for e in answer["first"]] == [
        "CVE-2026-3001", "CVE-2026-3002",
    ]
    assert [e["cve"] for e in answer["next"]] == ["CVE-2026-3003"]
    assert answer["next"][0]["priority"] == "P2"
    assert answer["next_total"] == 1
    conn.close()


def test_next_excludes_partial_impact_and_estimated_automatable(
    tmp_path, env
):
    conn = _next_snapshot(tmp_path, "next-neg.db", [
        # automatable said by CISA, impact partial: not a lead
        {"id": "CVE-2026-3101", "score": 9.8, "epss": 0.1,
         "lead": {"automatable": 1, "impact": "partial"}},
        # impact total said by CISA, automatable left to the estimate
        # from the vector (which would say automatable): not a lead
        {"id": "CVE-2026-3102", "score": 9.8, "epss": 0.1,
         "lead": {"impact": "total"}},
    ])
    answer = answer_for(conn, env, "week")
    assert answer["next"] == []
    assert answer["next_total"] == 0
    conn.close()


def test_next_orders_by_epss_then_id_and_caps_at_next_max(tmp_path, env):
    specs = []
    for i in range(1, 42):
        cve_id = f"CVE-2026-{i:04d}"
        epss = i * 0.001
        if cve_id == "CVE-2026-0041":
            epss = 0.05  # the largest id takes the top EPSS: EPSS first
        if cve_id == "CVE-2026-0003":
            epss = 0.002  # ties with CVE-2026-0002: the id decides
        specs.append({
            "id": cve_id, "score": 9.8, "epss": epss,
            "lead": {"automatable": 1, "impact": "total"},
        })
    conn = _next_snapshot(tmp_path, "next-cap.db", specs)
    answer = answer_for(conn, env, "week")
    # EPSS high to low first, then the id; at most NEXT_MAX shown, the
    # last one (CVE-2026-0001, the lowest EPSS) cut
    want = (
        ["CVE-2026-0041"]
        + [f"CVE-2026-{i:04d}" for i in range(40, 3, -1)]
        + ["CVE-2026-0002", "CVE-2026-0003"]
    )
    assert len(want) == overview.NEXT_MAX == 40
    assert [e["cve"] for e in answer["next"]] == want
    assert answer["next_total"] == 41  # the full number, not the shown
    assert all(e["priority"] == "P2" for e in answer["next"])
    conn.close()


def test_next_changes_no_other_key(db, env):
    # the same snapshot with and without the lead values: the lead facts
    # move the CVE into "next" and change no other key; it stays counted
    # in "dots"
    before = answer_for(db, env, "week")
    _lead_source(db)
    _store_lead_values(db, "cisa", "CVE-2026-0003",
                       {"automatable": 1, "impact": "total"})
    after = answer_for(db, env, "week")
    for key in ("period", "since", "total", "unscored", "counts",
                "first_total", "first", "dots"):
        assert after[key] == before[key]
    assert before["next_total"] == 0
    assert before["next"] == []
    assert after["next_total"] == 1
    assert [e["cve"] for e in after["next"]] == ["CVE-2026-0003"]


def test_next_entries_have_the_keys_of_first(db, env):
    _lead_source(db)
    _store_lead_values(db, "cisa", "CVE-2026-0003",
                       {"automatable": 1, "impact": "total"})
    answer = answer_for(db, env, "week")
    entry = answer["next"][0]
    first_entry = by_id(answer)["CVE-2026-0001"]
    # exactly the keys of a "first" entry, in the same order
    assert list(entry) == list(first_entry)
    assert entry["priority"] == "P2"


def test_next_without_the_plugin_tables(db, env):
    # a snapshot without the plugin tables: no fact can lead, so the
    # answer gives 0 and an empty list
    db.execute("DROP TABLE sources")
    db.execute("DROP TABLE source_metrics")
    db.execute("DROP TABLE source_values")
    db.execute("DROP TABLE source_records")
    db.commit()
    answer = answer_for(db, env, "week")
    assert answer["next_total"] == 0
    assert answer["next"] == []
    assert answer["total"] == 7  # the rest of the answer is unaffected


def _count_next_queries(tmp_path, name, n_rows, env):
    """The query count of one computed period over n_rows leading P2
    rows, as `_count_queries` does for the first rows."""
    conn = store.connect_new(tmp_path / name)
    _lead_source(conn)
    store.insert_cves(conn, [
        {
            "id": f"CVE-2026-{i:04d}", "feed_year": 2026, "status": "ok",
            "published": "2026-12-15T10:00:00Z", "modified": None,
            "vendor": "apache", "product": "tomcat",
            "description": "A flaw.",
            "metrics": metrics(9.8, VECTOR_DIRECT),
            "kev_added": None,
        }
        for i in range(n_rows)
    ])
    store.replace_epss(
        conn, [(f"CVE-2026-{i:04d}", 0.1, 0.1) for i in range(n_rows)]
    )
    nums = store.register_source_metrics(
        conn, "cisa", {"automatable": 1, "impact": "total"}
    )
    conn.executemany(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        [(f"CVE-2026-{i:04d}", nums["automatable"], 1)
         for i in range(n_rows)]
        + [(f"CVE-2026-{i:04d}", nums["impact"], "total")
           for i in range(n_rows)],
    )
    conn.commit()
    counter = CountingConn(conn)
    answer = overview.compute_period(
        counter, "week", places=env[0], does=env[1]
    )
    conn.close()
    return counter.queries, len(answer["next"]), answer["next_total"]


def test_next_query_count_does_not_grow_with_the_rows(tmp_path, env):
    # one batch query for all the next ids, never one per CVE: three rows
    # and thirty rows ask the same number of queries
    small, n_small, t_small = _count_next_queries(
        tmp_path, "next-small.db", 3, env
    )
    big, n_big, t_big = _count_next_queries(
        tmp_path, "next-big.db", 30, env
    )
    assert (n_small, n_big) == (3, 30)  # the rows really are there
    assert (t_small, t_big) == (3, 30)  # and every one of them leads
    assert small == big


# ------------------------------------------------------- stored answers

def test_usable_stored_reads_the_current_keys():
    assert overview.usable_stored(None) is False
    # no "next" key: stored before it existed, old even with no first
    # entries
    assert overview.usable_stored({}) is False
    assert overview.usable_stored({"first": []}) is False
    assert overview.usable_stored({"first": [{"name": "x"}]}) is False
    # with the "next" key, the old checks still answer
    # no first entries: nothing says the answer is old
    assert overview.usable_stored(
        {"first": [], "next": [], "next_total": 0}
    ) is True
    # an entry without the keys is from before them: not usable
    assert overview.usable_stored(
        {"first": [{"name": "x"}], "next": []}
    ) is False
    # product there but no exploit: from before the exploit field
    assert overview.usable_stored(
        {"first": [{"product": None, "name": "x"}], "next": []}
    ) is False
    # exploit there but no product: from before the product field
    assert overview.usable_stored(
        {"first": [{"exploit": None, "name": "x"}], "next": []}
    ) is False
    # both keys there, even null, is the current answer
    assert overview.usable_stored(
        {"first": [{"product": None, "exploit": None, "name": "x"}],
         "next": []}
    ) is True
    # odd shapes never raise
    assert overview.usable_stored({"first": "x", "next": []}) is True
    assert overview.usable_stored({"first": [None], "next": []}) is False


def test_library_overview_recomputes_an_old_stored_answer(tmp_path, db, env):
    # an answer stored before the product field: its first entries carry
    # no "product" key. The library computes it again instead of serving
    # it, and keeps the fresh one in the snapshot for the next reader.
    overview.build_overviews(db, places=env[0], does=env[1])
    for period in overview.PERIODS:
        answer = store.load_overview(db, period)
        for entry in answer["first"]:
            del entry["product"]
        store.store_overview(db, period, answer)
    db.commit()
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    fresh = lib.overview("week")
    assert fresh["first"], "the fixture has first entries to fix"
    assert all("product" in entry for entry in fresh["first"])
    # the same answer again from the cache of this reader (the snapshot
    # is opened read-only, so the best-effort store keeps nothing, as it
    # always has)
    assert lib.overview("week") == fresh


def test_library_overview_recomputes_an_answer_without_the_exploit_key(
    tmp_path, db, env
):
    # an answer stored before the exploit field: its first entries carry
    # "product" but no "exploit" key. The library computes it again instead
    # of serving it, so every entry gains the key.
    overview.build_overviews(db, places=env[0], does=env[1])
    for period in overview.PERIODS:
        answer = store.load_overview(db, period)
        for entry in answer["first"]:
            del entry["exploit"]
        store.store_overview(db, period, answer)
    db.commit()
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    fresh = lib.overview("week")
    assert fresh["first"], "the fixture has first entries to fix"
    assert all("exploit" in entry for entry in fresh["first"])
    assert all("product" in entry for entry in fresh["first"])


def test_library_overview_serves_an_old_answer_without_first(tmp_path, db):
    # a stored answer with the current keys and no first entries names
    # nothing old: it is served as it is
    answer = {
        "period": "week", "since": None, "total": 0, "unscored": 0,
        "counts": {name: 0 for name in overview.PRIORITIES},
        "first_total": 0, "first": [], "next_total": 0, "next": [],
        "dots": [],
    }
    store.store_overview(db, "week", answer)
    db.commit()
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    assert lib.overview("week") == answer


def test_library_overview_recomputes_an_answer_without_next(tmp_path, db):
    # an answer stored before the "next" keys existed: old even with no
    # first entries. The library computes it again instead of serving
    # it, and the fresh answer carries the new keys.
    answer = {
        "period": "week", "since": None, "total": 0, "unscored": 0,
        "counts": {name: 0 for name in overview.PRIORITIES},
        "first_total": 0, "first": [], "dots": [],
    }
    store.store_overview(db, "week", answer)
    db.commit()
    db.close()
    write_pointer(tmp_path, tmp_path / "threat-20261222T000000Z.db")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    fresh = lib.overview("week")
    assert "next" in fresh
    assert "next_total" in fresh
    assert fresh["total"] == 7  # computed from the snapshot, not served


def test_an_attacked_cve_without_epss_says_null_and_stands_last(tmp_path):
    conn = _next_snapshot(tmp_path, "noepss.db", [
        {"id": "CVE-2026-0001", "score": None, "epss": None,
         "kev_added": "2026-12-14"},
        {"id": "CVE-2026-0002", "score": 9.8, "epss": 0.001,
         "kev_added": "2026-12-14"},
        {"id": "CVE-2026-0003", "score": 9.8, "epss": 0.1,
         "kev_added": "2026-12-14"},
    ])
    places, does = overview.from_environment({})
    answer = overview.compute_period(conn, "week", places=places, does=does)
    conn.close()
    assert [(e["cve"], e["epss"]) for e in answer["first"]] == [
        ("CVE-2026-0003", 0.1), ("CVE-2026-0002", 0.001), ("CVE-2026-0001", None),
    ]
