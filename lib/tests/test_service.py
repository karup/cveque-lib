"""Tests for service.py: ID normalization and contract Results.

Uses the library's own priority rules (cveque_lib.rules); no network.
"""

import json

import pytest

from cveque_lib import (
    environment, operations, service, sources, store, versions,
)


@pytest.fixture
def conn(tmp_path):
    connection = store.connect_new(tmp_path / "build.db")
    yield connection
    connection.close()


def add_cve(conn, cve_id, *, metrics=None, status="ok", vendor="apache",
            product="log4j", feed_year=2021):
    store.insert_cves(conn, [{
        "id": cve_id,
        "feed_year": feed_year,
        "status": status,
        "published": "2021-01-01T00:00Z",
        "modified": "2021-02-01T00:00Z",
        "vendor": vendor,
        "product": product,
        "description": "desc",
        "metrics": json.dumps(metrics) if metrics is not None else None,
        "kev_added": None,
    }])


METRICS_1472 = {  # CVE-2020-1472 style: Microsoft 5.5 first, NVD 10.0 second
    "cvssMetricV31": [
        {
            "source": "microsoft@github.com",
            "type": "Secondary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:N",
                "baseScore": 5.5,
                "baseSeverity": "MEDIUM",
            },
        },
        {
            "source": "nvd@nist.gov",
            "type": "Secondary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "baseScore": 10.0,
                "baseSeverity": "CRITICAL",
            },
        },
    ]
}

METRICS_V40_EA = {
    "cvssMetricV40": [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "cvssData": {
                "version": "4.0",
                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
                "baseScore": 9.4,
            },
        }
    ]
}


# ---------------------------------------------------------------- normalize_ids


def test_normalize_ids_trims_upcases_dedupes_keeps_order():
    valid, invalid = service.normalize_ids(
        [" cve-2021-44228 ", "CVE-2021-44228", "CVE-2024-3094", "CVE-2021-44228"]
    )
    assert valid == ["CVE-2021-44228", "CVE-2024-3094"]
    assert invalid == []


def test_normalize_ids_invalid_cut_to_64_and_order_kept():
    long_id = "x" * 100
    valid, invalid = service.normalize_ids(["not-a-cve", long_id, "CVE-2021-44228"])
    assert valid == ["CVE-2021-44228"]
    assert invalid[0] == "NOT-A-CVE"
    assert len(invalid[1]) == 64


def test_normalize_ids_non_strings_are_not_text():
    valid, invalid = service.normalize_ids(
        [1, None, {"a": 1}, ["x"], "CVE-2021-44228", 2]
    )
    assert valid == ["CVE-2021-44228"]
    # deduplicated and never str() of containers or numbers
    assert invalid == ["(not text)"]


def test_normalize_ids_regex_boundaries():
    good = [
        "CVE-2021-44228",
        "CVE-0000-0000",
        "CVE-2021-1234567890123456789",  # 19 digits
        "CVE-2021-1234",  # 4 digits
    ]
    bad = [
        "CVE-2021-123",  # 3 digits
        "CVE-2021-12345678901234567890",  # 20 digits
        "CVE-21-44228",  # 2-digit year
        "CVE-2021-4422A",  # non-ASCII-safe tail
        "cve-2021-44228x",
        "CVE-２０２１-44228",  # fullwidth digits
    ]
    valid, invalid = service.normalize_ids(good + bad)
    assert valid == good
    assert len(invalid) == len(bad)


# ---------------------------------------------------------------- results


def test_score_ids_one_row_per_id_in_order(conn):
    add_cve(conn, "CVE-2021-44228", metrics=METRICS_1472)
    add_cve(conn, "CVE-2024-3094")
    results = service.score_ids(
        conn, ["CVE-2024-3094", "CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert [r["cve"] for r in results] == ["CVE-2024-3094", "CVE-2021-44228"]
    assert results[1]["status"] == "ok"
    assert results[1]["vendor"] == "apache"
    assert results[1]["product"] == "log4j"


def test_unknown_id_still_gets_a_row(conn):
    results = service.score_ids(
        conn, ["CVE-2099-00001"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert len(results) == 1
    row = results[0]
    assert row["status"] == "not found"
    assert row["priority"] == "Unscored"
    assert row["cvss"] is None and row["epss"] is None and row["kev"] is None


def test_kev_without_cvss_is_p1_plus(conn):
    add_cve(conn, "CVE-2021-44228", metrics=None)  # in cves, no metrics at all
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "Apache Log4j2 RCE",
    }])
    results = service.score_ids(
        conn, ["CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    row = results[0]
    assert row["priority"] == "P1+"
    assert row["status"] == "ok"
    assert row["cvss"] is None
    assert row["kev"] == {
        "added": "2021-12-10", "due": "2021-12-24", "ransomware": True,
        "name": "Apache Log4j2 RCE",
    }


def test_kev_id_missing_from_cves_gets_not_found_row(conn):
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 0, "name": "Log4Shell",
    }])
    results = service.score_ids(
        conn, ["CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    row = results[0]
    assert row["status"] == "not found"
    assert row["priority"] == "P1+"
    assert row["kev"] is not None


def test_epss_only_id_gets_row(conn):
    store.replace_epss(conn, [("CVE-2021-44228", 0.97, 0.99)])
    results = service.score_ids(
        conn, ["CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    row = results[0]
    assert row["status"] == "not found"
    assert row["epss"] == {"score": 0.97, "percentile": 0.99}
    assert row["priority"] == "Unscored"  # no CVSS and no KEV


def test_1472_style_metrics_score_10_from_nvd(conn):
    add_cve(conn, "CVE-2020-1472", metrics=METRICS_1472)
    results = service.score_ids(
        conn, ["CVE-2020-1472"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    cvss = results[0]["cvss"]
    assert cvss["score"] == 10.0
    assert cvss["source"] == "nvd@nist.gov"
    assert cvss["severity"] == "CRITICAL"
    assert cvss["version"] == "3.1"


def test_v40_attacked_vector_is_p1_plus(conn):
    add_cve(conn, "CVE-2024-00001", metrics=METRICS_V40_EA, feed_year=2024)
    results = service.score_ids(
        conn, ["CVE-2024-00001"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=4,
    )
    assert results[0]["priority"] == "P1+"
    assert results[0]["cvss"]["version"] == "4.0"
    # cvss_version 3: no V3x metric, so the rules fall back to the
    # 4.0 score; the E:A component only counts in version 4 mode
    results3 = service.score_ids(
        conn, ["CVE-2024-00001"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert results3[0]["cvss"]["version"] == "4.0"
    assert results3[0]["cvss"]["score"] == 9.4
    assert results3[0]["priority"] == "Unscored"  # no EPSS, not attacked in v3 mode


def test_kev_vendor_product_wins_over_cpe_values(conn):
    add_cve(conn, "CVE-2021-44228", vendor="siemens",
            product="6bk1602-0aa12-0tp0_firmware")
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "Log4Shell",
        "vendor_project": "Apache", "product": "Log4J",
    }])
    results = service.score_ids(
        conn, ["CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert results[0]["vendor"] == "Apache"
    assert results[0]["product"] == "Log4J"


def test_kev_without_vendor_fields_falls_back_to_cpe_values(conn):
    add_cve(conn, "CVE-2021-44228", vendor="apache", product="log4j")
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "Log4Shell",
    }])  # no vendor_project / product
    results = service.score_ids(
        conn, ["CVE-2021-44228"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert results[0]["vendor"] == "apache"
    assert results[0]["product"] == "log4j"


def test_rejected_status_passthrough(conn):
    add_cve(conn, "CVE-2021-00001", status="rejected", feed_year=2021)
    results = service.score_ids(
        conn, ["CVE-2021-00001"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert results[0]["status"] == "rejected"


def test_501_plus_ids_all_answer(conn):
    ids = [f"CVE-2024-{i:05d}" for i in range(1, 801)]
    add_cve_rows = [
        {"id": c, "feed_year": 2024, "status": "ok", "published": None,
         "modified": None, "vendor": None, "product": None, "description": None,
         "metrics": None, "kev_added": None}
        for c in ids
    ]
    store.insert_cves(conn, add_cve_rows)
    results = service.score_ids(
        conn, ids, cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert len(results) == 800
    assert [r["cve"] for r in results] == ids
    assert all(r["status"] == "ok" for r in results)


def test_summarize_counts(conn):
    add_cve(conn, "CVE-2021-44228", metrics=METRICS_1472)
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "x",
    }])
    results = service.score_ids(
        conn, ["CVE-2021-44228", "CVE-2099-00001"],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    summary = service.summarize(results)
    assert summary == {
        "submitted": 2, "P1+": 1, "P1": 0, "P2": 0, "P3": 0, "P4": 0,
        "Unscored": 1,
    }


def test_cve_detail_adds_description_fields(conn):
    add_cve(conn, "CVE-2021-44228", metrics=METRICS_1472)
    detail = service.cve_detail(
        conn, "CVE-2021-44228",
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    )
    assert detail["description"] == "desc"
    assert detail["published"] == "2021-01-01T00:00Z"
    assert detail["modified"] == "2021-02-01T00:00Z"
    assert service.cve_detail(
        conn, "CVE-2099-00001",
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
    ) is None


# ------------------------------------------------------------- every product


def test_every_shipped_product_is_lookable(tmp_path):
    # One system in a lookup may carry at most operations.MAX_PRODUCTS cpe
    # names; a product with more would make the whole request fail with
    # "each system needs 1 to N products". No shipped product may ever be
    # refused, so every product that carries cpe names is looked up once,
    # against a small snapshot. Products with no cpe (the distributions)
    # are not looked up at all; the page says "not looked up" for them.
    data = environment.load_environment()
    products = [item for item in data["products"] if item.get("cpe")]
    assert len(products) > 100  # the whole list is really covered

    conn = store.connect_new(tmp_path / "build.db")
    try:
        for item in products:
            systems = operations.lookup_systems(
                [{"ref": "t", "products": item["cpe"]}]
            )
            answer = service.lookup(
                conn, systems,
                cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
            )
            assert answer["systems"][0]["ref"] == "t"
    finally:
        conn.close()


# ---------------------------------------------------------- update answers


def _arow(cve, version="", start="", start_incl=0, end="", end_incl=0):
    """One affects row carrying its CVE, for the repair rule tests."""
    return {
        "cve": cve, "version": version, "version_update": "",
        "start": start, "start_incl": start_incl, "end": end,
        "end_incl": end_incl, "platform": 0,
    }


def test_repair_none_without_any_affected():
    assert service._repair_from_rows({}, 0, "1.0") == (None, None, {})


def test_repair_none_when_no_candidate():
    # an affected CVE with no bound (an exact version) has no candidate
    rows = {"CVE-1": [_arow("CVE-1", version="8.0.34")]}
    update, near, repaired = service._repair_from_rows(rows, 1, "8.0.34")
    assert update is None and near is None
    assert repaired == {"CVE-1": {"update": False, "near": False}}


def test_repair_exclusive_end_is_the_candidate():
    rows = {"CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                            end="8.0.45", end_incl=0)]}
    update, near, repaired = service._repair_from_rows(rows, 1, "8.0.34")
    assert update == {"version": "8.0.45", "later_than": False,
                      "repairs": 1, "maybe": 0, "of": 1,
                      "own": 0, "own_urgent": None}
    assert near is None  # the only candidate is the update itself
    assert repaired["CVE-1"]["update"] is True


def test_repair_inclusive_end_is_later_than():
    rows = {"CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                            end="8.0.45", end_incl=1)]}
    update, _near, repaired = service._repair_from_rows(rows, 1, "8.0.34")
    # no real version above 8.0.45 in the rows: "later than" stays as it is
    # and own stays null without an N
    assert update == {"version": "8.0.45", "later_than": True,
                      "repairs": 1, "maybe": 0, "of": 1,
                      "own": None, "own_urgent": None}
    assert repaired["CVE-1"]["update"] is True


def test_repair_picks_the_version_that_repairs_the_most():
    # CVE-1 is fixed at 1.26.3, CVE-2 at 1.27.0; 1.27.0 repairs both
    rows = {
        "CVE-1": [_arow("CVE-1", start="1.0", start_incl=1,
                        end="1.26.3", end_incl=0)],
        "CVE-2": [_arow("CVE-2", start="1.0", start_incl=1,
                        end="1.27.0", end_incl=0)],
    }
    update, _near, _rep = service._repair_from_rows(rows, 2, "1.25.3")
    assert update == {"version": "1.27.0", "later_than": False,
                      "repairs": 2, "maybe": 0, "of": 2,
                      "own": 0, "own_urgent": None}


def test_repair_all_rows_rule_jenkins():
    # the bug of 8737e0b: a CVE with two rows, one ending at 2.580.2 and one
    # at 2.588. Upgrading to 2.580.2 does NOT repair it (the second row still
    # applies); only 2.588 does.
    rows = {
        "CVE-1": [
            _arow("CVE-1", end="2.580.2", end_incl=0),
            _arow("CVE-1", end="2.588", end_incl=0),
        ],
    }
    update, _near, repaired = service._repair_from_rows(rows, 1, "2.426.2")
    assert update["version"] == "2.588"
    assert update["repairs"] == 1
    # 2.580.2 is a candidate but does not repair: re-judging there is affected
    rep2580, _m, _ids = service._rejudge(rows, "2.580.2", False)
    assert rep2580 == 0


def test_repair_near_is_the_same_version_line():
    rows = {
        "CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                        end="8.0.45", end_incl=0)],
        "CVE-2": [_arow("CVE-2", start="8.0.0", start_incl=1,
                        end="8.4.0", end_incl=0)],
    }
    update, near, _rep = service._repair_from_rows(rows, 2, "8.0.34")
    assert update["version"] == "8.4.0"  # repairs both
    assert near["version"] == "8.0.45"  # the 8.0 line, repairs CVE-1
    assert near["repairs"] == 1


def test_repair_near_null_when_it_equals_the_update():
    rows = {"CVE-1": [_arow("CVE-1", start="9.0.0", start_incl=1,
                            end="9.0.1", end_incl=0)]}
    update, near, _rep = service._repair_from_rows(rows, 1, "9.0.0")
    assert update["version"] == "9.0.1"
    assert near is None


def test_repair_near_null_without_a_version():
    rows = {"CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                            end="8.0.45", end_incl=1)]}
    update, near, _rep = service._repair_from_rows(rows, 1, None)
    assert update is not None
    assert near is None


def test_repair_maybe_is_counted_apart():
    # CVE-1 has a row that cannot be compared with the candidate (a maybe
    # there), so it is not a repair; CVE-2 is repaired. The maybe is counted
    # in its own field, and repairs + maybe is at most of.
    rows = {
        "CVE-1": [
            _arow("CVE-1", start="8.0.0", start_incl=1,
                  end="8.0.45", end_incl=0),
            _arow("CVE-1", version="r30"),
        ],
        "CVE-2": [_arow("CVE-2", start="8.0.0", start_incl=1,
                        end="8.0.45", end_incl=0)],
    }
    update, _near, _rep = service._repair_from_rows(rows, 2, "8.0.34")
    assert update["version"] == "8.0.45"
    assert update["repairs"] == 1   # only CVE-2
    assert update["maybe"] == 1     # CVE-1 is a maybe there
    assert update["of"] == 2
    assert update["repairs"] + update["maybe"] <= update["of"]


def test_repair_repaired_by_flags_both():
    rows = {
        "CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                        end="8.0.45", end_incl=0)],
        "CVE-2": [_arow("CVE-2", start="8.0.0", start_incl=1,
                        end="8.4.0", end_incl=0)],
    }
    _update, _near, repaired = service._repair_from_rows(rows, 2, "8.0.34")
    assert repaired["CVE-1"] == {"update": True, "near": True}
    assert repaired["CVE-2"] == {"update": True, "near": False}


# ---------------------------------------------------------- version forms


def _build_one(conn, cve_id, vendor, product, versions):
    """One CVE under one product with the given exact-version rows; returns
    the product number."""
    add_cve(conn, cve_id, vendor=vendor, product=product)
    numbers = {}
    num = store.product_number(conn, numbers, vendor, product)
    store.insert_affects(conn, [
        (num, cve_id, version, "", "", 0, "", 0, 0) for version in versions
    ])
    conn.commit()
    return num


def test_lookup_version_form_unknown_never_says_no(tmp_path):
    # a product that declares a version form answers a version in another
    # form with a maybe (reason version), never a "no", and the system says
    # version_form "unknown" with the product's example and where
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_one(conn, "CVE-2024-00001", "microsoft", "exchange_server",
                   ["2019"])
        forms = {"microsoft:exchange_server": {
            "starts": ["20"], "example": "2019", "where": "the year",
        }}
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["microsoft:exchange_server"],
             "version": "15.2.792.3"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "unknown"
        assert sysans["version_example"] == "2019"
        assert sysans["version_where"] == "the year"
        assert sysans["version_used"] is None
        assert sysans["not_affected"] == 0
        assert sysans["affected"] == []
        assert [entry["cve"] for entry in sysans["maybe"]] == [
            "CVE-2024-00001"
        ]
        assert sysans["maybe"][0]["why"] == "version"
    finally:
        conn.close()


def test_lookup_judges_a_version_that_fits_the_form(tmp_path):
    # a version that fits the form is judged as usual, not forced to a maybe
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_one(conn, "CVE-2024-00002", "microsoft", "exchange_server",
                   ["2019"])
        forms = {"microsoft:exchange_server": {
            "starts": ["20"], "example": "2019", "where": "the year",
        }}
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["microsoft:exchange_server"],
             "version": "2019"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "ok"
        assert sysans["version_example"] is None
        assert sysans["version_where"] is None
        assert [entry["cve"] for entry in sysans["affected"]] == [
            "CVE-2024-00002"
        ]
    finally:
        conn.close()


def _build_rows(conn, rows):
    """rows of (vendor, product, cve, version, start, start_incl, end,
    end_incl) as affects entries; returns nothing, commits."""
    numbers = {}
    entries = []
    for vendor, product, cve_id, version, start, start_incl, end, end_incl in rows:
        num = store.product_number(conn, numbers, vendor, product)
        entries.append(
            (num, cve_id, version, "", start, start_incl, end, end_incl, 0)
        )
    store.insert_affects(conn, entries)
    conn.commit()


def test_lookup_judges_the_version_the_form_completes(tmp_path):
    # a product whose form completes the version (an `add` text put in
    # front of it) is judged as the completed text: "20348.300" answers as
    # "10.0.20348.300", the system says so in `version_used`, and the
    # update is advised at the completed version, never below it
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00004", vendor="microsoft",
                product="windows_server_2022")
        add_cve(conn, "CVE-2024-00005", vendor="microsoft",
                product="windows_server_2022")
        _build_rows(conn, [
            ("microsoft", "windows_server_2022", "CVE-2024-00004", "",
             "10.0.20348.0", 1, "10.0.20348.500", 0),
            ("microsoft", "windows_server_2022", "CVE-2024-00005",
             "10.0.20348.900", "", 0, "", 0),
        ])
        forms = {"microsoft:windows_server_2022": {
            "starts": ["10.0.20348."], "add": ["10.0."],
            "example": "10.0.20348.1000", "where": "the OS build",
        }}
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["microsoft:windows_server_2022"],
             "version": "20348.300"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "ok"
        assert sysans["version_used"] == "10.0.20348.300"
        # the range holds the completed version; the exact row is below it
        assert [entry["cve"] for entry in sysans["affected"]] == [
            "CVE-2024-00004"
        ]
        assert sysans["not_affected"] == 1
        # the update is at the end of the range, above the completed
        # version; judged at the short text nothing would be affected and
        # there would be no update at all
        assert sysans["update"] == {
            "version": "10.0.20348.500", "later_than": False,
            "repairs": 1, "maybe": 0, "of": 1,
            "own": 0, "own_urgent": 0,
        }
        assert sysans["affected"][0]["repaired_by"] == {
            "update": True, "near": False,
        }
    finally:
        conn.close()


def test_lookup_version_used_is_null_when_the_version_is_taken_as_it_is(tmp_path):
    # the same answer at the completed text itself: nothing to complete,
    # so `version_used` is null and the verdicts are the ones above
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00004", vendor="microsoft",
                product="windows_server_2022")
        add_cve(conn, "CVE-2024-00005", vendor="microsoft",
                product="windows_server_2022")
        _build_rows(conn, [
            ("microsoft", "windows_server_2022", "CVE-2024-00004", "",
             "10.0.20348.0", 1, "10.0.20348.500", 0),
            ("microsoft", "windows_server_2022", "CVE-2024-00005",
             "10.0.20348.900", "", 0, "", 0),
        ])
        forms = {"microsoft:windows_server_2022": {
            "starts": ["10.0.20348."], "add": ["10.0."],
            "example": "10.0.20348.1000", "where": "the OS build",
        }}
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["microsoft:windows_server_2022"],
             "version": "10.0.20348.300"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_used"] is None
        assert [entry["cve"] for entry in sysans["affected"]] == [
            "CVE-2024-00004"
        ]
        assert sysans["not_affected"] == 1
    finally:
        conn.close()


def test_lookup_judges_each_products_rows_under_its_own_form(tmp_path):
    # two products and one version: the product whose form takes the
    # version as it is is judged as given, the one whose form completes it
    # is judged as the completed text, and `version_used` names the
    # completion; judging every row at the completed text alone would
    # lose the first product's CVE
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00006", vendor="acme", product="widget")
        add_cve(conn, "CVE-2024-00007", vendor="acme", product="gadget")
        _build_rows(conn, [
            ("acme", "widget", "CVE-2024-00006", "0.1.2", "", 0, "", 0),
            ("acme", "gadget", "CVE-2024-00007", "10.0.0.1.2", "", 0, "", 0),
        ])
        forms = {
            "acme:widget": {"starts": ["0."]},
            "acme:gadget": {"starts": ["10.0."], "add": ["10.0."]},
        }
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["acme:widget", "acme:gadget"],
             "version": "0.1.2"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "ok"
        assert sysans["version_used"] == "10.0.0.1.2"
        assert [entry["cve"] for entry in sysans["affected"]] == [
            "CVE-2024-00006", "CVE-2024-00007",
        ]
        assert sysans["not_affected"] == 0
    finally:
        conn.close()


def test_lookup_java_style_form_gates_the_old_spellings(tmp_path):
    # the Java field: the majors 11 and up are judged as they are, and the
    # Java 8 spellings ("1.8.0_301", "8u301") answer maybe with the
    # example, never "no" and never an update below what a person runs
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00008", vendor="oracle", product="jdk")
        add_cve(conn, "CVE-2024-00009", vendor="oracle", product="jdk")
        add_cve(conn, "CVE-2024-00010", vendor="oracle", product="jdk")
        _build_rows(conn, [
            ("oracle", "jdk", "CVE-2024-00008", "1.8.0", "", 0, "", 0),
            ("oracle", "jdk", "CVE-2024-00009", "", "11.0.0", 1, "11.0.9", 0),
            ("oracle", "jdk", "CVE-2024-00010", "17.0.20.1", "", 0, "", 0),
        ])
        forms = {"oracle:jdk": {
            "starts": ["11", "17"], "example": "17.0.20.1",
            "where": "the Java version number",
        }}
        for version, affected, not_affected in (
            ("1.8.0_301", [], 0),
            ("8u301", [], 0),
            ("1.8.0", [], 0),
            ("11.0.2", ["CVE-2024-00009"], 2),
            ("17.0.20.1", ["CVE-2024-00010"], 2),
        ):
            systems = operations.lookup_systems([
                {"ref": "t", "products": ["oracle:jdk"], "version": version},
            ])
            answer = service.lookup(
                conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
                cvss_version=3, version_forms=forms,
            )
            sysans = answer["systems"][0]
            in_form = version in ("11.0.2", "17.0.20.1")
            assert sysans["version_form"] == ("ok" if in_form else "unknown")
            assert sysans["version_used"] is None
            assert [entry["cve"] for entry in sysans["affected"]] == affected
            assert sysans["not_affected"] == not_affected
            if not in_form:
                assert [entry["why"] for entry in sysans["maybe"]] == [
                    "version", "version", "version"
                ]
                assert sysans["update"] is None
                assert sysans["near"] is None
    finally:
        conn.close()


def test_lookup_applies_the_more_precise_exact_exception(tmp_path):
    # the CVE names the exact versions 1.2, 1.2.1 and 1.2.2, so a version
    # only the beginning of 1.2 (1.2.0.5) is outside, a "no"; without the
    # exception that row is a maybe and the CVE would be a maybe too
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_one(conn, "CVE-2024-00003", "apache", "log4j",
                   ["1.2", "1.2.1", "1.2.2"])
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["apache:log4j"], "version": "1.2.0.5"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "ok"
        assert sysans["not_affected"] == 1
        assert sysans["affected"] == []
        assert sysans["maybe"] == []
    finally:
        conn.close()


def test_the_same_version_in_another_writing_is_not_more_precise(tmp_path):
    # ESXi: the CVE names 7.0 (and its updates) and, in one row, 7.0.0. That
    # is 7.0 again, so 7.0.2 is a maybe; 7.0.1 beside it would say more
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_one(conn, "CVE-2024-22252", "vmware", "esxi", ["7.0", "7.0.0"])
        for version, maybe in [("7.0.2", 1), ("7.0", 0), ("8.0", 0)]:
            answer = service.lookup(
                conn,
                operations.lookup_systems([{
                    "ref": "t", "products": ["vmware:esxi"],
                    "version": version,
                }]),
                cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
            )["systems"][0]
            assert len(answer["maybe"]) == maybe, version
            assert len(answer["affected"]) == (1 if version == "7.0" else 0)
    finally:
        conn.close()
    assert not versions._named_more_precisely("7.0", {"7.0", "7.0.0"})
    assert versions._named_more_precisely("7.0", {"7.0", "7.0.0", "7.0.1"})


# ------------------------------------------------- old records without versions


def _nvd_cve(cve_id, *criteria, **match):
    """One NVD 2.0 CVE object with one vulnerable software match per
    criteria (the match carries `match`, a range limit or the like), a
    CVSS 9.8 from NVD and a description."""
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": f"{cve_id[4:8]}-01-01T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {"cvssMetricV31": [{
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore": 9.8,
            },
        }]},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": c, "vulnerable": True, **match} for c in criteria
        ]}]},
    }


def _imported_cve(conn, cve):
    """One CVE through the import path: `sources.cve_row` and
    `sources.affects_rows` into the snapshot, the way a refresh fills it."""
    store.insert_cves(conn, [sources.cve_row(cve, 2024)])
    rows, broken = sources.affects_rows(cve)
    assert broken == 0
    numbers = {}
    entries = []
    for row in rows:
        num = store.product_number(
            conn, numbers, row["vendor"], row["product"])
        entries.append((
            num, cve["id"], row["version"], row["version_update"],
            row["start"], row["start_incl"], row["end"], row["end_incl"],
            row["platform"],
        ))
    store.insert_affects(conn, entries)
    store.finish_products(conn)
    conn.commit()


def _lookup_product(conn, product, version=None):
    """The public lookup of one product at one version."""
    systems = operations.lookup_systems([
        {"ref": "t", "products": [product], "version": version},
    ])
    return service.lookup(
        conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
        cvss_version=3,
    )


def test_lookup_old_record_without_versions_is_a_maybe(tmp_path):
    # task 109: Exim 4.98 and CVE-2004-0399, whose text says "Exim
    # before 4": the row is "-", so a lookup with a version and one
    # without both list the CVE under maybe, not under affected, and its
    # priority does not change (the CVSS 9.8 and the EPSS 0.5 give P1,
    # whatever the verdict)
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2004-0399", "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"))
        store.replace_epss(conn, [("CVE-2004-0399", 0.5, 0.5)])
        for version in ("4.98", None):
            answer = _lookup_product(conn, "exim:exim", version)
            sysans = answer["systems"][0]
            assert sysans["affected"] == []
            assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2004-0399"]
            assert sysans["maybe"][0]["why"] == "version"
            assert sysans["not_affected"] == 0
            result = answer["results"][0]
            assert result["cve"] == "CVE-2004-0399"
            assert result["priority"] == "P1"
    finally:
        conn.close()


def test_lookup_new_records_with_star_are_affected(tmp_path):
    # task 109: the same record with a CVE id of 2018 and of 2024 keeps
    # "every version": affected, as today, with and without a version
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2018-0001", "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"))
        _imported_cve(conn, _nvd_cve(
            "CVE-2024-0001", "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"))
        for version in ("4.98", None):
            answer = _lookup_product(conn, "exim:exim", version)
            sysans = answer["systems"][0]
            assert sorted(e["cve"] for e in sysans["affected"]) == [
                "CVE-2018-0001", "CVE-2024-0001"
            ]
            assert sysans["maybe"] == []
            assert sysans["not_affected"] == 0
    finally:
        conn.close()


def test_lookup_old_record_with_a_range_is_unchanged(tmp_path):
    # task 109: 2017 with versionEndExcluding keeps its range: a version
    # below the end is affected, one above is not affected
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2017-0001", "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*",
            versionEndExcluding="4.0"))
        answer = _lookup_product(conn, "exim:exim", "3.35")
        assert [e["cve"] for e in answer["systems"][0]["affected"]] == [
            "CVE-2017-0001"
        ]
        answer = _lookup_product(conn, "exim:exim", "4.98")
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 1
    finally:
        conn.close()


def test_lookup_old_record_star_and_exact_row(tmp_path):
    # task 109: "*" becomes "-" and the exact row (3.35) stays: 3.35 is
    # affected, 4.98 is maybe (the "-" row cannot decide)
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2004-0399",
            "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:exim:exim:3.35:*:*:*:*:*:*:*:*"))
        answer = _lookup_product(conn, "exim:exim", "3.35")
        assert [e["cve"] for e in answer["systems"][0]["affected"]] == [
            "CVE-2004-0399"
        ]
        answer = _lookup_product(conn, "exim:exim", "4.98")
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2004-0399"]
        assert sysans["maybe"][0]["why"] == "version"
    finally:
        conn.close()


def test_lookup_old_record_maybe_promises_no_repair(tmp_path):
    # task 109: a system whose only maybe is such an old CVE gets no
    # update advice: nothing is promised to repair it
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2004-0399", "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"))
        answer = _lookup_product(conn, "exim:exim", "4.98")
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2004-0399"]
        assert sysans["affected"] == []
        assert sysans["update"] is None
        assert sysans["near"] is None
    finally:
        conn.close()


# ------------------------------------------------- release lines


def test_lookup_release_line_record_answers_the_whole_line(tmp_path):
    # task 121: a record "7.0" on redhat:enterprise_linux is the release
    # line 7, so the stored row is "7": RHEL 7 and 7.0 are affected, and
    # 7.9 is a maybe ("check by hand"), never a wrong "not affected"
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2024-0001",
            "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*"))
        for version in ("7", "7.0"):
            answer = _lookup_product(conn, "redhat:enterprise_linux", version)
            sysans = answer["systems"][0]
            assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-0001"]
            assert sysans["maybe"] == []
            assert sysans["not_affected"] == 0
        answer = _lookup_product(conn, "redhat:enterprise_linux", "7.9")
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2024-0001"]
        assert sysans["maybe"][0]["why"] == "version"
        assert sysans["not_affected"] == 0
    finally:
        conn.close()


def test_lookup_release_line_debian_record_answers_the_whole_line(tmp_path):
    # task 121: a record "12.0" on debian:debian_linux is the release line
    # 12, so the stored row is "12": Debian 12 is affected, 12.5 a maybe,
    # and 11 (a lower release) is not affected
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2024-0001",
            "cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"))
        answer = _lookup_product(conn, "debian:debian_linux", "12")
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-0001"]
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 0
        answer = _lookup_product(conn, "debian:debian_linux", "12.5")
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2024-0001"]
        assert sysans["maybe"][0]["why"] == "version"
        answer = _lookup_product(conn, "debian:debian_linux", "11")
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 1
    finally:
        conn.close()


def test_lookup_release_line_record_with_two_rows_is_affected(tmp_path):
    # task 121: a record with "7.0" and "7.6" for one CVE; the "7.0" match
    # becomes the line "7" and the "7.6" match stays, so a person on 7.6
    # is affected (by the "7.6" row), not maybe
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _imported_cve(conn, _nvd_cve(
            "CVE-2024-0001",
            "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
            "cpe:2.3:o:redhat:enterprise_linux:7.6:*:*:*:*:*:*:*"))
        answer = _lookup_product(conn, "redhat:enterprise_linux", "7.6")
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-0001"]
        assert sysans["maybe"] == []
    finally:
        conn.close()


# --------------------------------------------- the built-in skipped counts


def test_sources_response_shows_the_builtin_skipped_counts(conn):
    # the refresh stores what it left out in the meta table; GET /sources
    # shows the counts of the built-in source that has them
    store.set_meta(conn, "nvd_skipped", '{"ids": 2, "values": 3}')
    answer = service.sources_response(conn, built_at=None, counts=(0, 0, 0))
    by_id = {s["id"]: s for s in answer["sources"]}
    assert by_id["nvd"]["skipped"] == {"values": 3, "ids": 2}
    assert by_id["epss"]["skipped"] is None
    assert by_id["kev"]["skipped"] is None


def test_sources_response_builtin_skipped_is_null_when_nothing_left_out(conn):
    # a clean build stores zero counts: nothing to show, so null
    store.set_meta(conn, "nvd_skipped", '{"ids": 0, "values": 0}')
    answer = service.sources_response(conn, built_at=None, counts=(0, 0, 0))
    by_id = {s["id"]: s for s in answer["sources"]}
    assert by_id["nvd"]["skipped"] is None


def test_sources_response_builtin_skipped_ignores_a_broken_count(conn):
    # a count that cannot be read is no count at all
    for broken in ["not json", '{"ids": "two", "values": 3}',
                   '["ids", 3]', '{"ids": 1.5, "values": 3}']:
        store.set_meta(conn, "nvd_skipped", broken)
        answer = service.sources_response(conn, built_at=None, counts=(0, 0, 0))
        by_id = {s["id"]: s for s in answer["sources"]}
        assert by_id["nvd"]["skipped"] is None, broken


# ------------------------------------------------------- the CVSS choice


def test_selected_cvss_is_the_one_choice():
    # The rule of choosing a CVE's CVSS from its stored metrics lives once
    # (service.selected_cvss). The copies in overview, export and
    # export_cases are gone, and those modules no longer choose a CVSS
    # at all.
    from cveque_lib import export, export_cases, overview

    assert callable(service.selected_cvss)
    assert not hasattr(overview, "_select_cvss")
    assert not hasattr(export, "_selected_cvss")
    assert "select_cvss" not in vars(overview)
    assert "select_cvss" not in vars(export)
    assert "select_cvss" not in vars(export_cases)


def test_selected_cvss_reads_the_stored_metrics():
    metrics = json.dumps(METRICS_1472)
    cvss = service.selected_cvss(metrics, 3)
    assert cvss is not None
    assert cvss["score"] == 10.0  # the NVD entry wins over the vendor's
    assert service.selected_cvss(None, 3) is None
    assert service.selected_cvss("", 3) is None
    assert service.selected_cvss("not json", 3) is None
    assert service.selected_cvss("[1, 2]", 3) is None  # not an object
    assert service.selected_cvss("{}", 3) is None  # nothing usable


def test_build_result_goes_through_the_shared_choice(monkeypatch):
    seen = []

    def fake(metrics_json, version):
        seen.append((metrics_json, version))
        return None

    monkeypatch.setattr(service, "selected_cvss", fake)
    answer = service.build_result(
        "CVE-2020-0001",
        {"status": "ok", "metrics": json.dumps(METRICS_1472)},
        None,
        None,
        cvss_threshold=6.0,
        epss_threshold=0.2,
        cvss_version=4,
    )
    assert seen == [(json.dumps(METRICS_1472), 4)]
    assert answer["cvss"] is None


def test_export_cases_goes_through_the_shared_choice(monkeypatch, conn):
    import random

    from cveque_lib import export_cases

    seen = []

    def fake(metrics_json, version):
        seen.append((metrics_json, version))
        return None

    monkeypatch.setattr(service, "selected_cvss", fake)
    add_cve(conn, "CVE-2024-00008", metrics={"cvssMetricV31": []})
    store.replace_epss(conn, [("CVE-2024-00008", 0.5, 0.5)])
    pool = export_cases._real_priority_pool(conn, random.Random(27))
    from cveque_lib.config import DEFAULT_CVSS_VERSION
    assert seen == [(json.dumps({"cvssMetricV31": []}), DEFAULT_CVSS_VERSION)]
    assert pool == [(False, None, 0.5)]


def _exact_row(version):
    return {"version": version, "version_update": "", "start": None,
            "start_incl": 0, "end": None, "end_incl": 0, "platform": 0,
            "product": 1}


def test_the_near_counts_a_cve_that_names_its_versions_precisely():
    """CVE-2 names 5, 5.2 and 5.2.4, so 5.2.15 is outside: a repair. The
    quick count read it as open there, stopped too early and gave the
    version that repairs fewer (found by the browser's exact count,
    php 5.2.3, 2026-12-22)."""
    rows = {
        "CVE-1": [{**_exact_row("*"), "end": "5.2.14", "end_incl": 1}],
        "CVE-3": [{**_exact_row("*"), "end": "5.2.15"}],
        "CVE-4": [{**_exact_row("*"), "end": "7.0"}],
    }
    for n in range(20, 30):
        rows[f"CVE-{n}"] = [
            _exact_row("5"), _exact_row("5.2"), _exact_row("5.2.4"),
        ]
    for later_than in (False, True):
        cand = ["5.2.14", "5.2.15", "7.0"]
        quick = service._group_repairs(rows, cand, later_than, len(rows))
        exact = [service._rejudge(rows, v, later_than)[0] for v in cand]
        assert all(q >= e for q, e in zip(quick, exact))
    _update, near, _by = service._repair_from_rows(rows, len(rows), "5.2.3")
    assert (near["version"], near["later_than"]) == ("5.2.15", False)
    assert near["repairs"] == 12


# ------------------------------------------------ another numbering


def test_repair_candidates_skip_another_numbering():
    # a build number (10509) is no candidate for a version (11.3); a version
    # in the same numbering as the end still is; without a version nothing
    # is skipped
    rows = {"CVE-1": [_arow("CVE-1", start="1.0", start_incl=1,
                            end="10509", end_incl=0)]}
    excl, incl = service._repair_candidates(rows, "11.3")
    assert excl == [] and incl == []
    excl, incl = service._repair_candidates(rows, "10500")
    assert excl == ["10509"] and incl == []
    excl, incl = service._repair_candidates(rows, None)
    assert excl == ["10509"] and incl == []


def test_repair_does_not_advise_a_build_number_for_a_version():
    # the fault: 11.3 was told "update to 10509", a build of 10.5. The build
    # is no candidate, so nothing is advised for the version 11.3.
    rows = {"CVE-1": [_arow("CVE-1", start="1.0", start_incl=1,
                            end="10509", end_incl=0)]}
    update, near, repaired = service._repair_from_rows(rows, 1, "11.3")
    assert update is None and near is None
    assert repaired == {"CVE-1": {"update": False, "near": False}}
    # the same rows at a version in the build's own numbering do advise it
    update, _near, _rep = service._repair_from_rows(rows, 1, "10500")
    assert update is not None and update["version"] == "10509"


def test_the_estimate_stays_an_upper_bound_with_another_numbering():
    """Point 4: the quick count of repairs must stay an upper bound of the
    true count when rows and candidates sit in another numbering (a build
    number against a version). The estimate reads a row as not "no" wherever
    `judge` answers a maybe or affected there, so it never stands below."""
    rows = {
        "CVE-1": [_exact_row("11.3")],
        "CVE-2": [{**_exact_row("*"), "end": "11.1", "end_incl": 0}],
        "CVE-3": [{**_exact_row("6.1"), "version_update": "6113"}],
        "CVE-4": [{**_exact_row("*"), "start": "1.0", "start_incl": 1,
                   "end": "6113", "end_incl": 0}],
        "CVE-5": [_exact_row("5"), _exact_row("5.2"), _exact_row("5.2.4")],
    }
    cand = sorted(
        ["11.3", "11305", "6.1", "6113", "11.1", "10509", "5.2.15"],
        key=service._VERSION_SORT,
    )
    for later_than in (False, True):
        quick = service._group_repairs(rows, cand, later_than, len(rows))
        exact = [service._rejudge(rows, v, later_than)[0] for v in cand]
        assert all(q >= e for q, e in zip(quick, exact)), (
            cand, quick, exact
        )


def _build_cve_rows(conn, cve_id, vendor, product, rows):
    """One CVE under one product; `rows` are the affects tuples."""
    add_cve(conn, cve_id, vendor=vendor, product=product)
    numbers = {}
    num = store.product_number(conn, numbers, vendor, product)
    store.insert_affects(conn, [
        (num, cve_id, *rest) for rest in rows
    ])
    conn.commit()
    return num


def test_lookup_several_products_in_one_system(tmp_path):
    # one system names two products at "11305", a build number that is a
    # model number under the rule: one number of 2 to 6 digits, more than
    # twice the biggest first number (11) the records of the two products
    # name and at least 20 above it. Every CVE of the system is a maybe
    # (reason version), whatever the rows say, and the system answers
    # version_form "unknown" with no update and no near
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_cve_rows(conn, "CVE-2021-44077", "zohocorp",
                        "manageengine_servicedesk_plus",
                        [("11.3", "11305", "", 0, "", 0, 0)])
        _build_cve_rows(conn, "CVE-2021-44228", "apache", "log4j",
                        [("2.14.1", "", "", 0, "", 0, 0)])
        systems = operations.lookup_systems([
            {"ref": "t",
             "products": ["zohocorp:manageengine_servicedesk_plus",
                          "apache:log4j"],
             "version": "11305"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert [e["cve"] for e in sysans["maybe"]] == [
            "CVE-2021-44077", "CVE-2021-44228"
        ]
        assert all(e["why"] == "version" for e in sysans["maybe"])
        assert sysans["not_affected"] == 0
        assert sysans["version_form"] == "unknown"
        assert sysans["update"] is None
        assert sysans["near"] is None
    finally:
        conn.close()


def test_version_forms_do_not_change_with_another_numbering(tmp_path):
    # a Windows build completed by the form is judged as the completed text,
    # not turned into a maybe by the other-numbering rule
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _build_cve_rows(conn, "CVE-2024-00006", "microsoft", "windows_11_23h2",
                        [("", "", "10.0.22631.2000", 1, "10.0.22631.4000", 0, 0)])
        forms = {"microsoft:windows_11_23h2": {
            "starts": ["10.0.22631."], "add": ["10.0."],
            "example": "10.0.22631.3000", "where": "winver",
        }}
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["microsoft:windows_11_23h2"],
             "version": "22631.3000"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, version_forms=forms,
        )
        sysans = answer["systems"][0]
        assert sysans["version_form"] == "ok"
        assert sysans["version_used"] == "10.0.22631.3000"
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-00006"]
        assert sysans["maybe"] == []
    finally:
        conn.close()


# ---------------------------------------------------------- joined products

_JOINED = {
    "same_of": {"sudo_project:sudo": "sudo_project:sudo",
                "todd_miller:sudo": "sudo_project:sudo"},
    "members": {"sudo_project:sudo": ["sudo_project:sudo",
                                      "todd_miller:sudo"]},
    "see_of": {"mozilla:firefox_esr": ["mozilla:firefox"]},
    "names": {"sudo_project:sudo", "todd_miller:sudo",
              "mozilla:firefox_esr", "mozilla:firefox"},
}


def _joined_lookup(conn, product, version):
    answer = service.lookup(
        conn, [{"ref": "a", "products": [product], "version": version}],
        cvss_threshold=6.0, epss_threshold=0.2, cvss_version=None,
        joined=_JOINED,
    )
    system = answer["systems"][0]
    return (sorted(e["cve"] for e in system["affected"]),
            {e["cve"]: e["why"] for e in system["maybe"]}, system)


def test_joined_same_works_from_every_name(conn):
    for cve_id in ("CVE-2021-3156", "CVE-2005-1993"):
        add_cve(conn, cve_id)
    _build_rows(conn, [
        ("sudo_project", "sudo", "CVE-2021-3156", "", "1.8.2", 1, "1.8.32", 0),
        ("todd_miller", "sudo", "CVE-2005-1993", "", "", 0, "1.6.8", 0),
        # one CVE under both names is one CVE
        ("todd_miller", "sudo", "CVE-2021-3156", "", "1.8.2", 1, "1.8.32", 0),
    ])
    store.finish_products(conn)
    for product in ("sudo_project:sudo", "todd_miller:sudo"):
        affected, maybe, system = _joined_lookup(conn, product, "1.8.31")
        assert affected == ["CVE-2021-3156"], product
        assert maybe == {}
        assert system["not_affected"] == 1


def test_joined_see_is_a_maybe_and_only_one_way(conn):
    for cve_id in ("CVE-2024-1", "CVE-2024-2", "CVE-2024-3", "CVE-2024-4"):
        add_cve(conn, cve_id)
    _build_rows(conn, [
        # open in the ESR line at 128.3.0
        ("mozilla", "firefox", "CVE-2024-1", "", "", 0, "128.3.1", 0),
        ("mozilla", "firefox", "CVE-2024-1", "", "129.0", 1, "131.0.2", 0),
        # repaired in the ESR line, open in the other one
        ("mozilla", "firefox", "CVE-2024-2", "", "", 0, "128.2.0", 0),
        ("mozilla", "firefox", "CVE-2024-2", "", "", 0, "130.0", 0),
        # the product's own row says no: that wins
        ("mozilla", "firefox", "CVE-2024-3", "", "", 0, "131.0", 0),
        ("mozilla", "firefox_esr", "CVE-2024-3", "", "", 0, "128.1", 0),
        # no word about the ESR line: a person has to look
        ("mozilla", "firefox", "CVE-2024-4", "", "", 0, "131.0", 0),
    ])
    store.finish_products(conn)
    affected, maybe, _s = _joined_lookup(conn, "mozilla:firefox_esr", "128.3.0")
    assert affected == []
    assert maybe == {"CVE-2024-1": "version", "CVE-2024-4": "version"}
    # from Firefox itself the ESR rows are not read
    affected, maybe, _s = _joined_lookup(conn, "mozilla:firefox", "128.3.0")
    assert affected == ["CVE-2024-1", "CVE-2024-2", "CVE-2024-3", "CVE-2024-4"]


def test_joined_an_id_the_group_knows_is_not_unknown(conn):
    add_cve(conn, "CVE-2021-3156")
    _build_rows(conn, [("sudo_project", "sudo", "CVE-2021-3156", "", "",
                        0, "1.8.32", 0)])
    store.finish_products(conn)
    _a, _m, system = _joined_lookup(conn, "todd_miller:sudo", "1.8.31")
    assert system["unknown_products"] == []


def test_joined_search_is_one_hit_with_the_other_names(conn):
    for cve_id in ("CVE-2021-3156", "CVE-2005-1993"):
        add_cve(conn, cve_id)
    _build_rows(conn, [
        ("sudo_project", "sudo", "CVE-2021-3156", "", "", 0, "1.8.32", 0),
        ("todd_miller", "sudo", "CVE-2021-3156", "", "", 0, "1.8.32", 0),
        ("todd_miller", "sudo", "CVE-2005-1993", "", "", 0, "1.6.8", 0),
    ])
    store.finish_products(conn)
    for query in ("sudo", "todd_miller"):
        hits = store.search_products(conn, query, limit=5, joined=_JOINED)
        assert [(h["id"], h["cves"], h["also"]) for h in hits] == [
            ("sudo_project:sudo", 2, ["todd_miller:sudo"])]


# --------------------------------------------- exact versions per product name

_RHEL_SERVER = "redhat:enterprise_linux_server"
_RHEL_AUS = "redhat:enterprise_linux_server_aus"

# the two names of one `same` group: they share one exact-version set
_RHEL_GROUP = {
    "same_of": {_RHEL_SERVER: _RHEL_SERVER, _RHEL_AUS: _RHEL_SERVER},
    "members": {_RHEL_SERVER: [_RHEL_SERVER, _RHEL_AUS]},
    "see_of": {},
    "names": {_RHEL_SERVER, _RHEL_AUS},
}


def _verdicts_at(conn, version, products, joined=None):
    """(affected ids, maybe ids with their why, the system answer) of one
    system at one version."""
    systems = operations.lookup_systems([
        {"ref": "t", "products": list(products), "version": version},
    ])
    answer = service.lookup(
        conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
        cvss_version=None, joined=joined,
    )
    system = answer["systems"][0]
    return (
        sorted(e["cve"] for e in system["affected"]),
        {e["cve"]: e["why"] for e in system["maybe"]},
        system,
    )


def _build_exact_pair(conn):
    """CVE-2024-00101 lists the release line 7 on
    redhat:enterprise_linux_server and 7.6 on the long-support edition,
    two different product names; nothing else in the snapshot."""
    add_cve(conn, "CVE-2024-00101")
    _build_rows(conn, [
        ("redhat", "enterprise_linux_server", "CVE-2024-00101", "7",
         "", 0, "", 0),
        ("redhat", "enterprise_linux_server_aus", "CVE-2024-00101", "7.6",
         "", 0, "", 0),
    ])
    store.finish_products(conn)


def test_an_exact_version_of_another_product_name_says_nothing(conn):
    # a CVE with 7 on the server and 7.6 on the long-support edition, a
    # system with both names: the 7.6 of the edition says nothing about
    # the main product, so 7.9 stays a "check by hand"
    _build_exact_pair(conn)
    both = [_RHEL_SERVER, _RHEL_AUS]
    affected, maybe, _system = _verdicts_at(conn, "7.9", both)
    assert affected == []
    assert maybe == {"CVE-2024-00101": "version"}
    # the two exact versions themselves are affected
    affected, _maybe, _system = _verdicts_at(conn, "7.6", both)
    assert affected == ["CVE-2024-00101"]
    affected, _maybe, _system = _verdicts_at(conn, "7", both)
    assert affected == ["CVE-2024-00101"]
    # a version above the line is outside, as it always was
    affected, maybe, system = _verdicts_at(conn, "8.1", both)
    assert affected == []
    assert maybe == {}
    assert system["not_affected"] == 1


def test_two_exact_versions_on_one_name_still_clear_the_line(conn):
    # the same two versions on ONE name: the exception still works, 7.9 is
    # "not affected"
    add_cve(conn, "CVE-2024-00101")
    _build_rows(conn, [
        ("redhat", "enterprise_linux_server", "CVE-2024-00101", "7",
         "", 0, "", 0),
        ("redhat", "enterprise_linux_server", "CVE-2024-00101", "7.6",
         "", 0, "", 0),
    ])
    store.finish_products(conn)
    affected, maybe, system = _verdicts_at(
        conn, "7.9", [_RHEL_SERVER]
    )
    assert affected == []
    assert maybe == {}
    assert system["not_affected"] == 1


def test_two_exact_versions_of_one_same_group_clear_the_line(conn):
    # the same two versions on two names of one `same` group: the names
    # share one set, so the exception works and 7.9 is "not affected"
    _build_exact_pair(conn)
    affected, maybe, system = _verdicts_at(
        conn, "7.9", [_RHEL_SERVER], joined=_RHEL_GROUP
    )
    assert affected == []
    assert maybe == {}
    assert system["not_affected"] == 1


def test_update_advice_does_not_free_a_maybe_cve(conn):
    # the first case with a range CVE beside it, so an update advice
    # exists: at "7" both CVEs are affected; the advice is 7.9, where the
    # lookup still calls CVE-2024-00101 a maybe (its 7.6 stands on the
    # other name), so the advice must count it as a maybe, never as
    # repaired
    add_cve(conn, "CVE-2024-00101")
    add_cve(conn, "CVE-2024-00102")
    _build_rows(conn, [
        ("redhat", "enterprise_linux_server", "CVE-2024-00101", "7",
         "", 0, "", 0),
        ("redhat", "enterprise_linux_server_aus", "CVE-2024-00101", "7.6",
         "", 0, "", 0),
        ("redhat", "enterprise_linux_server", "CVE-2024-00102", "",
         "1.0", 1, "7.9", 0),
    ])
    store.finish_products(conn)
    both = [_RHEL_SERVER, _RHEL_AUS]
    affected, maybe, system = _verdicts_at(conn, "7", both)
    assert affected == ["CVE-2024-00101", "CVE-2024-00102"]
    assert maybe == {}
    update = system["update"]
    assert update is not None
    assert update["version"] == "7.9"
    assert update["repairs"] == 1      # only CVE-2024-00102
    assert update["maybe"] == 1        # CVE-2024-00101, still a maybe
    assert update["of"] == 2
    # the lookup at 7.9 does call CVE-2024-00101 a maybe ...
    _affected, maybe_79, _system = _verdicts_at(conn, "7.9", both)
    assert maybe_79 == {"CVE-2024-00101": "version"}
    # ... so the advice names no version as free of it
    for entry in system["affected"]:
        if entry["cve"] == "CVE-2024-00101":
            assert entry["repaired_by"]["update"] is False
            assert entry["repaired_by"]["near"] is False


# ------------------------------------------------- the order inside P2


def _lead_source(conn, source_id="extra"):
    """A source whose manifest declares the automatable and impact facts,
    so its stored values answer those two questions."""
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


def _scored_cve(conn, cve_id, score, *, estimating=False):
    """One CVE of apache:log4j at a CVSS score. `estimating` gives it a
    vector that would estimate automatable with total impact from the
    vector alone."""
    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if estimating
        else "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N"
    )
    add_cve(conn, cve_id, metrics={
        "cvssMetricV31": [{
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": "3.1", "vectorString": vector,
                         "baseScore": score},
        }],
    })


def _order_row(conn, numbers, cve_id, *, version="1.0", platform=0):
    """One affects row of apache:log4j for the CVE; `platform` makes it a
    maybe."""
    num = store.product_number(conn, numbers, "apache", "log4j")
    store.insert_affects(conn, [
        (num, cve_id, version, "", "", 0, "", 0, platform)
    ])


def _order_systems():
    return operations.lookup_systems([
        {"ref": "t", "products": ["apache:log4j"], "version": "1.0"}
    ])


def test_lookup_p2_leads_come_first(tmp_path):
    # all three are P2 (the scores meet the threshold, the EPSS values are
    # below it): the lead stands before the two that do not lead, each
    # half by EPSS high to low
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        epss_rows = []
        for cve_id, score, epss in (
            ("CVE-2024-0001", 9.0, 0.05),  # leads, the lowest EPSS
            ("CVE-2024-0002", 8.0, 0.15),  # nothing stored, the highest
            ("CVE-2024-0003", 7.0, 0.10),  # nothing stored
        ):
            _scored_cve(conn, cve_id, score)
            _order_row(conn, numbers, cve_id)
            epss_rows.append((cve_id, epss, epss))
        _store_lead_values(conn, "extra", "CVE-2024-0001",
                           {"automatable": 1, "impact": "total"})
        store.replace_epss(conn, epss_rows)
        conn.commit()
        answer = service.lookup(
            conn, _order_systems(), cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        want = ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
        assert [r["cve"] for r in answer["results"]] == want
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == want
        assert all(r["priority"] == "P2" for r in answer["results"])
    finally:
        conn.close()


def test_lookup_estimated_facts_never_lead(tmp_path):
    # a CVE whose two facts come from the CVSS vector does not lead, even
    # when the vector says automatable with total impact
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        _scored_cve(conn, "CVE-2024-0001", 9.0, estimating=True)
        _scored_cve(conn, "CVE-2024-0002", 8.0)
        _order_row(conn, numbers, "CVE-2024-0001")
        _order_row(conn, numbers, "CVE-2024-0002")
        store.replace_epss(conn, [
            ("CVE-2024-0001", 0.05, 0.05),
            ("CVE-2024-0002", 0.15, 0.15),
        ])
        conn.commit()
        answer = service.lookup(
            conn, _order_systems(), cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, facts=True,
        )
        # the estimated one looks like a lead in its facts and stays
        # behind, by EPSS
        assert [r["cve"] for r in answer["results"]] == [
            "CVE-2024-0002", "CVE-2024-0001",
        ]
        facts = answer["results"][1]["facts"]
        assert facts["automatable"] is True
        assert facts["impact"] == "total"
        assert set(facts["estimated"]) == {"automatable", "impact"}
    finally:
        conn.close()


def test_lookup_other_priorities_keep_the_epss_order_with_both_facts(
    tmp_path,
):
    # P1+, P1, P3 and P4 keep the EPSS order even when every CVE carries
    # the two lead facts; only P2 reorders (the P2 pair shows it)
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        epss_rows = []
        kev_rows = []
        specs = (
            # cve, score, epss, in KEV, lead facts stored
            ("CVE-2024-0001", 9.0, 0.9, True, True),    # P1+
            ("CVE-2024-0002", 9.0, 0.3, True, True),    # P1+, leads
            ("CVE-2024-0003", 9.0, 0.9, False, True),   # P1
            ("CVE-2024-0004", 8.0, 0.3, False, True),   # P1, leads
            ("CVE-2024-0005", 9.0, 0.15, False, False),  # P2, nothing stored
            ("CVE-2024-0006", 7.0, 0.05, False, True),  # P2, leads
            ("CVE-2024-0007", 5.0, 0.9, False, True),   # P3
            ("CVE-2024-0008", 4.0, 0.3, False, True),   # P3, leads
            ("CVE-2024-0009", 5.0, 0.15, False, True),  # P4
            ("CVE-2024-0010", 3.0, 0.05, False, True),  # P4, leads
        )
        for cve_id, score, epss, kev, lead in specs:
            _scored_cve(conn, cve_id, score)
            _order_row(conn, numbers, cve_id)
            if lead:
                _store_lead_values(conn, "extra", cve_id,
                                   {"automatable": 1, "impact": "total"})
            epss_rows.append((cve_id, epss, epss))
            if kev:
                kev_rows.append({"id": cve_id, "added": "2024-01-01",
                                 "due": "2024-01-15", "ransomware": 0,
                                 "name": "thing"})
        store.replace_epss(conn, epss_rows)
        store.replace_kev(conn, kev_rows)
        conn.commit()
        answer = service.lookup(
            conn, _order_systems(), cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        want = [
            "CVE-2024-0001", "CVE-2024-0002",  # P1+ by EPSS, lead second
            "CVE-2024-0003", "CVE-2024-0004",  # P1 by EPSS
            "CVE-2024-0006", "CVE-2024-0005",  # P2: the lead first
            "CVE-2024-0007", "CVE-2024-0008",  # P3 by EPSS
            "CVE-2024-0009", "CVE-2024-0010",  # P4 by EPSS
        ]
        got = [r["cve"] for r in answer["results"]]
        assert got == want
        by_cve = {r["cve"]: r["priority"] for r in answer["results"]}
        assert [by_cve[c] for c in want] == [
            "P1+", "P1+", "P1", "P1", "P2", "P2", "P3", "P3", "P4", "P4",
        ]
    finally:
        conn.close()


def test_lookup_a_p1_made_a_p2_by_the_thresholds_leads(tmp_path):
    # at the default thresholds both are P1 and keep the EPSS order even
    # with the lead facts; raising the EPSS threshold above them makes
    # them P2, and there the lead rule applies
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        _scored_cve(conn, "CVE-2024-0001", 9.0)  # leads, EPSS 0.3
        _scored_cve(conn, "CVE-2024-0002", 9.8)  # nothing stored, EPSS 0.4
        _order_row(conn, numbers, "CVE-2024-0001")
        _order_row(conn, numbers, "CVE-2024-0002")
        _store_lead_values(conn, "extra", "CVE-2024-0001",
                           {"automatable": 1, "impact": "total"})
        store.replace_epss(conn, [
            ("CVE-2024-0001", 0.3, 0.6),
            ("CVE-2024-0002", 0.4, 0.7),
        ])
        conn.commit()
        plain = service.lookup(
            conn, _order_systems(), cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        assert [r["priority"] for r in plain["results"]] == ["P1", "P1"]
        assert [r["cve"] for r in plain["results"]] == [
            "CVE-2024-0002", "CVE-2024-0001",  # P1 keeps the EPSS order
        ]
        raised = service.lookup(
            conn, _order_systems(), cvss_threshold=6.0, epss_threshold=0.5,
            cvss_version=3,
        )
        assert [r["priority"] for r in raised["results"]] == ["P2", "P2"]
        assert [r["cve"] for r in raised["results"]] == [
            "CVE-2024-0001", "CVE-2024-0002",  # now P2: the lead first
        ]
    finally:
        conn.close()


def test_lookup_the_order_is_the_same_with_and_without_facts(tmp_path):
    # the P2 lead order is the same whether the request asked for facts
    # or not, without facts no Result carries a facts key, and affected,
    # maybe and results agree
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        _scored_cve(conn, "CVE-2024-0001", 9.0)   # leads, EPSS 0.05
        _scored_cve(conn, "CVE-2024-0002", 8.0, estimating=True)  # 0.15
        _scored_cve(conn, "CVE-2024-0003", 7.0)   # 0.1
        _scored_cve(conn, "CVE-2024-0004", 9.0)   # a maybe, EPSS 0.3
        _order_row(conn, numbers, "CVE-2024-0001")
        _order_row(conn, numbers, "CVE-2024-0002")
        _order_row(conn, numbers, "CVE-2024-0003")
        _order_row(conn, numbers, "CVE-2024-0004", platform=1)
        _store_lead_values(conn, "extra", "CVE-2024-0001",
                           {"automatable": 1, "impact": "total"})
        store.replace_epss(conn, [
            ("CVE-2024-0001", 0.05, 0.05),
            ("CVE-2024-0002", 0.15, 0.15),
            ("CVE-2024-0003", 0.1, 0.1),
            ("CVE-2024-0004", 0.3, 0.6),
        ])
        conn.commit()
        systems = _order_systems()
        with_facts = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, facts=True,
        )
        without = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        # P1 first, then the P2s: the lead before the estimated and the
        # plain one, by EPSS
        want = ["CVE-2024-0004", "CVE-2024-0001", "CVE-2024-0002",
                "CVE-2024-0003"]
        assert [r["cve"] for r in with_facts["results"]] == want
        assert [r["cve"] for r in without["results"]] == want
        # the facts key is only in the answer that asked for it
        assert all("facts" in r for r in with_facts["results"])
        assert all("facts" not in r for r in without["results"])
        # affected, maybe and results agree in both answers
        for answer in (with_facts, without):
            sysans = answer["systems"][0]
            order = [r["cve"] for r in answer["results"]]
            aff = [e["cve"] for e in sysans["affected"]]
            may = [e["cve"] for e in sysans["maybe"]]
            assert aff == [c for c in order if c in set(aff)]
            assert may == [c for c in order if c in set(may)]
            assert aff == ["CVE-2024-0001", "CVE-2024-0002",
                           "CVE-2024-0003"]
            assert may == ["CVE-2024-0004"]
    finally:
        conn.close()


def test_lookup_without_the_plugin_tables_keeps_the_old_order(tmp_path):
    # a snapshot without the plugin tables has no fact candidates: the
    # order is the old one, EPSS high to low, even where stored values
    # would lead
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _lead_source(conn)
        numbers = {}
        _scored_cve(conn, "CVE-2024-0001", 9.0)
        _scored_cve(conn, "CVE-2024-0002", 8.0)
        _order_row(conn, numbers, "CVE-2024-0001")
        _order_row(conn, numbers, "CVE-2024-0002")
        _store_lead_values(conn, "extra", "CVE-2024-0001",
                           {"automatable": 1, "impact": "total"})
        store.replace_epss(conn, [
            ("CVE-2024-0001", 0.05, 0.05),
            ("CVE-2024-0002", 0.15, 0.15),
        ])
        conn.commit()
        systems = _order_systems()
        with_tables = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        assert [r["cve"] for r in with_tables["results"]] == [
            "CVE-2024-0001", "CVE-2024-0002",  # the lead first
        ]
        conn.execute("DROP TABLE sources")
        conn.execute("DROP TABLE source_metrics")
        conn.execute("DROP TABLE source_values")
        conn.commit()
        without = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        assert [r["cve"] for r in without["results"]] == [
            "CVE-2024-0002", "CVE-2024-0001",  # the old order
        ]
        assert [e["cve"] for e in without["systems"][0]["affected"]] == [
            "CVE-2024-0002", "CVE-2024-0001",
        ]
    finally:
        conn.close()



# ------------------------------------------------- the package version
#
# Task 126: "2.4.52-1ubuntu4" is the version 2.4.52 in an Ubuntu package.
# A row that ends inclusively at 2.4.52 cannot say "not affected" for it
# (whether the package holds the repair cannot be known), and the update
# advice must still name a version after 2.4.52, never the version the
# person has. One product with two CVEs: one ends inclusively at 2.4.52,
# one ends exclusively at 2.4.53.

_PACKAGE_ROWS = [
    ("apache", "http_server", "CVE-2024-00001", "", "2.4.0", 1, "2.4.52", 1),
    ("apache", "http_server", "CVE-2024-00002", "", "2.4.0", 1, "2.4.53", 0),
]


def _package_fixture(conn):
    """The two CVEs and their rows, committed."""
    add_cve(conn, "CVE-2024-00001", vendor="apache", product="http_server")
    add_cve(conn, "CVE-2024-00002", vendor="apache", product="http_server")
    _build_rows(conn, _PACKAGE_ROWS)
    store.finish_products(conn)


def test_lookup_package_version_is_a_maybe_and_the_update_stays_straight(
    tmp_path
):
    conn = store.connect_new(tmp_path / "build.db")
    try:
        _package_fixture(conn)
        systems = operations.lookup_systems([
            {"ref": "t", "products": ["apache:http_server"],
             "version": "2.4.52-1ubuntu4"},
        ])
        answer = service.lookup(
            conn, systems, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        sysans = answer["systems"][0]
        # the CVE that ends inclusively at 2.4.52 is a maybe (reason
        # update), never a silent "not affected"
        assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2024-00001"]
        assert sysans["maybe"][0]["why"] == "update"
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-00002"]
        # the update names a version after 2.4.52, never the version the
        # person has
        update = sysans["update"]
        assert update is not None
        assert update["version"] == "2.4.53"
        assert versions._compare(update["version"], "2.4.52") == 1
        assert update["version"] != "2.4.52-1ubuntu4"
    finally:
        conn.close()


def test_lookup_package_version_through_library(tmp_path):
    # the same answer through the library's own lookup
    from cveque_lib import Library, Settings

    db_file = tmp_path / "threat-20261230T000000Z.db"
    conn = store.connect_new(db_file)
    try:
        _package_fixture(conn)
        store.set_meta_many(conn, {
            "built_at": "2026-12-30T00:00:00Z", "epss_date": "2026-12-21",
            "kev_version": "2026.12.18", "cve_count": "2",
            "schema_version": store.SCHEMA_VERSION, "partial": "false",
        })
    finally:
        conn.close()
    (tmp_path / "current.txt").write_text(db_file.name, encoding="utf-8")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    answer = lib.lookup(systems=[
        {"ref": "t", "products": ["apache:http_server"],
         "version": "2.4.52-1ubuntu4"},
    ])
    sysans = answer["systems"][0]
    assert [e["cve"] for e in sysans["maybe"]] == ["CVE-2024-00001"]
    assert sysans["maybe"][0]["why"] == "update"
    assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-00002"]
    assert sysans["update"]["version"] == "2.4.53"
    assert versions._compare(sysans["update"]["version"], "2.4.52") == 1


def test_check_updates_keeps_the_package_version_advice_straight(tmp_path):
    # the repair rule checked against itself: the advice at a package
    # version is straight, and never older than the version given
    from cveque_lib import check_updates

    conn = store.connect_new(tmp_path / "build.db")
    try:
        _package_fixture(conn)
        ok, detail = check_updates.check_one(
            conn, "apache:http_server", "2.4.52-1ubuntu4", check_own=True
        )
        assert ok, detail
    finally:
        conn.close()


# ------------------------------------------------- the model number
#
# Task 133: "60f" is the model of the box ("FortiGate 60F"), not a
# version. A version that is a model number (`versions.is_model_number`,
# over `known`, the biggest first number the records of the system's
# normal products name) answers as a version that fits no declared form:
# every CVE of the system is a maybe (reason version), `version_form` is
# "unknown", and there is no update and no near. The rule is one rule for
# the whole system, the `see` products included, and it is off when one of
# the system's products declares a version form the version fits.


def test_lookup_model_number_is_all_maybe(tmp_path):
    # "60f" against records that hold 8.x at most: every CVE of the
    # system is a maybe (reason version), the system answers
    # version_form "unknown", and there is no update and no near
    conn = store.connect_new(tmp_path / "build.db")
    try:
        for cve_id in ("CVE-2024-00101", "CVE-2024-00102"):
            add_cve(conn, cve_id)
        _build_rows(conn, [
            ("fortinet", "fortios", "CVE-2024-00101", "", "1.0", 1, "8.0", 0),
            ("fortinet", "fortios", "CVE-2024-00102", "", "", 0, "7.2.5", 0),
        ])
        store.finish_products(conn)
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "t", "products": ["fortinet:fortios"],
                 "version": "60f"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert [e["cve"] for e in sysans["maybe"]] == [
            "CVE-2024-00101", "CVE-2024-00102",
        ]
        assert all(e["why"] == "version" for e in sysans["maybe"])
        assert all(e["fixed_in"] is None for e in sysans["maybe"])
        assert sysans["not_affected"] == 0
        assert sysans["version_form"] == "unknown"
        assert sysans["version_example"] is None
        assert sysans["version_where"] is None
        assert sysans["version_used"] is None
        assert sysans["update"] is None
        assert sysans["near"] is None
    finally:
        conn.close()


def test_lookup_model_rule_leaves_a_version_alone(tmp_path):
    # "7.2.5" is a version, not a model: the same rows answer as before
    # the rule, inside the range affected, outside it a "no"
    conn = store.connect_new(tmp_path / "build.db")
    try:
        for cve_id in ("CVE-2024-00101", "CVE-2024-00102"):
            add_cve(conn, cve_id)
        _build_rows(conn, [
            ("fortinet", "fortios", "CVE-2024-00101", "", "1.0", 1, "8.0", 0),
            ("fortinet", "fortios", "CVE-2024-00102", "", "", 0, "7.2.5", 0),
        ])
        store.finish_products(conn)
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "t", "products": ["fortinet:fortios"],
                 "version": "7.2.5"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-00101"]
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 1
        assert sysans["version_form"] == "ok"
    finally:
        conn.close()


def test_lookup_year_versions_stay_versions(tmp_path):
    # a product whose rows hold year versions, and a bare year typed at a
    # product whose records hold small versions: both stay versions,
    # never models, and the lookup answers as before
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00103")
        add_cve(conn, "CVE-2024-00104")
        _build_rows(conn, [
            ("example", "yearware", "CVE-2024-00103",
             "", "2019", 1, "2024", 1),
            ("example", "smallware", "CVE-2024-00104",
             "", "1", 1, "9", 0),
        ])
        store.finish_products(conn)
        # the year product at its own year: affected, as before
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "t", "products": ["example:yearware"],
                 "version": "2024"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert [e["cve"] for e in sysans["affected"]] == ["CVE-2024-00103"]
        assert sysans["version_form"] == "ok"
        # a bare year is no model: "2023" at the small product is judged
        # as a version, above its range, a "not affected"; the model rule
        # would have made it a maybe (2023 is more than twice 9 and at
        # least 20 above it)
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "t", "products": ["example:smallware"],
                 "version": "2023"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        )
        sysans = answer["systems"][0]
        assert sysans["affected"] == []
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 1
        assert sysans["version_form"] == "ok"
    finally:
        conn.close()


def test_lookup_declared_form_fits_switches_the_rule_off(tmp_path):
    # a product that declares a version form the version fits: the rule
    # is off for the system and the version is judged as usual, never a
    # maybe of the rule
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00105")
        _build_rows(conn, [
            ("fortinet", "fortios", "CVE-2024-00105",
             "", "1.0", 1, "8.0", 0),
        ])
        store.finish_products(conn)
        forms = {"fortinet:fortios": {
            "starts": ["60"], "example": "60x", "where": "the model",
        }}
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "t", "products": ["fortinet:fortios"],
                 "version": "60F"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
            version_forms=forms,
        )
        sysans = answer["systems"][0]
        # "60F" begins with the declared "60": the rule is off, and the
        # version is judged against the rows, outside them: a "no"
        assert sysans["affected"] == []
        assert sysans["maybe"] == []
        assert sysans["not_affected"] == 1
        assert sysans["version_form"] == "ok"
    finally:
        conn.close()


def test_lookup_model_known_counts_the_joined_group(tmp_path):
    # a `same` group whose other name holds the bigger number: `known` is
    # the biggest first number over the whole group, so "90" is no model
    # with the group (90 is not more than twice 45) and a model without
    # it (more than twice 20 and at least 20 above it)
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00106")
        add_cve(conn, "CVE-2024-00107")
        _build_rows(conn, [
            ("example", "smallbox", "CVE-2024-00106",
             "", "1.0", 1, "20.0", 0),
            ("example", "bigbox", "CVE-2024-00107", "", "1.0", 1, "45.0", 0),
        ])
        store.finish_products(conn)
        group = {
            "same_of": {"example:smallbox": "example:smallbox",
                        "example:bigbox": "example:smallbox"},
            "members": {"example:smallbox": ["example:smallbox",
                                             "example:bigbox"]},
            "see_of": {},
            "names": {"example:smallbox", "example:bigbox"},
        }
        # with the group: known is 45, "90" is a version, judged against
        # both ranges and outside them
        affected, maybe, system = _verdicts_at(
            conn, "90", ["example:smallbox"], joined=group
        )
        assert affected == []
        assert maybe == {}
        assert system["not_affected"] == 2
        assert system["version_form"] == "ok"
        # without the group: known is 20, "90" is a model, every CVE of
        # the system (the one product alone) is a maybe
        affected, maybe, system = _verdicts_at(
            conn, "90", ["example:smallbox"]
        )
        assert affected == []
        assert maybe == {"CVE-2024-00106": "version"}
        assert system["not_affected"] == 0
        assert system["version_form"] == "unknown"
    finally:
        conn.close()


def test_lookup_model_number_covers_the_see_products_too(tmp_path):
    # a system with a `see` product at a model version: every CVE of the
    # system is a maybe (reason version), the see ones capped as today,
    # and the see rows do not count toward `known` (they hold 5000, the
    # normal rows 8 at most)
    conn = store.connect_new(tmp_path / "build.db")
    try:
        for cve_id in ("CVE-2024-00108", "CVE-2024-00109",
                       "CVE-2024-00110"):
            add_cve(conn, cve_id)
        _build_rows(conn, [
            ("example", "normalbox", "CVE-2024-00108",
             "", "1.0", 1, "8.0", 0),
            ("example", "seebox", "CVE-2024-00109", "", "1.0", 1, "8.0", 0),
            ("example", "seebox", "CVE-2024-00110", "5000", "", 0, "", 0),
        ])
        store.finish_products(conn)
        groups = {
            "same_of": {},
            "members": {},
            "see_of": {"example:normalbox": ["example:seebox"]},
            "names": {"example:normalbox", "example:seebox"},
        }
        affected, maybe, system = _verdicts_at(
            conn, "60f", ["example:normalbox"], joined=groups
        )
        assert affected == []
        assert maybe == {
            "CVE-2024-00108": "version",
            "CVE-2024-00109": "version",
            "CVE-2024-00110": "version",
        }
        assert system["not_affected"] == 0
        assert system["version_form"] == "unknown"
        assert system["update"] is None
        assert system["near"] is None
    finally:
        conn.close()


def test_lookup_model_rule_is_worked_out_per_plan(tmp_path):
    # the same products and version share one plan and one answer; a
    # system at another version is judged on its own, so the rule and
    # its answers never cross plans
    conn = store.connect_new(tmp_path / "build.db")
    try:
        add_cve(conn, "CVE-2024-00111")
        add_cve(conn, "CVE-2024-00112")
        _build_rows(conn, [
            ("example", "smallbox", "CVE-2024-00111",
             "", "1.0", 1, "8.0", 0),
            ("example", "smallbox", "CVE-2024-00112", "", "", 0, "5.0", 0),
        ])
        store.finish_products(conn)
        answer = service.lookup(
            conn, operations.lookup_systems([
                {"ref": "a", "products": ["example:smallbox"],
                 "version": "60f"},
                {"ref": "b", "products": ["example:smallbox"],
                 "version": "60f"},
                {"ref": "c", "products": ["example:smallbox"],
                 "version": "7.2.5"},
            ]),
            cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        )
        a, b, c = answer["systems"]
        assert a["version_form"] == "unknown"
        assert b["version_form"] == "unknown"
        assert a["maybe"] == b["maybe"]
        assert sorted(e["cve"] for e in a["maybe"]) == [
            "CVE-2024-00111", "CVE-2024-00112",
        ]
        assert a["update"] is None and a["near"] is None
        # the third system shares the plan of neither: "7.2.5" is a
        # version, judged as usual
        assert c["version_form"] == "ok"
        assert [e["cve"] for e in c["affected"]] == ["CVE-2024-00111"]
        assert c["not_affected"] == 1
    finally:
        conn.close()
