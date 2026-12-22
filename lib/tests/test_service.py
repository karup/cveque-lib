"""Tests for service.py: ID normalization and contract Results.

Uses the installed scripts.scoring library; no network.
"""

import json

import pytest

from cveque_lib import environment, operations, service, store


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
    # cvss_version 3: no V3x metric, so the core library falls back to the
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
                      "repairs": 1, "maybe": 0, "of": 1}
    assert near is None  # the only candidate is the update itself
    assert repaired["CVE-1"]["update"] is True


def test_repair_inclusive_end_is_later_than():
    rows = {"CVE-1": [_arow("CVE-1", start="8.0.0", start_incl=1,
                            end="8.0.45", end_incl=1)]}
    update, _near, repaired = service._repair_from_rows(rows, 1, "8.0.34")
    assert update == {"version": "8.0.45", "later_than": True,
                      "repairs": 1, "maybe": 0, "of": 1}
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
                      "repairs": 2, "maybe": 0, "of": 2}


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
