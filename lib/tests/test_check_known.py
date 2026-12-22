"""check-known on a small made-up snapshot, asked through the public lookup.

The point of the check is to prove what a user really sees, so it asks
`Library.lookup` (the version-form gate and the completion included) instead
of judging the rows itself. These tests pin that: the ProxyLogon build number
answers "maybe" through the gate the lookup applies, the four categories fall
out of the lookup's answers, and an unknown product, no rows or a bad version
is reported as such and is not a pass. No network, no real data.
"""

import pytest

from cveque_lib import Library, Settings, check_known, store


# ------------------------------------------------------------ the snapshot


def make_snapshot(tmp_path, entries):
    """A snapshot the way the store and the lookup read it, plus a Library and
    a read connection over it.

    `entries` is a list of ``(cve_id, vendor, product, affects)``, where
    `affects` is the row tuple without the product number:
    ``(version, version_update, start, start_incl, end, end_incl, platform)``.
    """
    db_file = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    numbers = {}
    cve_ids = set()
    for cve_id, vendor, product, affects in entries:
        num = store.product_number(conn, numbers, vendor, product)
        store.insert_affects(conn, [(num, cve_id) + tuple(affects)])
        cve_ids.add(cve_id)
    store.insert_cves(conn, [
        {
            "id": cid, "feed_year": 2025, "status": "ok",
            "published": "2025-01-01T00:00Z",
            "modified": "2025-01-02T00:00Z",
            "vendor": None, "product": None, "description": "d",
            "metrics": None, "kev_added": None,
        }
        for cid in sorted(cve_ids)
    ])
    store.finish_products(conn)
    conn.commit()
    conn.close()
    (tmp_path / "current.txt").write_text(db_file.name, encoding="utf-8")
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    return lib, store.open_read(db_file)


def case(cve, product, affected, repaired, **extra):
    base = {
        "cve": cve, "product": product,
        "affected": affected, "repaired": repaired,
    }
    base.update(extra)
    return base


# A product with a clear range: 1.0 up to (not including) 2.0.
RANGED = ("", "", "1.0", 1, "2.0", 0, 0)
# An Exchange row in the form NVD really records: a product year plus a
# cumulative update, never a build number.
EXCHANGE = ("2019", "cumulative_update_1", "", 0, "", 0, 0)


# ------------------------------------------------------------ the lookup


def test_check_asks_the_public_lookup(tmp_path, monkeypatch):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    asked = []
    real = lib.lookup

    def spy(**values):
        asked.append(values)
        return real(**values)

    monkeypatch.setattr(lib, "lookup", spy)
    try:
        check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "2.0"),
        ])
    finally:
        conn.close()
    assert asked, "the check never asked the public lookup"
    systems = asked[0]["systems"]
    assert {s["ref"] for s in systems} == {"affected", "repaired"}


def test_a_build_number_on_a_version_form_product_is_a_maybe(tmp_path):
    # ProxyLogon: Exchange is recorded as a year plus a cumulative update, and
    # the product declares a version form starting "20", so a build like
    # 15.2.792.3 fits no form and answers "maybe", never "no". That is the
    # answer the lookup gives a user, so the check reports it as such.
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2021-26855", "microsoft", "exchange_server", EXCHANGE),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2021-26855", "microsoft:exchange_server",
                 "15.2.792.3", "15.2.792.10"),
        ])
    finally:
        conn.close()
    assert result["status"] == "ok"
    assert result["affected"] == "maybe"
    assert result["repaired"] == "maybe"
    assert result["category"] == "maybe"
    assert result["ok"] is True


# ------------------------------------------------------------ the categories


def test_right_when_the_affected_is_seen_and_the_repaired_is_gone(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "2.0"),
        ])
    finally:
        conn.close()
    assert result["affected"] == "affected"
    assert result["repaired"] == "no"
    assert result["category"] == "right"
    assert result["ok"] is True


def test_wrong_when_the_affected_version_answers_no(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "3.0", "2.0"),
        ])
    finally:
        conn.close()
    assert result["affected"] == "no"
    assert result["category"] == "wrong"
    assert result["ok"] is False


def test_wrong_when_the_repaired_version_is_still_affected(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "1.8"),
        ])
    finally:
        conn.close()
    assert result["repaired"] == "affected"
    assert result["category"] == "wrong"
    assert result["ok"] is False


def test_maybe_when_the_repaired_version_answers_maybe(tmp_path):
    # a platform row: the range holds the version but the data says platform,
    # so the repaired version is a maybe, not a clean "no"
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", ("", "", "1.0", 1, "2.0", 0, 1)),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "2.0"),
        ])
    finally:
        conn.close()
    assert result["affected"] == "maybe"
    assert result["why"] == "platform"
    assert result["category"] == "maybe"
    assert result["ok"] is True


def test_nvd_differs_is_reported_and_not_a_failure(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "1.6",
                 nvd_differs="NVD's range ends later than the advisory"),
        ])
    finally:
        conn.close()
    assert result["category"] == "NVD differs"
    assert result["ok"] is True


def test_no_note_excuses_a_false_all_clear(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        results = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "3.0", "4.0",
                 nvd_differs="a note"),
            case("CVE-2025-00001", "acme:widget", "3.0", "4.0",
                 known_limit="a note"),
        ])
    finally:
        conn.close()
    assert [r["category"] for r in results] == ["wrong", "wrong"]
    assert not any(r["ok"] for r in results)


def test_known_limit_is_a_false_alarm_with_a_reason(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        limit, plain = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "1.6",
                 known_limit="the edition is not stored"),
            case("CVE-2025-00001", "acme:widget", "1.5", "1.6"),
        ])
    finally:
        conn.close()
    assert limit["category"] == "known limit" and limit["ok"] is True
    assert plain["category"] == "wrong" and plain["ok"] is False


# ------------------------------------------------------------ the coverage


def test_unknown_product_is_reported_and_not_a_pass(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "nope:nope", "1.5", "2.0"),
        ])
    finally:
        conn.close()
    assert result["status"] == "unknown product"
    assert result["category"] == "wrong"
    assert result["ok"] is False


def test_no_rows_is_reported_and_not_a_pass(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-99999", "acme:widget", "1.5", "2.0"),
        ])
    finally:
        conn.close()
    assert result["status"] == "no rows"
    assert result["category"] == "wrong"
    assert result["ok"] is False


def test_bad_version_is_reported_and_not_a_pass(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
    ])
    try:
        (result,) = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "", "2.0"),
        ])
    finally:
        conn.close()
    assert result["status"] == "bad version"
    assert result["category"] == "wrong"
    assert result["ok"] is False


# ------------------------------------------------------------ the summary


def test_counts_failures_and_the_table(tmp_path):
    lib, conn = make_snapshot(tmp_path, [
        ("CVE-2025-00001", "acme", "widget", RANGED),
        ("CVE-2021-26855", "microsoft", "exchange_server", EXCHANGE),
    ])
    try:
        results = check_known.check(lib, conn, [
            case("CVE-2025-00001", "acme:widget", "1.5", "2.0"),
            case("CVE-2021-26855", "microsoft:exchange_server",
                 "15.2.792.3", "15.2.792.10"),
            case("CVE-2025-00002", "acme:widget", "3.0", "2.0"),
        ])
    finally:
        conn.close()
    counts = check_known.counts(results)
    assert counts["right"] == 1
    assert counts["maybe"] == 1
    assert counts["wrong"] == 1
    assert counts["NVD differs"] == 0
    assert [r["cve"] for r in check_known.failures(results)] == [
        "CVE-2025-00002"
    ]
    lines = check_known.format_results(results)
    assert len(lines) == 3
    assert any("right" in line for line in lines)
    assert any("maybe" in line for line in lines)
    assert any("wrong" in line for line in lines)


def test_load_cases_reports_the_problems(tmp_path):
    path = tmp_path / "known.json"
    path.write_text('{"cases": [{"cve": "CVE-1"}]}', encoding="utf-8")
    cases, problems = check_known.load_cases(path)
    assert len(problems) >= 3  # product, affected, repaired missing
