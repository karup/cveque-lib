"""check-products on a small made-up snapshot.

The rules of the command - which snapshot names are similar to a covered
cpe, when a name is worth a look, when ``cpe_not``, another product or the
file-wide ``not_offered`` has already decided it, the number of different
CVEs a product covers, and the two lists (CISA's known exploited names and
the 60 with the most CVEs published, in the last two years) - are pinned
here on a hand-built snapshot of a few products, so the logic is tested
without the real snapshot and without the network.
"""

import sqlite3

import pytest

from cveque_lib import check_products


# ------------------------------------------------------------ the snapshot


def make_snapshot(rows, cves=None, affects=None, built_at=None):
    """An in-memory snapshot the way ``store`` reads it.

    ``rows`` are ``(id, vendor, product, cves)``; the id is the cpe name.
    ``cves`` are ``(id, published, kev_added)``; ``affects`` are
    ``(cpe id, cve)``. ``built_at`` fills the meta table so the two lists
    have a date to count two years back from."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE products ("
        "num INTEGER PRIMARY KEY, id TEXT UNIQUE,"
        "vendor TEXT NOT NULL, product TEXT NOT NULL,"
        "vkey TEXT NOT NULL, pkey TEXT NOT NULL,"
        "cves INTEGER, nrows INTEGER)"
    )
    nums = {}
    for number, (pid, vendor, product, cves_count) in enumerate(rows):
        conn.execute(
            "INSERT INTO products (num, id, vendor, product, vkey,"
            " pkey, cves, nrows) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (number, pid, vendor, product, vendor, product, cves_count,
             cves_count),
        )
        nums[pid] = number
    if cves is not None:
        conn.execute(
            "CREATE TABLE cves (id TEXT PRIMARY KEY, published TEXT,"
            " kev_added TEXT)"
        )
        for cid, published, kev in cves:
            conn.execute(
                "INSERT INTO cves (id, published, kev_added) VALUES (?,?,?)",
                (cid, published, kev),
            )
    if affects is not None:
        conn.execute("CREATE TABLE affects (product INTEGER, cve TEXT)")
        for pid, cid in affects:
            conn.execute(
                "INSERT INTO affects (product, cve) VALUES (?,?)",
                (nums[pid], cid),
            )
    if built_at is not None:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('built_at', ?)",
            (built_at,),
        )
    conn.commit()
    return conn


def product(pid, name, cpe, cpe_not=None, order=None):
    """One product of the environment data."""
    out = {"id": pid, "name": name, "cpe": list(cpe)}
    if cpe_not:
        out["cpe_not"] = list(cpe_not)
    if order is not None:
        out["order"] = order
    return out


def data_of(*products, not_offered=None):
    out = {"products": list(products)}
    if not_offered is not None:
        out["not_offered"] = list(not_offered)
    return out


# ------------------------------------------------------------ similar()


@pytest.mark.parametrize("args, want", [
    # the same product part, any vendor
    (("adobe", "magento", "magento", "magento"), True),
    # the same vendor, a prefix of at least four characters
    (("microsoft", "office_2021", "microsoft", "office"), True),
    # the same vendor, the same first two words (the Windows line)
    (("microsoft", "windows_11_24h2", "microsoft", "windows_11_23h2"), True),
    # the same vendor, at least two shared words
    (("microsoft", "internet_information_server",
      "microsoft", "internet_information_services"), True),
    # the same vendor but only one shared word and no prefix
    (("microsoft", "internet_explorer",
      "microsoft", "internet_information_server"), False),
    # the same vendor, a different line: the first two words differ and
    # only "windows" is shared
    (("microsoft", "windows_server_2008",
      "microsoft", "windows_11_23h2"), False),
    # a different vendor and a longer product part
    (("react-native-community", "react_native_sms_user_consent",
      "facebook", "react"), False),
    # exactly the same name
    (("acme", "widget", "acme", "widget"), True),
    # a punctuation variant: letters and digits only, so "joomla!" and
    # "joomla" are the same name (HIGH 2)
    (("joomla", "joomla!", "joomla", "joomla"), True),
    (("joomla", "joomla!", "joomla", "joomla!"), True),
    # a hyphen variant of the same name
    (("acme", "widget-pro", "acme", "widgetpro"), True),
])
def test_similar(args, want):
    assert check_products.similar(*args) is want


# ------------------------------------------------------------ check()


def test_a_similar_name_above_the_threshold_is_a_problem():
    """A product covers one cpe; a similar name with more than a tenth of
    its CVEs and no other product covering it is a problem."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_pro", "acme", "widget_pro", 60),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    assert rows[0]["covered_total"] == 100
    assert rows[0]["missing"] == [("acme:widget_pro", 60)]
    assert len(problems) == 1
    assert "acme:widget_pro" in problems[0]


def test_a_name_below_the_threshold_is_not_flagged():
    """A similar name that holds less than a tenth of the covered CVEs is
    not worth a look."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_lite", "acme", "widget_lite", 3),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    assert rows[0]["missing"] == []
    assert problems == []


def test_cpe_not_decides_a_name():
    """A name in ``cpe_not`` is decided on purpose, so it is not a
    problem; the reason is kept in the row."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_pro", "acme", "widget_pro", 60),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"],
                cpe_not=[{"cpe": "acme:widget_pro", "reason": "old line"}]),
    ))
    assert rows[0]["missing"] == []
    assert problems == []
    assert rows[0]["omitted"] == [("acme:widget_pro", "old line")]


def test_cpe_not_is_decided_for_every_product():
    """``cpe_not`` is global: one product omitting a name decides it for
    every product, so a second product covering the same cpe does not
    flag it again."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_pro", "acme", "widget_pro", 60),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"],
                cpe_not=[{"cpe": "acme:widget_pro", "reason": "old"}]),
        product("p", "Widget Pro", ["acme:widget"]),
    ))
    assert rows[1]["missing"] == []
    assert problems == []


def test_another_product_covering_decides_a_name():
    """A name some other product covers is never a problem for this one,
    even though it is similar and above the threshold."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_pro", "acme", "widget_pro", 60),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
        product("p", "Widget Pro", ["acme:widget_pro"]),
    ))
    assert rows[0]["missing"] == []
    assert problems == []


def test_a_cpe_the_snapshot_does_not_know_is_a_problem():
    """A covered cpe missing from the snapshot is listed as absent and is
    a problem to fix."""
    conn = make_snapshot([("acme:widget", "acme", "widget", 100)])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget", "acme:ghost"]),
    ))
    assert rows[0]["absent"] == ["acme:ghost"]
    assert any("acme:ghost" in line for line in problems)


def test_no_cpe_and_low_coverage_are_noted():
    """A product with no cpe is not looked up; a product that covers under
    LOW_COVERAGE CVEs is a note, never a failure."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:small", "acme", "small", 4),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("none", "Nothing", []),
        product("low", "Small", ["acme:small"]),
    ))
    by_id = {row["id"]: row for row in rows}
    assert by_id["none"]["no_cpe"] is True
    assert by_id["none"]["missing"] == []
    assert by_id["low"]["low"] is True
    assert by_id["low"]["covered_total"] == 4
    assert problems == []


def test_format_table_names_every_product():
    """The table gives one block per product, with its covered names."""
    conn = make_snapshot([
        ("acme:widget", "acme", "widget", 100),
        ("acme:widget_pro", "acme", "widget_pro", 60),
    ])
    rows, _problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"],
                cpe_not=[{"cpe": "acme:widget_pro", "reason": "old"}]),
        product("none", "Nothing", []),
    ))
    lines = check_products.format_table(rows)
    text = "\n".join(lines)
    assert "w (Widget): covers 100 different (acme:widget = 100)" in text
    assert "omitted on purpose: acme:widget_pro (old)" in text
    assert "none (Nothing): no cpe, not looked up" in text


# ------------------------------------------------------------ distinct CVEs


def test_covered_total_counts_different_cves_not_the_sum():
    """LOW 5: a product covers two cpes; a CVE under both is counted once,
    so the total is the number of different CVEs, not the sum of the
    names."""
    conn = make_snapshot(
        [("acme:widget", "acme", "widget", 100),
         ("acme:widget_pro", "acme", "widget_pro", 100)],
        cves=[("CVE-1", "2026-01-01", None), ("CVE-2", "2026-01-01", None)],
        affects=[("acme:widget", "CVE-1"), ("acme:widget", "CVE-2"),
                 ("acme:widget_pro", "CVE-1")],
    )
    rows, _problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget", "acme:widget_pro"]),
    ))
    # the names add up to 200, but only CVE-1 and CVE-2 are behind them
    assert rows[0]["covered_total"] == 2


def test_the_tenth_is_compared_with_the_different_count():
    """LOW 5: the tenth is a tenth of the different CVEs, so a similar
    name above it is flagged even though it is under a tenth of the sum."""
    conn = make_snapshot(
        [("acme:widget", "acme", "widget", 100),
         ("acme:widget_pro", "acme", "widget_pro", 100),
         ("acme:widget_lite", "acme", "widget_lite", 30)],
        cves=[(f"CVE-{i}", "2026-01-01", None) for i in range(1, 21)],
        affects=[("acme:widget", f"CVE-{i}") for i in range(1, 21)]
        + [("acme:widget_pro", f"CVE-{i}") for i in range(1, 21)]
        + [("acme:widget_lite", "CVE-1")],
    )
    rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget", "acme:widget_pro"]),
    ))
    # 20 different CVEs, a tenth is 2; widget_lite holds 1 under the
    # distinct count but the snapshot gives it 30, above the tenth
    assert rows[0]["covered_total"] == 20
    assert ("acme:widget_lite", 30) in rows[0]["missing"]
    assert any("acme:widget_lite" in line for line in problems)


# ------------------------------------------------------------ the index fix


def test_a_punctuation_variant_of_a_covered_name_is_found():
    """HIGH 2: "joomla!" was never compared with "joomla" because no whole
    word they share; the same-vendor index meets them, letters and digits
    only."""
    conn = make_snapshot([
        ("joomla:joomla", "joomla", "joomla", 81),
        ("joomla:joomla!", "joomla", "joomla!", 340),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("j", "Joomla", ["joomla:joomla"]),
    ))
    # joomla:joomla! is similar, above the tenth, and not decided
    assert ("joomla:joomla!", 340) in rows[0]["missing"]
    assert any("joomla:joomla!" in line for line in problems)


def test_not_offered_decides_a_punctuation_variant():
    """The file-wide not_offered list decides the variant, so it is not a
    problem."""
    conn = make_snapshot([
        ("joomla:joomla", "joomla", "joomla", 81),
        ("joomla:joomla!", "joomla", "joomla!", 340),
    ])
    rows, problems, _lists = check_products.check(conn, data_of(
        product("j", "Joomla", ["joomla:joomla"]),
        not_offered=[{"name": "joomla:joomla!", "reason": "an old name"}],
    ))
    assert rows[0]["missing"] == []
    assert problems == []


# ------------------------------------------------------------ the two lists


def test_the_kev_list_and_the_top_list_are_part_of_clean():
    """HIGH 2: a name in CISA's list or in the 60 with the most CVEs, that
    no product covers and not_offered does not decide, is a problem."""
    conn = make_snapshot(
        [("acme:widget", "acme", "widget", 100)],
        cves=[("CVE-1", "2026-06-01", "2026-06-02"),   # KEV, recent
              ("CVE-2", "2026-07-01", None),            # published only
              ("CVE-3", "2020-01-01", None)],           # too old for both
        affects=[("acme:widget", "CVE-1"), ("acme:widget", "CVE-2"),
                 ("acme:widget", "CVE-3")],
        built_at="2026-12-22T00:00:00Z",
    )
    rows, problems, lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    # the KEV name and a top name are both covered by the product
    kev = {entry["name"]: entry for entry in lists["kev"]}
    top = {entry["name"]: entry for entry in lists["top"]}
    assert "acme:widget" in kev and kev["acme:widget"]["decided"] == "covered"
    assert "acme:widget" in top
    # CVE-3 (2020) is outside the two years, so its name is not in the KEV
    # or top list beyond what the window holds; nothing is undecided
    assert all(entry["decided"] is not None
               for entry in lists["kev"] + lists["top"])
    assert problems == []


def test_an_undecided_list_name_is_a_problem_and_not_offered_decides_it():
    """A KEV or top name no product covers is a problem until not_offered
    decides it; a vendor-wide prefix decides a whole vendor."""
    rows_base = [("acme:widget", "acme", "widget", 100),
                 ("globex:firmware", "globex", "firmware", 50)]
    cves = [("CVE-1", "2026-06-01", "2026-06-02"),   # acme, KEV
            ("CVE-2", "2026-06-01", "2026-06-02")]   # globex, KEV
    affects = [("acme:widget", "CVE-1"), ("globex:firmware", "CVE-2")]

    conn = make_snapshot(rows_base, cves=cves, affects=affects,
                         built_at="2026-12-22T00:00:00Z")
    _rows, problems, _lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    assert any("globex:firmware" in line for line in problems)

    conn = make_snapshot(rows_base, cves=cves, affects=affects,
                         built_at="2026-12-22T00:00:00Z")
    _rows, problems, lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
        not_offered=[{"name": "globex:", "reason": "chip firmware"}],
    ))
    assert problems == []
    globex = [e for e in lists["kev"] if e["name"] == "globex:firmware"]
    assert globex and globex[0]["decided"] == "chip firmware"


def test_no_date_means_no_lists():
    """A snapshot with no build date gives no two lists, so nothing in
    them can be a problem."""
    conn = make_snapshot([("acme:widget", "acme", "widget", 100)])
    _rows, problems, lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    assert lists["kev"] == [] and lists["top"] == []
    assert problems == []


def test_format_lists_reports_the_two_lists():
    conn = make_snapshot(
        [("acme:widget", "acme", "widget", 100)],
        cves=[("CVE-1", "2026-06-01", "2026-06-02")],
        affects=[("acme:widget", "CVE-1")],
        built_at="2026-12-22T00:00:00Z",
    )
    _rows, _problems, lists = check_products.check(conn, data_of(
        product("w", "Widget", ["acme:widget"]),
    ))
    text = "\n".join(check_products.format_lists(lists))
    assert "since 2024-12-22" in text
    assert "0 undecided" in text