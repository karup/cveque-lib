"""Task 130: one product under two spellings, joined by a rule.

Three parts. The keys (`spelling.maker_key`, `spelling.product_key`) and
the grouping (`spelling.spelling_groups`) are pure functions over the
products and the joined.json content, tested here with tables and small
made-up files. The rest is the wiring: a small snapshot whose two product
names the rule joins, checked through the public lookup and the search,
after a full and after a fast refresh, and without the snapshot's table
(an old build). The export's `joined` must hold the merged groups, every
id once and every name in at most one `same` group. No network, no real
data.
"""

import gzip
import hashlib
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cveque_lib import (
    Library,
    Settings,
    environment,
    spelling,
    store,
)
from cveque_lib import refresh, sources
from .support import FakeSession, cve_payload, kev_bytes, make_gz


# ---------------------------------------------------------------- the keys

# (name a, name b) with the same two keys, and pairs that must differ.
_SAME_KEYS = [
    ("cisco:ios", "cisco:cisco_ios"),
    ("atlassian:jira_data_center", "atlassian:jira_software_data_center"),
    ("docker:docker_desktop", "docker:desktop"),
    ("trend_micro:trend_micro_antivirus", "trendmicro:antivirus"),
    # the maker's filler word split off or glued on
    ("palo_alto_networks:x", "paloaltonetworks:x"),
    ("foxitsoftware:reader", "foxit:reader"),
    ("x:sg500x-24", "x:sg500x24"),
    ("x:usg_20w-vpn_firmware", "x:usg20w-vpn"),
    ("fsf:file_manager_plugin_for_wordpress", "fsf:file_manager"),
]
_DIFFERENT_KEYS = [
    # too little stays in front of the glued word
    ("abcsoftware:x", "abc:x"),
    ("trendmicro:antivirus", "trendmicro:antivirus+"),
    ("qualcomm:snapdragon_8+_gen_1_x", "qualcomm:snapdragon_8_gen_1_x"),
    ("mongodb:c_driver", "mongodb:c#_driver"),
    ("mongodb:c#_driver", "mongodb:c++_driver"),
    ("mongodb:c_driver", "mongodb:c++_driver"),
    ("microsoft:x_1.1", "microsoft:x_11"),
]


def _key(product_id):
    vendor, _sep, product = product_id.partition(":")
    return (spelling.maker_key(vendor), spelling.product_key(vendor, product))


@pytest.mark.parametrize("a, b", _SAME_KEYS)
def test_these_names_are_one_product(a, b):
    assert _key(a) == _key(b), f"{a} and {b} must share both keys"


@pytest.mark.parametrize("a, b", _DIFFERENT_KEYS)
def test_these_names_are_not_one_product(a, b):
    assert _key(a) != _key(b), f"{a} and {b} must not share both keys"


def test_the_three_mongodb_drivers_are_three():
    keys = {_key(n) for n in (
        "mongodb:c_driver", "mongodb:c#_driver", "mongodb:c++_driver"
    )}
    assert len(keys) == 3


def test_a_japanese_name_joins_nothing():
    # the maker key loses all its letters, so it is no key
    assert spelling.maker_key("キヤノン") == ""
    assert spelling._usable(spelling.maker_key("キヤノン")) is False
    # two Japanese names that would share an empty key stay apart
    joined = {"version": 1, "apart": [], "joined": []}
    groups = spelling.spelling_groups([
        ("日本:ルーター", 5), ("日本社:ルーター", 3),
    ], joined)
    assert groups == []


# ---------------------------------------------------------------- the groups

def _joined(groups, apart=()):
    return {"version": 1, "apart": list(apart), "joined": list(groups)}


def test_a_new_group_takes_the_name_with_the_most_cves():
    # no file group: a new group, its id the name with the most CVEs
    joined = _joined([])
    groups = spelling.spelling_groups([
        ("alpha:widget", 3), ("alpha_corp:alpha_widget", 9),
    ], joined)
    assert groups == [{"id": "alpha_corp:alpha_widget", "same": ["alpha:widget"]}]


def test_a_new_group_id_tie_takes_the_first_in_the_alphabet():
    joined = _joined([])
    groups = spelling.spelling_groups([
        ("alpha_corp:alpha_widget", 5), ("alpha:widget", 5),
    ], joined)
    # equal counts: "alpha:widget" sorts before "alpha_corp:..."
    assert groups == [{"id": "alpha:widget", "same": ["alpha_corp:alpha_widget"]}]


def test_remaining_names_are_added_to_the_file_group():
    # the file already joins two names; the rule finds a third and adds it
    joined = _joined([
        {"id": "alpha:widget", "same": ["alpha_corp:alpha_widget"]},
    ])
    groups = spelling.spelling_groups([
        ("alpha:widget", 5),
        ("alpha_corp:alpha_widget", 3),
        ("alpha_project:alpha_widget", 1),
    ], joined)
    # the id stays; the added name joins the group's other names
    assert groups == [{
        "id": "alpha:widget",
        "same": ["alpha_corp:alpha_widget", "alpha_project:alpha_widget"],
    }]


def test_names_of_two_file_groups_join_nothing():
    # the file decided: a name of two `same` groups is never joined
    joined = _joined([
        {"id": "alpha:widget", "same": ["alpha_corp:alpha_widget"]},
        {"id": "alpha_project:alpha_widget", "same": ["zeta:zeta_thing"]},
    ])
    groups = spelling.spelling_groups([
        ("alpha:widget", 5),
        ("alpha_corp:alpha_widget", 3),
        ("alpha_project:alpha_widget", 7),
    ], joined)
    assert groups == []


def test_an_apart_pair_keeps_the_second_name_out():
    joined = _joined([], apart=[("alpha:widget", "alpha_corp:alpha_widget")])
    groups = spelling.spelling_groups([
        ("alpha:widget", 5),
        ("alpha_corp:alpha_widget", 3),   # the second of the pair: out
        ("alpha_project:alpha_widget", 2),
    ], joined)
    # the pair is broken up, but the other two still join
    assert groups == [{
        "id": "alpha:widget", "same": ["alpha_project:alpha_widget"],
    }]


def test_an_apart_pair_alone_joins_nothing():
    joined = _joined([], apart=[("alpha:widget", "alpha_corp:alpha_widget")])
    groups = spelling.spelling_groups([
        ("alpha:widget", 5), ("alpha_corp:alpha_widget", 3),
    ], joined)
    assert groups == []


def test_the_order_of_the_input_does_not_matter():
    products = [
        ("alpha:widget", 5),
        ("alpha_corp:alpha_widget", 3),
        ("beta:widget", 8),
        ("beta_project:beta_widget", 1),
    ]
    joined = _joined([])
    first = spelling.spelling_groups(products, joined)
    second = spelling.spelling_groups(list(reversed(products)), joined)
    third = spelling.spelling_groups(
        [products[2], products[0], products[3], products[1]], joined
    )
    assert first == second == third


def test_a_see_id_stays_out_of_a_rule_group():
    # the see id never enters a rule group, as id or as member; its
    # target may be joined
    joined = _joined([
        {"id": "gamma:widget", "see": ["gamma_corp:gamma_widget"]},
    ])
    groups = spelling.spelling_groups([
        ("gamma:widget", 9),               # the see id: stays out
        ("gamma_corp:gamma_widget", 3),    # a target: may join
        ("gamma_project:gamma_widget", 2),
    ], joined)
    ids = {g["id"] for g in groups}
    names = {n for g in groups for n in [g["id"], *g["same"]]}
    assert "gamma:widget" not in ids
    assert "gamma:widget" not in names
    # the target and the new name join, the target has the most CVEs
    assert groups == [{
        "id": "gamma_corp:gamma_widget", "same": ["gamma_project:gamma_widget"],
    }]


def test_a_see_target_may_be_joined():
    joined = _joined([
        {"id": "omega:thing", "see": ["omega_corp:omega_thing"]},
    ])
    groups = spelling.spelling_groups([
        ("omega_corp:omega_thing", 4), ("omega_project:omega_thing", 6),
    ], joined)
    assert groups == [{
        "id": "omega_project:omega_thing", "same": ["omega_corp:omega_thing"],
    }]


def test_a_single_name_makes_no_group():
    joined = _joined([])
    assert spelling.spelling_groups([("alpha:widget", 5)], joined) == []


def test_an_empty_key_joins_nothing():
    # a product key with no letters (a non-ASCII product) is no key, so
    # two names that would share the empty key stay apart
    assert spelling._usable(spelling.product_key("acme", "ルーター")) is False
    joined = _joined([])
    groups = spelling.spelling_groups([
        ("acme:ルーター", 5), ("acme:プリンタ", 3),
    ], joined)
    assert groups == []


def test_the_apart_checker_reads_its_shape():
    # joined.json `apart`: every entry a pair of two different well-formed
    # vendor:product ids; the field is optional
    def apart_problems(apart):
        problems = []
        data = {"version": 1, "joined": []}
        if apart is not None:
            data["apart"] = apart
        environment._check_joined(data, problems)
        return [p for p in problems if "apart" in p]

    assert apart_problems(None) == []       # the field may be left out
    assert apart_problems([]) == []         # an empty list is fine
    assert apart_problems([["a:b", "c:d"]]) == []
    assert apart_problems([["a:b", "a:b"]])  # the two names must differ
    assert apart_problems([["a:b"]])         # must be a pair of two
    assert apart_problems([["a:b", "c"]])    # "c" is no vendor:product
    assert apart_problems("no")              # must be a list


# ------------------------------------------------- a small twins snapshot

# Two product names the rule joins, and one CVE each. Neither name is in
# the shipped joined.json, so the rule makes a new group for them.
_TWINS = ("trend_micro:trend_micro_antivirus", "trendmicro:antivirus")


def _cve(cve_id, criteria):
    """One NVD 2.0 CVE object naming one product through its criteria."""
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": f"{cve_id[4:8]}-01-01T00:00:00Z",
        "lastModified": f"{cve_id[4:8]}-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {},
        "configurations": {"nodes": [{"operator": "OR", "cpeMatch": [
            {"criteria": criteria, "vulnerable": True}
        ]}]},
    }


def _twins_cves():
    return [
        _cve("CVE-2024-0001",
             "cpe:2.3:a:trend_micro:trend_micro_antivirus:*:*:*:*:*:*:*:*"),
        _cve("CVE-2024-0002",
             "cpe:2.3:a:trendmicro:antivirus:*:*:*:*:*:*:*:*"),
    ]


def _feeds_with(year_cves):
    """A FakeSession serving year_cves (year -> CVE objects), EPSS and KEV.
    Every year up to today is covered with an empty feed."""
    routes = {}
    covered = dict(year_cves)
    for year in range(min(covered), datetime.now(timezone.utc).year + 1):
        covered.setdefault(year, [])
    for year, cves in covered.items():
        payload = cve_payload(*cves)
        digest = hashlib.sha256(payload).hexdigest()
        routes[sources.NVD_META_URL.format(year=year)] = (
            f"sha256:{digest}\n".encode()
        )
        routes[sources.NVD_FEED_URL.format(year=year)] = make_gz(payload)
    epss_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=epss_buf, mode="wb") as handle:
        handle.write(
            b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n"
        )
        handle.write(b"CVE-2024-0001,0.5,0.5\n")
    routes[sources.EPSS_URL] = epss_buf.getvalue()
    routes[sources.KEV_URL] = kev_bytes()
    return FakeSession(routes)


def _named_cves(answer):
    """The CVE ids one lookup answer names (affected or maybe)."""
    out = set()
    for system in answer["systems"]:
        out.update(entry["cve"] for entry in system["affected"])
        out.update(entry["cve"] for entry in system["maybe"])
    return out


def _lookup(data_dir, product, version):
    lib = Library(Settings(data_dir=data_dir, auto_refresh=False))
    return lib.lookup(systems=[{
        "ref": "t", "products": [product], "version": version,
    }])


def _spelling_table(data_dir):
    """The snapshot's spelling table as {name: group id}."""
    name = (Path(data_dir) / "current.txt").read_text(encoding="utf-8").strip()
    conn = store.open_read(Path(data_dir) / name)
    try:
        return store.load_spelling(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------- the lookup

def test_a_lookup_of_either_name_gives_the_cves_of_both(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=_feeds_with({2024: _twins_cves()}))
    # the rule joined the two names into one group
    table = _spelling_table(tmp_path)
    assert table.get("trendmicro:antivirus") == table.get(
        "trend_micro:trend_micro_antivirus"
    )
    group = table["trendmicro:antivirus"]
    assert {table[n] for n in _TWINS} == {group}
    for product in _TWINS:
        for version in ("1.0", None):
            named = _named_cves(_lookup(tmp_path, product, version))
            assert named == {"CVE-2024-0001", "CVE-2024-0002"}, (
                f"{product} at {version} must give both CVEs"
            )


def test_a_search_shows_one_hit(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=_feeds_with({2024: _twins_cves()}))
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    found = lib.products(q="antivirus", limit=20)["products"]
    # the two names are one hit: the group id, `also` the other name
    assert len(found) == 1, found
    hit = found[0]
    assert hit["id"] in _TWINS
    assert sorted(hit.get("also", [])) == sorted(
        n for n in _TWINS if n != hit["id"]
    )


# ---------------------------------------------------------------- the refresh

def test_a_fast_refresh_is_the_same_as_a_full_one(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    session = _feeds_with({2024: _twins_cves()})
    refresh.refresh(tmp_path, session=session)
    db_after_full = (tmp_path / "current.txt").read_text(encoding="utf-8")
    table_full = _spelling_table(tmp_path)
    answer_full = _named_cves(_lookup(tmp_path, "trendmicro:antivirus", "1.0"))

    # the same feeds again: a fast refresh, the table rebuilt every time
    summary = refresh.refresh(tmp_path, session=_feeds_with({2024: _twins_cves()}))
    assert summary["fast"] is True
    table_fast = _spelling_table(tmp_path)
    answer_fast = _named_cves(_lookup(tmp_path, "trendmicro:antivirus", "1.0"))

    assert table_fast == table_full
    assert answer_fast == answer_full
    # a new build was made and pointed to
    assert (tmp_path / "current.txt").read_text(encoding="utf-8") != db_after_full


def test_an_old_snapshot_without_the_table_answers_as_before(tmp_path,
                                                              monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=_feeds_with({2024: _twins_cves()}))
    name = (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    db = tmp_path / name
    # drop the table: a snapshot from before the spelling feature
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("DROP TABLE spelling")
        conn.commit()
    finally:
        conn.close()
    assert store.spelling_present(store.open_read(db)) is False
    # the lookup of one name gives only its own CVE now
    named = _named_cves(_lookup(tmp_path, "trendmicro:antivirus", "1.0"))
    assert named == {"CVE-2024-0002"}
    # and the other name gives only its own
    named = _named_cves(_lookup(tmp_path, "trend_micro:trend_micro_antivirus",
                                "1.0"))
    assert named == {"CVE-2024-0001"}


# ---------------------------------------------------------------- the export

def _joined_of_export(out):
    """The `joined` list of the exported environment file."""
    index = json.loads((Path(out) / "index.json").read_text(encoding="utf-8"))
    env_name = next(
        name for name in index["files"] if name.startswith("environment.")
    )
    body = json.loads((Path(out) / env_name).read_text(encoding="utf-8"))
    return body["joined"]["joined"]


def _check_joined_invariants(joined_list):
    """Every id once; every name in at most one `same` group."""
    ids = [g["id"] for g in joined_list]
    assert len(ids) == len(set(ids)), "a group id is used twice"
    seen = set()
    for group in joined_list:
        if "same" not in group:
            continue
        for name in [group["id"], *group["same"]]:
            assert name not in seen, f"{name} stands in two same groups"
            seen.add(name)


def test_the_export_joined_holds_the_merged_groups(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "FULL_BUILD_START_YEAR", 2024)
    refresh.refresh(tmp_path, session=_feeds_with({2024: _twins_cves()}))
    out = tmp_path / "out"
    lib = Library(Settings(data_dir=tmp_path, auto_refresh=False))
    lib.export(out)
    joined_list = _joined_of_export(out)
    # the invariants the page holds: every id once, every name one group
    _check_joined_invariants(joined_list)
    # the rule's new group is in the export, both names together
    group = next(
        (g for g in joined_list
         if "trendmicro:antivirus" in [g["id"], *g.get("same", [])]),
        None,
    )
    assert group is not None, "the joined twins are not in the export"
    assert sorted([group["id"], *group["same"]]) == sorted(_TWINS)
    # its cves counts the two CVEs once
    assert group["cves"] == 2


def test_a_snapshot_older_than_the_file_puts_no_name_in_two_groups():
    # the table was made before the file learned a:one = b:one and that
    # c:near is a `see` id
    data = {"joined": {"version": 1, "joined": [
        {"id": "a:one", "same": ["b:one"]},
        {"id": "c:near", "see": ["a:one"]},
    ]}}
    table = {
        "a:one": "a:one", "a:two": "a:one",
        "b:one": "b:big", "b:big": "b:big",
        "c:near": "c:x", "c:x": "c:x",
        "d:p": "b:one", "e:p": "c:near",
    }
    merged = environment.merged_groups(data, table)
    _check_joined_invariants(merged)
    by_id = {group["id"]: group for group in merged}
    assert by_id["a:one"]["same"] == ["b:one", "a:two", "d:p"]
    assert by_id["c:near"] == {"id": "c:near", "see": ["a:one"]}
    maps = environment.joined_maps(data, table)
    assert maps["same_of"]["b:one"] == "a:one"
    assert maps["same_of"]["d:p"] == "a:one"
    assert "c:near" not in maps["same_of"]
