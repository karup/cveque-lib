"""Tests for the environment data, its checker, the command and the endpoint.

The shipped files are the baseline: every test breaks one thing and checks
that the checker names it. No network, no snapshot needed for the data.
"""

import copy
import json

import pytest
from fastapi.testclient import TestClient

from cve_prioritizer_serve import app as api
from cve_prioritizer_lib import environment
from .test_api import make_settings


@pytest.fixture
def valid():
    """The shipped data, known to be fine."""
    data, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    assert environment.check(data) == []
    return data


def check_one(data):
    return environment.check(data)


def row_for(data, exposed, kev, automatable, impact):
    for row in data["decision"]["rows"]:
        if (row["exposed"], row["kev"], row["automatable"], row["impact"]) == (
            exposed, kev, automatable, impact
        ):
            return row
    raise AssertionError("no such row")


def entity(data, entity_id):
    for item in data["entities"]:
        if item["id"] == entity_id:
            return item
    raise AssertionError("no such entity")


def product(data, product_id):
    for item in data["products"]:
        if item["id"] == product_id:
            return item
    raise AssertionError("no such product")


def parser(data, parser_id):
    for item in data["parsers"]:
        if item["id"] == parser_id:
            return item
    raise AssertionError("no such parser")


# ------------------------------------------------------------- the table

def test_the_shipped_table_is_the_sixteen_rows(valid):
    rows = valid["decision"]["rows"]
    assert len(rows) == 16
    seen = set()
    for row in rows:
        key = (row["exposed"], row["kev"], row["automatable"], row["impact"])
        assert key not in seen
        seen.add(key)
        assert row["impact"] in ("total", "partial")
        assert row["days"] is None or (
            isinstance(row["days"], int) and row["days"] > 0
        )
        assert isinstance(row["triage"], bool)
    assert len(seen) == 16


def test_table_needs_name_source_and_licence(valid):
    broken = copy.deepcopy(valid)
    broken["decision"]["name"] = ""
    assert any("name" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["decision"]["source"] = 5
    assert any("source" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    del broken["decision"]["licence"]
    assert any("licence" in p for p in check_one(broken))


def test_table_rows_must_be_a_list(valid):
    broken = copy.deepcopy(valid)
    broken["decision"]["rows"] = "no"
    assert any("rows must be a list" in p for p in check_one(broken))


def test_table_flags_must_be_boolean(valid):
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["exposed"] = "yes"
    assert any("exposed must be true or false" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["triage"] = 1
    assert any("triage must be true or false" in p for p in check_one(broken))


def test_table_impact_must_be_total_or_partial(valid):
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["impact"] = "full"
    assert any("impact must be total or partial" in p for p in check_one(broken))


def test_table_days_must_be_null_or_a_positive_integer(valid):
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["days"] = 0
    assert any("days must be null or a positive integer" in p
               for p in check_one(broken))
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["days"] = "3"
    assert any("days must be null or a positive integer" in p
               for p in check_one(broken))


def test_table_combination_used_twice(valid):
    broken = copy.deepcopy(valid)
    # make two rows the same combination
    row_for(broken, True, True, True, "partial")["impact"] = "total"
    # now (True,True,True) has two total rows; one combination is missing too
    problems = check_one(broken)
    assert any("used twice" in p for p in problems)


def test_table_missing_combination_and_count(valid):
    broken = copy.deepcopy(valid)
    broken["decision"]["rows"] = broken["decision"]["rows"][:15]
    problems = check_one(broken)
    assert any("is missing" in p for p in problems)
    assert any("expected 16 rows" in p for p in problems)


def test_table_more_facts_never_give_more_days(valid):
    # each break sets the stronger row to more days than its opposite
    # exposed: (True,True,True,partial)=3 over (False,True,True,partial)=14
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "partial")["days"] = 15
    assert any("more exposed gives more days" in p for p in check_one(broken))
    # kev: (True,True,True,partial)=3 over (True,False,True,partial)=14
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "partial")["days"] = 15
    assert any("more kev gives more days" in p for p in check_one(broken))
    # automatable: (True,True,True,partial)=3 over (True,True,False,partial)=14
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "partial")["days"] = 15
    assert any("more automatable gives more days" in p for p in check_one(broken))
    # impact: (True,True,True,total)=3 over (True,True,True,partial)=3
    broken = copy.deepcopy(valid)
    row_for(broken, True, True, True, "total")["days"] = 4
    assert any("more impact gives more days" in p for p in check_one(broken))


# ------------------------------------------------------------- entities

def test_entity_id_format(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["id"] = "Firewall!"
    assert any("id must be lower case letters, digits and _" in p
               for p in check_one(broken))


def test_entity_id_used_twice(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "waf")["id"] = "firewall"
    assert any("id is used twice" in p for p in check_one(broken))


def test_entity_name_bounds(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["name"] = "x" * 25
    assert any("name is missing or longer than 24" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    del entity(broken, "firewall")["name"]
    assert any("name is missing or longer than 24" in p for p in check_one(broken))


def test_entity_unknown_trait(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["traits"] = ["in_front", "flying"]
    assert any("unknown trait flying" in p for p in check_one(broken))


def test_entity_goes_with_must_exist(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["goes_with"] = ["nowhere"]
    assert any("goes_with names nowhere, which does not exist" in p
               for p in check_one(broken))


def test_entity_unknown_field(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["colour"] = "red"
    assert any("unknown field colour" in p for p in check_one(broken))


def test_entity_group_and_value(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["group"] = "magic"
    assert any("unknown group" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["value"] = "enormous"
    assert any("value must be" in p for p in check_one(broken))


def test_entity_icon(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["icon"] = "not a path!"
    assert any("icon must be one SVG path" in p for p in check_one(broken))
    # linux is the one entity without the icon rule
    broken = copy.deepcopy(valid)
    entity(broken, "linux")["icon"] = "not a path!"
    assert not any("icon" in p for p in check_one(broken))


def test_entity_alias_belongs_to_one(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "waf")["aliases"] = ["packet-filter"]  # firewall's alias
    assert any("alias packet-filter already belongs to firewall" in p
               for p in check_one(broken))


def test_entity_product_must_exist_with_this_role(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["products"] = ["nginx"]  # nginx is webserver's
    assert any("product nginx is missing or has another role" in p
               for p in check_one(broken))


def test_stops_unknown_field(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["stops"]["account_needed"] = "none"
    assert any("unknown field stops.account_needed" in p
               for p in check_one(broken))


def test_stops_why_bounds_and_full_stop(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["stops"]["why"] = "x" * 71
    assert any("stops.why" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["stops"]["why"] = "ends with a stop."
    assert any("stops.why" in p for p in check_one(broken))


def test_stops_needs_does(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "vpn")["does"] = "x" * 141
    assert any("does: one or two short sentences" in p for p in check_one(broken))


def test_stops_weakness_must_be_a_known_group(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "waf")["stops"]["weakness"] = "no-such-group"
    assert any("unknown weakness group no-such-group" in p
               for p in check_one(broken))


def test_stops_needs_in_front(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["traits"] = ["passes_traffic"]
    assert any("needs the trait in_front" in p for p in check_one(broken))


def test_stops_examples_count(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["examples"] = [
        {"flaw": {"cwe": 89}, "on": "database", "held": True}
    ]
    assert any("needs at least two examples, one of them held" in p
               for p in check_one(broken))
    # a stops with more than one key needs an example that is not held
    broken = copy.deepcopy(valid)
    entity(broken, "waf")["examples"] = [
        {"flaw": {"cwe": 89}, "on": "webapp", "held": True},
        {"flaw": {"cwe": 89}, "on": "webserver", "held": True},
    ]
    assert any("needs an example that is not held" in p for p in check_one(broken))


def test_example_on_a_system_that_does_not_exist(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["examples"][0]["on"] = "ghost"
    assert any("example on ghost, which does not exist" in p
               for p in check_one(broken))


def test_example_must_match_the_stops_rules(valid):
    # the firewall lets only non-web targets through: a web target is not held
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["examples"][1]["held"] = True  # webapp, not held
    assert any("should be" in p and "example" in p for p in check_one(broken))


def test_example_of_a_sign_in_is_held_for_every_flaw(valid):
    # the shipped sign-in stops everything, so both its examples are held
    signin = entity(valid, "signin")
    assert all(example["held"] for example in signin["examples"])
    broken = copy.deepcopy(valid)
    entity(broken, "signin")["examples"][1]["held"] = False
    assert any("should be held" in p for p in check_one(broken))


# ------------------------------------------------------------- products

def test_product_unknown_field(valid):
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["colour"] = "green"
    assert any("unknown field colour" in p for p in check_one(broken))


def test_product_unknown_role(valid):
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["role"] = "ghost"
    assert any("unknown role" in p for p in check_one(broken))


def test_product_must_be_listed_under_its_role(valid):
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["role"] = "webserver"
    entity(broken, "webserver")["products"] = ["apache"]  # drop nginx
    assert any("not listed under products of webserver" in p
               for p in check_one(broken))


def test_product_image_and_cpe_format(valid):
    broken = copy.deepcopy(valid)
    product(broken, "apache")["image"] = ["HTTPD"]
    assert any("must be a lower case image name" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["cpe"] = ["f5 nginx"]
    assert any("must be vendor:product" in p for p in check_one(broken))


# ------------------------------------------------------------- parsers

def test_parser_unknown_field(valid):
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["colour"] = "red"
    assert any("unknown field colour" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["systems"]["colour"] = "red"
    assert any("unknown field systems.colour" in p for p in check_one(broken))


def test_parser_format(valid):
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["format"] = "toml"
    assert any("format must be json or yaml" in p for p in check_one(broken))


def test_parser_paths_must_be_plain(valid):
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["systems"]["each"] = "components.*; rm"
    assert any("is not a plain path" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["title"] = "a title with spaces"
    assert any("title is not a plain path" in p for p in check_one(broken))


def test_parser_detect_must_be_plain_paths(valid):
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["detect"] = ["ok", "not ok!"]
    assert any("detect must be a list of plain paths" in p
               for p in check_one(broken))


def test_parser_condition_path(valid):
    broken = copy.deepcopy(valid)
    parser(broken, "otm")["systems"]["skip"][0]["path"] = "bad path!"
    assert any("condition path is not a plain path" in p for p in check_one(broken))


def test_shipped_parsers_are_fine(valid):
    # the four shipped parsers pass, and their ids are the known ones
    assert sorted(p["id"] for p in valid["parsers"]) == [
        "cyclonedx", "otm", "threagile", "threat_dragon",
    ]
    assert all(p["format"] in ("json", "yaml") for p in valid["parsers"])


# ------------------------------------------------- places, does, layouts

def test_places_does_layouts_of_the_shipped_data_are_fine(valid):
    assert valid["places"]["kinds"] and valid["places"]["jobs"]
    assert valid["does"]
    assert [item["id"] for item in valid["layouts"]] == [
        "saas", "app", "office", "way",
    ]
    assert not any("places" in p or "does" in p or "layout" in p
                   for p in check_one(valid))


def test_places_pattern_must_compile(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["kinds"][0]["patterns"] = ["(unclosed"]
    assert any("a pattern does not compile" in p for p in check_one(broken))


def test_places_id_format(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["kinds"][0]["id"] = "Bad ID!"
    assert any("id must be lower case letters, digits, _ or -" in p
               for p in check_one(broken))


def test_places_kind_id_used_twice(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["kinds"].append(
        copy.deepcopy(broken["places"]["kinds"][0])
    )
    assert any("is used twice" in p for p in check_one(broken))


def test_places_role_must_name_a_kind(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["roles"]["webserver"] = "not-a-kind"
    assert any("maps to unknown kind" in p for p in check_one(broken))


def test_places_kind_and_job_may_not_share_an_id(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["jobs"][0]["id"] = broken["places"]["kinds"][0]["id"]
    assert any("both a kind and a job" in p for p in check_one(broken))


def test_places_unknown_field(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["colour"] = "red"
    assert any("unknown field colour" in p for p in check_one(broken))


def test_does_keys_are_cwe_numbers(valid):
    broken = copy.deepcopy(valid)
    broken["does"]["not-a-number"] = "something"
    assert any("must be a CWE number" in p for p in check_one(broken))


def test_does_words_are_short(valid):
    broken = copy.deepcopy(valid)
    broken["does"]["9999"] = "x" * 201
    assert any("must be a short text" in p for p in check_one(broken))


def test_layout_by_must_be_kind_or_way(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["by"] = "colour"
    assert any("by must be kind or way" in p for p in check_one(broken))


def test_layout_accepts_must_be_known(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["rows"][0][0]["accepts"] = ["not-a-kind"]
    assert any("is not a known kind" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    way_layout = next(
        item for item in broken["layouts"] if item["by"] == "way"
    )
    way_layout["rows"][0][0]["accepts"] = ["not-a-way"]
    assert any("is not a known way" in p for p in check_one(broken))


def test_layout_value_belongs_to_one_place(valid):
    broken = copy.deepcopy(valid)
    layout = broken["layouts"][0]
    value = layout["rows"][0][0]["accepts"][0]
    layout["rows"] = [
        [{"name": "a", "accepts": [value], "size": 1}],
        [{"name": "b", "accepts": [value], "size": 1}],
    ]
    assert any("belongs to another place in this layout" in p
               for p in check_one(broken))


def test_layout_size_must_be_1_to_3(valid):
    for bad in (0, 4, "2", True):
        broken = copy.deepcopy(valid)
        broken["layouts"][0]["rows"][0][0]["size"] = bad
        assert any("size must be 1, 2 or 3" in p for p in check_one(broken))


def test_layout_unknown_field(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["colour"] = "red"
    assert any("unknown field colour" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["rows"][0][0]["extra"] = 1
    assert any("unknown field extra" in p for p in check_one(broken))


def test_layout_id_used_twice(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"].append(copy.deepcopy(broken["layouts"][0]))
    assert any("is used twice" in p for p in check_one(broken))


def test_missing_places_does_layouts_files(tmp_path):
    # the reader names every file it cannot read; the checker skips what
    # is not there
    data, problems = environment.read_files(tmp_path)
    for name in ("places.json", "does.json", "layouts.json"):
        assert any(f"{name}: cannot be read" in p for p in problems)
    assert data["places"] is None
    assert data["does"] is None
    assert data["layouts"] is None
    # check() on data without them does not raise and adds nothing about
    # places, does or layouts
    assert not any("places" in p or "does" in p or "layout" in p
                   for p in environment.check(data))


# ------------------------------------------------------------- odd input

def test_check_never_raises_for_odd_input():
    for odd in (
        {},
        {"decision": None, "weakness_groups": None, "entities": None,
         "products": None, "parsers": None},
        {"decision": [], "entities": [None, 5], "products": "x",
         "parsers": [None]},
        {"decision": {"rows": [None, "x"]}, "entities": [{"id": 5}],
         "products": [{"role": None}]},
        {"places": "x", "does": [], "layouts": "y"},
        {"places": {"kinds": [{"id": 5}], "roles": "x", "names": "y"},
         "does": {"5": 6}, "layouts": [{"rows": "x"}]},
    ):
        problems = environment.check(odd)  # must not raise
        assert isinstance(problems, list)


# ------------------------------------------------------------- loader and command

def test_load_environment_is_cached_and_fine():
    environment._cache = None
    try:
        first = environment.load_environment()
        assert environment.load_environment() is first
        assert first["decision"]["name"] == "CISA BOD 26-04, table 1"
    finally:
        environment._cache = None


def test_load_environment_stops_on_a_broken_file(tmp_path, monkeypatch):
    (tmp_path / "decision.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "entities.json").write_text("{}", encoding="utf-8")
    (tmp_path / "parsers").mkdir()
    monkeypatch.setattr(environment, "shipped_dir", lambda: tmp_path)
    environment._cache = None
    try:
        with pytest.raises(environment.EnvironmentDataError) as excinfo:
            environment.load_environment()
        assert "decision.json" in str(excinfo.value)
    finally:
        environment._cache = None


def test_check_environment_command_fine(capsys):
    from cve_prioritizer_lib.__main__ import main
    code = main(["check-environment"])
    assert code == 0
    out = capsys.readouterr().out
    assert "39 entities, 51 products, 16 table rows and 4 parsers are fine" in out


def test_check_environment_command_broken(tmp_path, capsys):
    from cve_prioritizer_lib.__main__ import main
    (tmp_path / "decision.json").write_text(
        json.dumps({"name": "x", "source": "y", "licence": "z", "rows": []}),
        encoding="utf-8",
    )
    (tmp_path / "entities.json").write_text("{}", encoding="utf-8")
    (tmp_path / "parsers").mkdir()
    code = main(["check-environment", str(tmp_path)])
    assert code == 1
    out = capsys.readouterr().out
    assert "to fix" in out


# ------------------------------------------------------------- the endpoint

def test_environment_endpoint_shape_and_cache_headers():
    environment._cache = None
    try:
        app = api.create_app(make_settings(_empty_dir()))
        with TestClient(app) as client:
            response = client.get("/api/v1/environment")
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-cache"
            etag = response.headers["etag"]
            assert etag.startswith('"') and etag.endswith('"')
            body = response.json()
            assert set(body) == {
                "decision", "weakness_groups", "entities", "products",
                "parsers", "layouts",
            }
            assert len(body["decision"]["rows"]) == 16
            # the layouts of the first page, as data (task 25)
            assert [item["id"] for item in body["layouts"]] == [
                "saas", "app", "office", "way",
            ]
            for item in body["layouts"]:
                assert item["by"] in ("kind", "way")
                assert item["rows"] and item["top"]
            # the ETag comes from the content: the same body gives 304
            again = client.get(
                "/api/v1/environment", headers={"If-None-Match": etag}
            )
            assert again.status_code == 304
            assert again.text == ""
            # a different ETag is answered with the body
            other = client.get(
                "/api/v1/environment", headers={"If-None-Match": '"other"'}
            )
            assert other.status_code == 200
            assert other.json() == body
    finally:
        environment._cache = None


def _empty_dir():
    import tempfile
    from pathlib import Path
    return Path(tempfile.mkdtemp())


def test_environment_endpoint_works_without_a_snapshot():
    # an empty data dir: no snapshot, but the environment is still served
    app = api.create_app(make_settings(_empty_dir()))
    with TestClient(app) as client:
        response = client.get("/api/v1/environment")
        assert response.status_code == 200
        assert response.json()["decision"]["name"] == "CISA BOD 26-04, table 1"


def test_every_fact_is_checked_for_more_days():
    """Each of the four facts, one at a time: the stronger answer must not
    allow more days than the weaker one."""
    import copy

    data, _ = environment.read_files(environment.shipped_dir())
    strongest = {"exposed": True, "kev": True, "automatable": True, "impact": "total"}
    for fact, weak in (("exposed", False), ("kev", False),
                       ("automatable", False), ("impact", "partial")):
        broken = copy.deepcopy(data)
        for row in broken["decision"]["rows"]:
            answers = {key: row[key] for key in strongest}
            if answers == strongest:
                row["days"] = 90
            elif answers != dict(strongest, **{fact: weak}):
                row["days"] = None
        problems = environment.check(broken)
        assert any(f"more {fact} gives more days" in line for line in problems), fact


def test_check_survives_any_value_anywhere():
    """Every value of the shipped data replaced, one at a time, by something
    of the wrong type: problems or none, but never an exception."""
    import copy

    data, _ = environment.read_files(environment.shipped_dir())
    small = {
        "decision": data["decision"],
        "weakness_groups": data["weakness_groups"],
        "entities": data["entities"][:4],
        "products": data["products"][:3],
        "parsers": data["parsers"][:1],
    }

    def paths(node, prefix=()):
        items = (node.items() if isinstance(node, dict)
                 else enumerate(node) if isinstance(node, list) else ())
        for key, value in items:
            yield prefix + (key,)
            yield from paths(value, prefix + (key,))

    for path in list(paths(small)):
        for odd in ([], {}, [[]], None, 7):
            changed = copy.deepcopy(small)
            node = changed
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = odd
            environment.check(changed)
