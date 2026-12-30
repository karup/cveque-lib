"""Tests for the environment data, its checker, the command and the endpoint.

The shipped files are the baseline: every test breaks one thing and checks
that the checker names it. No network, no snapshot needed for the data.
"""

import copy
import json

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_lib import environment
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


def test_entity_no_icon_is_a_field_any_entity_can_have(valid):
    # The exemption from the icon rule is a data field, not the
    # id "linux": any entity may carry it, and the shipped linux does.
    assert entity(valid, "linux").get("no_icon") is True
    broken = copy.deepcopy(valid)
    item = entity(broken, "firewall")
    del item["icon"]
    item["no_icon"] = True
    assert check_one(broken) == []
    # the field must be a boolean
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["no_icon"] = "yes"
    assert any("no_icon must be true or false" in p for p in check_one(broken))


def test_served_body_drops_the_field(valid):
    # The field is for the checker; the served body (and with it the ETag
    # and the exported environment file) stays what it was before the
    # field existed.
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["no_icon"] = True
    assert environment.served(broken) == environment.served(valid)
    firewall = [
        item for item in environment.served(broken)["entities"]
        if item["id"] == "firewall"
    ][0]
    assert "no_icon" not in firewall


def test_entity_alias_belongs_to_one(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "waf")["aliases"] = ["packet-filter"]  # firewall's alias
    assert any("alias packet-filter already belongs to firewall" in p
               for p in check_one(broken))


def test_product_alias_belongs_to_one(valid):
    # a product alias must not clash with an entity id or alias (the
    # entities are all claimed before any product is read)
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["aliases"] = ["web-server"]  # webserver's alias
    assert any("alias web-server already belongs to webserver" in p
               for p in check_one(broken))


def test_product_own_id_is_not_an_alias(valid):
    # the Docker and Kubernetes products share their id with an entity
    # alias; the product's own id is not one of its aliases, so this is
    # not a problem
    data, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    assert environment.check(data) == []


def test_tag_must_be_a_list(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = "firewall"
    assert any("tags must be a list" in p for p in check_one(broken))


def test_tag_at_most_twelve(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = [f"tag{i}" for i in range(13)]
    assert any("at most 12 tags" in p for p in check_one(broken))


def test_tag_shape(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = ["Too Long Tag Name Here Yes"]
    assert any("must be 2 to 24 lower case" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = ["a"]  # one character
    assert any("must be 2 to 24 lower case" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = ["under_score"]  # underscore
    assert any("must be 2 to 24 lower case" in p for p in check_one(broken))


def test_tag_may_use_space_dot_plus_hyphen(valid):
    # the three punctuation marks and a space are allowed
    data, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    assert environment.check(data) == []
    # "palo alto" (a space) is a shipped tag on pan_os
    assert "palo alto" in product(data, "pan_os")["tags"]


def test_tag_repeating_own_name_or_alias_is_an_error(valid):
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = ["firewall"]  # its own name
    assert any("repeats the name or an alias" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    entity(broken, "firewall")["tags"] = ["packet-filter"]  # its alias
    assert any("repeats the name or an alias" in p for p in check_one(broken))


def test_tag_used_once_is_a_hint_not_an_error(valid):
    data, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    # a tag used only once is a hint, printed after the "are fine" line
    hints = environment.tag_hints(data)
    assert all(hint.startswith("hint: the tag ") for hint in hints)
    # a tag used twice is not a hint
    counts = {}
    for item in data["entities"] + data["products"]:
        for tag in item.get("tags", []):
            counts[tag] = counts.get(tag, 0) + 1
    shared = [tag for tag, n in counts.items() if n > 1]
    assert shared, "no tag is shared in the shipped data"
    for hint in hints:
        tag = hint.split("'")[1]
        assert counts[tag] == 1


def test_tags_and_aliases_are_known_fields(valid):
    # tags and aliases are accepted on entities and products; an unknown
    # field is still reported
    data, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    broken = copy.deepcopy(data)
    entity(broken, "firewall")["colour"] = "red"
    assert any("unknown field colour" in p for p in environment.check(broken))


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


def test_an_image_name_of_another_product_is_refused(valid):
    # "mariadb" under MySQL showed a MariaDB with 24 CVEs as clean
    broken = copy.deepcopy(valid)
    product(broken, "apache")["image"] = ["httpd", "nginx"]
    assert any("image nginx belongs to the product nginx" in p
               for p in check_one(broken))


def test_product_image_and_cpe_format(valid):
    broken = copy.deepcopy(valid)
    product(broken, "apache")["image"] = ["HTTPD"]
    assert any("must be a lower case image name" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["cpe"] = ["f5 nginx"]
    assert any("must be vendor:product" in p for p in check_one(broken))


def test_a_repo_belongs_to_one_product_only(valid):
    # GitHub reads owner and name in any case, so the check does too; the
    # wrong product would show the wrong CVEs for somebody's repo
    assert "php/php-src" in product(valid, "php")["repos"]
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["repos"] = ["PHP/php-SRC"]
    assert any("already belongs to" in p for p in check_one(broken))


@pytest.mark.parametrize("repo", [
    "php-src", "https://github.com/php/php-src", "php/php-src/", "php/", "", 7,
])
def test_a_repo_is_owner_and_name(valid, repo):
    broken = copy.deepcopy(valid)
    product(broken, "php")["repos"] = [repo]
    assert any("must be owner/name" in p for p in check_one(broken))


@pytest.mark.parametrize("repos", [[], "php/php-src", None])
def test_repos_must_be_a_list_with_a_repo(valid, repos):
    broken = copy.deepcopy(valid)
    product(broken, "php")["repos"] = repos
    assert any("repos must be a list" in p for p in check_one(broken))


def test_repos_need_a_cpe_to_look_up(valid):
    broken = copy.deepcopy(valid)
    del product(broken, "php")["cpe"]
    assert any("repos without a cpe" in p for p in check_one(broken))


def test_repo_tags_are_beginnings_and_need_repos(valid):
    for starts in ([], "php-", [""], ["php "], [3]):
        broken = copy.deepcopy(valid)
        product(broken, "php")["repo_tags"] = starts
        assert any("repo_tags must be" in p for p in check_one(broken)), starts
    broken = copy.deepcopy(valid)
    del product(broken, "php")["repos"]
    assert any("repo_tags without repos" in p for p in check_one(broken))


def test_product_with_too_many_cpe_names_is_refused(valid):
    # One system in a lookup may carry at most operations.MAX_PRODUCTS cpe
    # names; the checker reads the same constant and refuses a product with
    # more, so no shipped product can ever be refused by a lookup.
    from cveque_lib import operations

    limit = operations.MAX_PRODUCTS
    broken = copy.deepcopy(valid)
    product(broken, "nginx")["cpe"] = [
        f"f5:product{i}" for i in range(limit + 1)
    ]
    assert any(
        "one system may carry" in p and f"{limit + 1} cpe names" in p
        for p in check_one(broken)
    )
    # exactly the limit is fine
    ok = copy.deepcopy(valid)
    product(ok, "nginx")["cpe"] = [f"f5:product{i}" for i in range(limit)]
    assert not any("one system may carry" in p for p in check_one(ok))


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


def test_a_cms_asset_still_places_after_the_cms_alias_moved(valid):
    """The "cms" alias left the webapp entity so the new cms entity can own
    the id "cms". An old file must still place: a threagile asset of
    technology "cms" maps to an entity that exists, and the webapp entity
    still carries the "content-management-system" alias an old file names a
    CMS by. The move changed no placement."""
    webapp = entity(valid, "webapp")
    assert "content-management-system" in webapp.get("aliases", [])
    assert "cms" not in webapp.get("aliases", []), \
        "the cms alias must have left the webapp entity"
    # the new cms entity owns the id "cms"
    cms = entity(valid, "cms")
    assert cms["id"] == "cms"
    # the threagile parser is the one that maps a role to an entity; its
    # "cms" technology still places into the webapp entity, as it did
    # before the move, and every role it knows names an entity that exists
    entity_ids = {item["id"] for item in valid["entities"]}
    th = parser(valid, "threagile")
    roles = th["systems"]["roles"]
    assert roles["cms"] == "webapp"
    assert roles["cms"] in entity_ids
    for role, target in roles.items():
        assert target in entity_ids, \
            f"threagile maps role {role!r} to {target!r}, no such entity"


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


# ------------------------------------------------------------- the boxes

def test_boxes_must_be_an_object(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["boxes"] = []
    assert any("boxes must be an object" in p for p in check_one(broken))


def test_boxes_key_must_be_an_entity(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["boxes"]["ghost"] = ["edge"]
    assert any("boxes names 'ghost', which is no entity" in p
               for p in check_one(broken))


def test_boxes_kind_must_exist(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["boxes"]["waf"] = ["not-a-kind"]
    assert any("boxes waf names 'not-a-kind', which is no kind" in p
               for p in check_one(broken))


def test_lib_is_a_name_the_boxes_may_use(valid):
    # "lib" is in neither the kinds nor the jobs table, but it is the
    # library kind the overview answers with; the shipped boxes name it
    # and the shipped data passes
    assert "lib" in valid["places"]["boxes"]["webapp"]
    assert "lib" in valid["places"]["boxes"]["library"]
    assert check_one(valid) == []


def test_boxes_list_must_not_be_empty(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["boxes"]["waf"] = []
    assert any("boxes waf must be a non-empty list" in p
               for p in check_one(broken))


def test_boxes_value_may_not_come_twice(valid):
    broken = copy.deepcopy(valid)
    broken["places"]["boxes"]["waf"] = ["balancer", "balancer"]
    assert any("boxes waf names 'balancer' twice" in p
               for p in check_one(broken))


# ------------------------------------------------------- the served places

def test_served_places_are_the_boxes_then_the_roles(valid):
    places = environment.served(valid)["places"]
    # the boxes win: "waf" is a role of "edge", but its box is "balancer"
    assert places["waf"] == ["balancer"]
    assert places["webapp"] == [
        "lib", "lib-frame", "lib-page", "lib-parse", "lib-file",
        "lib-call", "lib-log", "lib-data", "lib-sign", "language",
    ]
    assert places["library"] == [
        "lib", "lib-frame", "lib-page", "lib-parse", "lib-file",
        "lib-call", "lib-log", "lib-data", "lib-sign",
    ]
    assert places["api"] == ["lib-frame", "lib-parse", "lib-call"]
    assert places["server"] == ["server"]
    assert places["linux"] == ["server"]
    assert places["laptop"] == ["laptop"]
    assert places["windows"] == ["laptop"]
    assert places["phone"] == ["phone"]
    assert places["storage"] == ["files"]
    assert places["signin"] == ["directory", "lib-sign"]
    # no box and no role: no key (the vault has neither)
    assert "vault" not in places
    # a role without a box answers its one kind
    assert places["firewall"] == ["edge"]
    assert places["webserver"] == ["web"]
    assert places["database"] == ["data"]


def test_served_places_follow_the_entity_order(valid):
    places = environment.served(valid)["places"]
    roles = valid["places"]["roles"]
    boxes = valid["places"]["boxes"]
    wanted = [
        item["id"] for item in valid["entities"]
        if item["id"] in boxes or item["id"] in roles
    ]
    assert list(places) == wanted
    assert wanted, "the entities really carry boxes and roles"


def test_served_places_only_name_known_kinds(valid):
    # every value the served places answers is a kind, a job or "lib"
    places_json = valid["places"]
    known = {row["id"] for row in places_json["kinds"]}
    known |= {row["id"] for row in places_json["jobs"]}
    known.add("lib")
    for kinds in environment.served(valid)["places"].values():
        assert isinstance(kinds, list) and kinds
        assert set(kinds) <= known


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


# ------------------------------------------------------------- the start drawing

def test_start_is_checked_on_the_shipped_layouts(valid):
    """The three kind layouts carry a start; "way in" does not."""
    by_id = {layout["id"]: layout for layout in valid["layouts"]}
    assert set(by_id["saas"]["start"]) == {"systems", "uses"}
    assert "start" in by_id["app"] and "start" in by_id["office"]
    assert "start" not in by_id["way"]


def test_no_database_backup_or_directory_is_linked_straight_to_internet(
        valid):
    """The task's rule: in a start drawing, the database, the backup and
    the user directory are never a direct link of the internet; they sit
    behind the systems the internet reaches first."""
    protected = {"database", "backup", "ldap"}
    for layout in valid["layouts"]:
        start = layout.get("start")
        if not start:
            continue
        for first, second in start["uses"]:
            pair = {first, second}
            if "internet" in pair:
                other = pair - {"internet"}
                assert not (other & protected), (
                    f"{layout['id']}: internet is linked straight to "
                    f"{other & protected}"
                )


def test_start_system_kind_must_be_an_entity(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["systems"][0]["kind"] = "not-an-entity"
    assert any("is not an entity id" in p for p in check_one(broken))


def test_start_system_id_must_be_a_lower_case_id(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["systems"][0]["id"] = "Bad Id"
    assert any("id must be lower case" in p for p in check_one(broken))


def test_start_system_id_cannot_be_internet(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["systems"].append(
        {"id": "internet", "kind": "internet", "name": "Internet"}
    )
    assert any("internet is fixed" in p for p in check_one(broken))


def test_start_system_id_used_twice(valid):
    broken = copy.deepcopy(valid)
    first = broken["layouts"][0]["start"]["systems"][0]["id"]
    broken["layouts"][0]["start"]["systems"].append(
        {"id": first, "kind": "lb", "name": "Again"}
    )
    assert any("is used twice" in p for p in check_one(broken))


def test_start_use_must_name_internet_or_a_system_of_the_drawing(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["uses"].append(["internet", "nowhere"])
    assert any("is not internet or a system" in p for p in check_one(broken))


def test_start_use_drawn_twice_is_a_problem(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["uses"].append(["internet", "waf"])
    assert any("is drawn twice" in p for p in check_one(broken))


def test_start_must_be_an_object_with_known_fields(valid):
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"] = []
    assert any("start must be an object" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["layouts"][0]["start"]["colour"] = "red"
    assert any("start has unknown field colour" in p for p in check_one(broken))


# ------------------------------------------------------------- order and not_offered

def test_order_must_be_a_number_or_left_out(valid):
    broken = copy.deepcopy(valid)
    broken["products"][0]["order"] = "newest"
    assert any("order must be a number" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["products"][0]["order"] = True
    assert any("order must be a number" in p for p in check_one(broken))


def test_not_offered_entries_need_a_name_and_a_reason(valid):
    assert isinstance(valid.get("not_offered"), list)
    broken = copy.deepcopy(valid)
    broken["not_offered"][0].pop("reason", None)
    assert any("needs a reason" in p for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["not_offered"].append(
        dict(broken["not_offered"][0])
    )
    assert any("is listed twice" in p for p in check_one(broken))


def test_not_offered_must_be_a_list_of_known_fields(valid):
    broken = copy.deepcopy(valid)
    broken["not_offered"] = "x"
    assert any("not_offered: must be a JSON list" in p
               for p in check_one(broken))
    broken = copy.deepcopy(valid)
    broken["not_offered"][0]["colour"] = "red"
    assert any("unknown field colour" in p for p in check_one(broken))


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
        # boxes with odd values: unhashable kinds, a non-list, a ghost
        {"places": {"boxes": {"waf": [[], 5, {"x": 1}], "ghost": "edge"}}},
        {"places": {"boxes": {"waf": ["balancer", "balancer", "lib"]}}},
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
    from cveque_lib.__main__ import main
    code = main(["check-environment"])
    assert code == 0
    out = capsys.readouterr().out
    assert "51 entities, 173 products, 16 table rows and 4 parsers are fine" in out


def test_check_environment_command_broken(tmp_path, capsys):
    from cveque_lib.__main__ import main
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
                "parsers", "layouts", "places", "does",
            }
            assert len(body["decision"]["rows"]) == 16
            # the layouts of the first page, as data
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
