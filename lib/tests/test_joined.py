"""The joined products and the answers_web trait of task 58.

The joined.json file is kept honest here: every group loads, no id is used
twice, a product stands in at most one `same` group, and no `same` group
joins products of different product names except the few the task writes
out. The firewall test checks that a web answerer (Jenkins) stays reachable
past a firewall that lets only web traffic through. No network, no snapshot.
"""
import pytest

from cveque_lib import environment

# The groups the task writes with a member whose product part (the text
# after the colon) differs from the id's: a sold company under a new name,
# a typo, a vendor's own spelling of the same product.
_PRODUCT_PART_EXCEPTIONS = {
    "haxx:curl",                            # haxx:libcurl
    "adobe:commerce",                       # adobe:magento and the magento names
    "synacor:zimbra_collaboration_suite",   # zimbra:collaboration
    "argoproj:argo_cd",                     # linuxfoundation:argo-cd
    "cisco:nx-os",                          # cisco:nx_os
    "f5:nginx",                             # f5:nginx_open_source
}


@pytest.fixture(scope="module")
def joined():
    """The shipped joined.json, known to load and check fine."""
    data = environment.load_environment()
    return data["joined"]


@pytest.fixture(scope="module")
def entities():
    """The shipped entities and products by id, for the stops test."""
    data = environment.load_environment()
    return (
        {e["id"]: e for e in data["entities"]},
        {p["id"]: p for p in data["products"]},
        data.get("weakness_groups"),
    )


def test_joined_version_and_shape(joined):
    assert joined["version"] == 1
    assert isinstance(joined["joined"], list)
    assert joined["joined"], "the joined list is empty"
    for group in joined["joined"]:
        assert isinstance(group.get("id"), str) and group["id"]
        assert ("same" in group) != ("see" in group), group


def test_joined_no_id_is_used_twice(joined):
    ids = [group["id"] for group in joined["joined"]]
    assert len(ids) == len(set(ids))


def test_joined_a_product_stands_in_one_same_group(joined):
    seen = set()
    for group in joined["joined"]:
        if "same" not in group:
            continue
        for name in [group["id"]] + group["same"]:
            assert name not in seen, f"{name} stands in two same groups"
            seen.add(name)


def test_joined_same_groups_keep_one_product_name(joined):
    """Every `same` group joins products of the same product name, except
    the groups the task writes out."""
    differing = set()
    for group in joined["joined"]:
        if "same" not in group:
            continue
        id_part = group["id"].partition(":")[2]
        for name in group["same"]:
            if name.partition(":")[2] != id_part:
                differing.add(group["id"])
                break
    assert differing == _PRODUCT_PART_EXCEPTIONS


# ---------------------------------------------------------------- part 2

def test_firewall_does_not_hold_jenkins(entities):
    """Jenkins (the build role) answers web requests itself, and a firewall
    lets only web traffic through, so it does not protect what answers on
    the web: a flaw on Jenkins is not held, Jenkins stays reachable."""
    entities_by_id, products_by_id, weakness_groups = entities
    firewall = entities_by_id["firewall"]
    assert firewall["stops"]["target_answers_web"] is False
    holds = environment._holds_stops(
        firewall["stops"], 89, "jenkins", entities_by_id, products_by_id,
        weakness_groups,
    )
    assert holds is False
    # the build role carries the trait that makes this so
    assert "answers_web" in entities_by_id["build"]["traits"]


def test_firewall_still_holds_a_database(entities):
    """The contrast: a database does not answer web, so the firewall's stops
    do hold a flaw for it."""
    entities_by_id, products_by_id, weakness_groups = entities
    firewall = entities_by_id["firewall"]
    holds = environment._holds_stops(
        firewall["stops"], 89, "database", entities_by_id, products_by_id,
        weakness_groups,
    )
    assert holds is True