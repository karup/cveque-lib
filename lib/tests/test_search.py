"""The library search and the search cases of task 30.

The cases ship in ``search_cases.json``: each word with the first entry the
search must give, an ``any`` list that must all be among the first 8, or
null with a why when the word has no honest answer. Every case is checked
against ``search.search`` on the shipped data, so the file and the code
cannot drift apart. The shipped data is the baseline; the rules (whole
words, one typing error, the tie-breaks) are pinned with hand-built data.
No network, no snapshot.
"""

import json
from pathlib import Path

import pytest

from cveque_lib import environment, search

_CASES = Path(__file__).resolve().parents[1] / "src" / "cveque_lib" / \
    "search_cases.json"


@pytest.fixture(scope="module")
def data():
    """The shipped environment data, known to be fine."""
    loaded, problems = environment.read_files(environment.shipped_dir())
    assert problems == []
    assert environment.check(loaded) == []
    return loaded


@pytest.fixture(scope="module")
def cases():
    """The shipped search cases."""
    return json.loads(_CASES.read_text(encoding="utf-8"))["cases"]


# ---------------------------------------------------------------- the cases


def test_every_case_matches_the_search(data, cases):
    """Each word gives what the case names: a first entry, an ``any`` list
    among the first 8, or nothing with a why."""
    assert cases, "the case list is empty"
    for case in cases:
        word = case["word"]
        hits = search.search(data, word)
        if "any" in case:
            first8 = [hit["id"] for hit in hits[:8]]
            for needed in case["any"]:
                assert needed in first8, (
                    f"{word!r}: {needed!r} is not among the first 8 "
                    f"{first8}"
                )
        elif case["first"] is None:
            assert hits == [], f"{word!r} should find nothing"
            assert case.get("why"), f"{word!r} has no why"
        else:
            assert hits, f"{word!r} should find something"
            assert hits[0]["id"] == case["first"], (
                f"{word!r}: expected {case['first']!r}, "
                f"got {hits[0]['id']!r}"
            )


def test_ai_finds_no_email_and_ad_finds_no_load_balancer(data):
    """The two rules of the task, as cases of their own: a part inside a
    word never counts."""
    ids = {hit["id"] for hit in search.search(data, "ai")}
    assert "mail" not in ids
    assert "container" not in ids
    ids = {hit["id"] for hit in search.search(data, "ad")}
    assert "lb" not in ids


# ---------------------------------------------------------------- the rules


def build():
    """A small environment: entities and products with hand-built terms."""
    return {
        "entities": [
            {"id": "firewall", "name": "Firewall", "aliases": ["packet-filter"],
             "tags": ["security", "network"]},
            {"id": "mail", "name": "Email", "tags": ["messaging"]},
        ],
        "products": [
            {"id": "pan_os", "name": "PAN-OS", "role": "firewall",
             "tags": ["palo alto", "network"]},
            {"id": "exim", "name": "Exim", "role": "mail"},
        ],
    }


def test_equal_beats_prefix_beats_word_start():
    """The four ranks, in order, on hand-built data."""
    small = build()
    # equal: "pan-os" is the whole name
    assert search.search(small, "pan-os")[0]["id"] == "pan_os"
    # prefix: "pan" is at the beginning of the name
    assert search.search(small, "pan")[0]["id"] == "pan_os"
    # word start inside: "os" is a word of "pan-os"
    hits = search.search(small, "os")
    assert hits and hits[0]["id"] == "pan_os"
    # a part inside a word never counts: "an" is not a word of "pan-os"
    assert search.search(small, "an") == []


def test_a_part_inside_a_word_never_counts():
    """The task's two examples, on hand-built data: a part inside a word
    never counts, so "ai" is not in "email" or "containers" and "ad" is
    not in "load"."""
    small = {
        "entities": [
            {"id": "mail", "name": "Email", "tags": ["messaging"]},
            {"id": "container", "name": "Containers"},
            {"id": "lb", "name": "Load balancer"},
            {"id": "ai", "name": "AI service"},
        ],
        "products": [],
    }
    ids = {hit["id"] for hit in search.search(small, "ai")}
    assert ids == {"ai"}          # not "email", not "containers"
    ids = {hit["id"] for hit in search.search(small, "ad")}
    assert "lb" not in ids        # "ad" sits inside "load", not a word


def test_prefix_of_a_word_counts_but_not_a_part():
    """MEDIUM 5: the beginning of a word counts ("netw" finds "SAP
    NetWeaver", "conn" finds "Ivanti Connect Secure"), a part inside a
    word does not ("server" is not in "Fileserver")."""
    small = {
        "entities": [
            {"id": "sap", "name": "SAP NetWeaver"},
            {"id": "ivanti", "name": "Ivanti Connect Secure"},
            {"id": "fileserver", "name": "Fileserver"},
        ],
        "products": [],
    }
    assert search.search(small, "netw")[0]["id"] == "sap"
    assert search.search(small, "conn")[0]["id"] == "ivanti"
    # "server" sits inside "Fileserver", not at a word start: no match
    assert search.search(small, "server") == []
    # a part inside a word never counts, even from five letters on
    assert search.search(small, "ervis") == []


def test_bracket_names_count(data):
    """MEDIUM 4: text in brackets in a name is a name of its own."""
    small = {
        "entities": [
            {"id": "waf", "name": "Web filter (WAF)"},
            {"id": "signin", "name": "Sign-in (IAM)"},
        ],
        "products": [],
    }
    assert search.search(small, "waf")[0]["id"] == "waf"
    assert search.search(small, "iam")[0]["id"] == "signin"


def test_query_is_lowercased():
    """HIGH 3: the query is lowered, so "Okta" and "WAF" find their
    entries."""
    small = {
        "entities": [{"id": "waf", "name": "Web filter (WAF)"}],
        "products": [{"id": "okta", "name": "Okta", "role": "signin"}],
    }
    assert search.search(small, "WAF")[0]["id"] == "waf"
    assert search.search(small, "OKTA")[0]["id"] == "okta"
    assert search.search(small, "waf")[0]["id"] == "waf"


def test_one_typing_error_from_five_letters():
    """A query of 5 letters or more allows one typing error, ranked last;
    a shorter one does not."""
    small = build()
    # "pan-0s" is one substitution of "pan-os" (5 letters): found
    hits = search.search(small, "pan-0s")
    assert hits and hits[0]["id"] == "pan_os"
    # a 4-letter query allows no error: "pan-0" finds nothing
    assert search.search(small, "pan-0") == []
    # a missing letter, an extra letter, a swap of two neighbours
    assert search.search(small, "pan-o")      # missing "s"
    assert search.search(small, "pan-osx")    # extra "x"
    assert search.search(small, "pan-so")     # "o" and "s" swapped


def test_several_words_must_all_match_but_may_use_different_fields():
    """MEDIUM 6: every word must match the entry, but the words may match
    in different fields of it ("git self-hosted")."""
    small = build()
    # "palo alto" matches the tag; "palo firewall" matches no one entry
    assert search.search(small, "palo alto")[0]["id"] == "pan_os"
    assert search.search(small, "palo firewall") == []
    # words in different fields of the same entry
    small2 = {
        "entities": [],
        "products": [
            {"id": "gh", "name": "GitHub Enterprise", "role": "repo",
             "tags": ["git", "self-hosted"]},
        ],
    }
    assert search.search(small2, "git self-hosted")[0]["id"] == "gh"
    assert search.search(small2, "self-hosted git")[0]["id"] == "gh"


def test_hyphen_and_space_are_the_same():
    """MEDIUM 8: a hyphen or a dot in the query stands for a space, so
    "site-to-site" finds the entry tagged "site to site"; the tags are
    written with spaces because that is what people type. An exact
    hyphenated name keeps its equal rank."""
    small = {
        "entities": [{"id": "vpn", "name": "VPN", "tags": ["site to site"]}],
        "products": [{"id": "pan_os", "name": "PAN-OS", "role": "firewall"}],
    }
    assert search.search(small, "site to site")[0]["id"] == "vpn"
    assert search.search(small, "site-to-site")[0]["id"] == "vpn"
    assert search.search(small, "site-to-site") == \
        search.search(small, "site to site")
    # an exact hyphenated name still matches at the equal rank
    assert search.search(small, "pan-os")[0]["id"] == "pan_os"


def test_entity_before_product_tie_break():
    """MEDIUM 4: within one rank, a product whose own name or alias is
    equal to the query comes first; then the entities (a name before an
    alias before a tag); then the other products."""
    small = {
        "entities": [
            {"id": "e1", "name": "Zeta", "tags": ["shared"]},
            {"id": "e2", "name": "Alpha", "aliases": ["shared"]},
        ],
        "products": [
            {"id": "p1", "name": "Beta", "tags": ["shared"]},
            {"id": "p2", "name": "Gamma", "aliases": ["shared"]},
        ],
    }
    # p2's alias equals the query, so it comes first; then the entities
    # (e2 by alias before e1 by tag); then p1 (by tag)
    hits = search.search(small, "shared")
    assert [hit["id"] for hit in hits] == ["p2", "e2", "e1", "p1"]


def test_product_name_equal_to_a_multiword_query_comes_first():
    """A product whose name is the whole query comes before an entity that
    also matches ("active directory")."""
    small = {
        "entities": [
            {"id": "ldap", "name": "User directory",
             "aliases": ["active-directory"]},
        ],
        "products": [
            {"id": "ad", "name": "Active Directory", "role": "ldap"},
        ],
    }
    assert search.search(small, "active directory")[0]["id"] == "ad"


def test_a_whole_query_phrase_finds_the_entity():
    """LOW 7: "python library" finds the Library entity, whose tag is the
    whole phrase, ahead of a product that carries "python" and "library"
    as two separate tags."""
    small = {
        "entities": [
            {"id": "library", "name": "Library",
             "tags": ["python library", "component"]},
        ],
        "products": [
            {"id": "fastapi", "name": "FastAPI", "role": "library",
             "tags": ["python", "library"]},
        ],
    }
    hits = search.search(small, "python library")
    assert hits[0]["id"] == "library"
    # the product is still found, after the entity
    assert "fastapi" in [hit["id"] for hit in hits]


def test_order_is_a_tie_break_for_the_releases():
    """LOW 6: the order number is a tie-break, used only when the rank,
    the group and the field are equal, so the releases come newest
    first; without it the name order would put the older one first."""
    small = {
        "entities": [],
        "products": [
            {"id": "old", "name": "Windows 10", "role": "windows",
             "tags": ["windows"], "order": 2},
            {"id": "new", "name": "Windows 11", "role": "windows",
             "tags": ["windows"], "order": 1},
        ],
    }
    assert [hit["id"] for hit in search.search(small, "windows")] == [
        "new", "old",
    ]
    # an entry without an order keeps the name order among its equals
    small2 = {
        "entities": [],
        "products": [
            {"id": "b", "name": "Beta", "role": "x", "tags": ["same"]},
            {"id": "a", "name": "Alpha", "role": "x", "tags": ["same"]},
        ],
    }
    assert [hit["id"] for hit in search.search(small2, "same")] == ["a", "b"]


def test_no_match_finds_nothing():
    """A query that matches nothing finds nothing; that is honest."""
    small = build()
    assert search.search(small, "nonexistent-thing") == []
    assert search.search(small, "") == []
    assert search.search(small, "   ") == []
    assert search.search(small, None) == []
    assert search.search(small, 5) == []


def test_entries_and_terms_are_lowercase():
    """The terms are lower case, whatever the data holds."""
    small = {
        "entities": [{"id": "x", "name": "MiXeD", "aliases": ["CaSe"]}],
        "products": [],
    }
    assert search.search(small, "mixed")[0]["id"] == "x"
    assert search.search(small, "case")[0]["id"] == "x"