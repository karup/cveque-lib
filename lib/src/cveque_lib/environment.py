"""The environment data the page needs, and the checks on it.

The shipped files live next to this module, in ``environment/``: the CISA
decision table (``decision.json``), the entities, products and weakness
groups (``entities.json``), the file parsers (``parsers/*.json``), the
kinds and jobs a product or package can be (``places.json``), the plain
words a weakness allows (``does.json``), the layouts of the first page
(``layouts.json``) and the products that are one product under several
names in the data (``joined.json``).

``load_environment()`` reads and checks them once at start; a mistake in a
shipped file stops the start with a clear message. ``check(data)`` holds
every rule of the prototype's ``check.mjs`` plus the rules of the places,
does and layouts files, all problems at once, and never raises for odd
input. ``version(data)`` gives a version text of the data; the API turns
that into the ``ETag`` of ``GET /environment``.
"""

import hashlib
import json
import re
from pathlib import Path

# The lookup limit of one system's product names; the checker refuses a
# product with more cpe names than this, so no shipped product can ever be
# refused by a lookup. Read from operations so the two never drift apart.
from .operations import MAX_PRODUCTS

# --------------------------------------------------------------- the rules

TRAITS = (
    "in_front", "passes_traffic", "part_of_host", "answers_web",
    "admin_only", "holds_data", "patched_by_provider",
)
VALUES = ("low", "medium", "high", "very high")
GROUPS = ("net", "guard", "run", "app", "data", "dev", "ops")

ENTITY_KEYS = frozenset({
    "id", "name", "group", "aliases", "does", "value", "traits", "stops",
    "examples", "goes_with", "products", "icon", "no_icon", "tags",
})
PRODUCT_KEYS = frozenset({
    "id", "name", "role", "image", "traits", "goes_with", "cpe", "tags",
    "aliases", "cpe_not", "order", "versions", "repos", "repo_tags",
})
# The optional `versions` field of a product: the version forms it uses.
_VERSIONS_KEYS = frozenset({"starts", "add", "example", "where"})
STOPS_KEYS = frozenset({"target_answers_web", "weakness", "why"})

_ID_RE = re.compile(r"[a-z][a-z0-9_]{1,23}")
# Kind and job ids may hold hyphens ("lib-frame"); they are semantic names,
# not the entity ids above.
_KIND_JOB_ID_RE = re.compile(r"[a-z][a-z0-9_]*(?:-[a-z0-9_]+)*")
_ICON_RE = re.compile(r"[MmLlHhVvCcSsQqAaZz0-9 .,\-]+")
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.\-]*")
_CPE_RE = re.compile(r"[a-z0-9_.\-!]+:[a-z0-9_.\-!]+")
# A repo on GitHub, "owner/name", with GitHub's own rules for both parts.
_REPO_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}"
)
# What stands before the version in a release tag: "php-", "v", "rel/".
_REPO_TAG_RE = re.compile(r"[A-Za-z0-9._/@-]{1,24}")
# A tag: what a person types or how a team groups things. Lower case, 2 to
# 24 characters, letters, digits, space and the three punctuation marks.
_TAG_RE = re.compile(r"[a-z0-9 .+\-]{2,24}")
_MAX_TAGS = 12

# The way values GET /overview answers with; a "way" layout accepts these.
WAY_VALUES = ("direct", "account", "click", "open", "near", "in", "none")

# A plain path: letters, digits, "_" "-" "." and "*", or the one token "@key".
_PATH_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-*"
)

# The parser's known keys, per level.
_PARSER_KEYS = frozenset({
    "id", "name", "format", "detect", "title", "systems", "internet", "links",
})
_SYSTEMS_KEYS = frozenset({
    "each", "skip", "only", "id", "name", "product", "role", "version", "cpe",
    "roles", "value", "runs_on",
})
_INTERNET_KEYS = frozenset({"each", "when", "id"})
_LINK_KEYS = frozenset({"each", "from", "to", "only", "when"})
_CONDITION_KEYS = frozenset({"path", "in", "contains"})
_VALUE_KEYS = frozenset({"highest_of", "levels"})
_RUNS_ON_KEYS = frozenset({"when", "kind"})


class EnvironmentDataError(Exception):
    """A shipped file is not right; the start stops with this message."""


# --------------------------------------------------------------- helpers

def _text(value, maximum):
    """check.mjs `text`: a non-empty string no longer than `maximum`."""
    return isinstance(value, str) and bool(value.strip()) and len(value) <= maximum


def _is_path(value):
    if not isinstance(value, str) or not value:
        return False
    if value == "@key":
        return True
    return all(character in _PATH_CHARS for character in value)


def _list_of(value):
    """A list, or empty when it is not one."""
    return value if isinstance(value, list) else []


def _dict_of(value):
    return value if isinstance(value, dict) else {}


def _get(mapping, key):
    """mapping.get for a key from a file, which can be a list or an object."""
    return mapping.get(key) if isinstance(key, str) else None


# --------------------------------------------------------------- the data

def shipped_dir():
    """The folder the shipped environment files live in."""
    return Path(__file__).parent / "environment"


def _read_json(path, problems):
    """One JSON file; a problem is recorded and None returned when it fails."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        problems.append(f"{path.name}: cannot be read")
        return None
    try:
        return json.loads(text)
    except ValueError:
        problems.append(f"{path.name}: is not valid JSON")
        return None


def read_files(folder):
    """The data of one folder and the problems of reading its files."""
    folder = Path(folder)
    problems = []
    decision = _read_json(folder / "decision.json", problems)
    entities_file = _read_json(folder / "entities.json", problems)
    if entities_file is not None and not isinstance(entities_file, dict):
        problems.append("entities.json: must be a JSON object")
        entities_file = {}
    elif entities_file is None:
        entities_file = {}
    places = _read_object(folder / "places.json", problems)
    does = _read_object(folder / "does.json", problems)
    layouts = _read_json(folder / "layouts.json", problems)
    if layouts is not None and not isinstance(layouts, list):
        problems.append("layouts.json: must be a JSON list")
        layouts = None
    joined = _read_object(folder / "joined.json", problems)
    parsers = []
    parsers_dir = folder / "parsers"
    if parsers_dir.is_dir():
        for path in sorted(parsers_dir.glob("*.json")):
            parser = _read_json(path, problems)
            if parser is not None:
                parsers.append(parser)
    else:
        problems.append("parsers: the folder is missing")
    data = {
        "decision": decision,
        "weakness_groups": entities_file.get("weakness_groups"),
        "entities": entities_file.get("entities"),
        "products": entities_file.get("products"),
        "not_offered": entities_file.get("not_offered"),
        "parsers": parsers,
        "places": places,
        "does": does,
        "layouts": layouts,
        "joined": joined,
    }
    return data, problems


def _read_object(path, problems):
    """One JSON file that must hold an object; None when it cannot."""
    value = _read_json(path, problems)
    if value is not None and not isinstance(value, dict):
        problems.append(f"{path.name}: must be a JSON object")
        return None
    return value


def check(data):
    """Every rule, all problems at once; never an exception for odd input.

    `data` is the dict `read_files` returns. Each problem is one line.
    """
    problems = []
    data = _dict_of(data)
    _check_decision(data.get("decision"), problems)
    entities = _list_of(data.get("entities"))
    products = _list_of(data.get("products"))
    _check_entities(entities, products, data.get("weakness_groups"), problems)
    _check_not_offered(data.get("not_offered"), problems)
    _check_parsers(_list_of(data.get("parsers")), problems)
    entity_ids = {
        item.get("id") for item in entities
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    kind_ids, job_ids = _check_places(data.get("places"), entity_ids, problems)
    _check_does(data.get("does"), problems)
    _check_layouts(
        data.get("layouts"), kind_ids, job_ids, entity_ids, problems
    )
    _check_joined(data.get("joined"), problems)
    return problems


# --------------------------------------------------------------- the table

_IMPACTS = ("total", "partial")


def _check_decision(decision, problems):
    decision = _dict_of(decision)
    for key in ("name", "source", "licence"):
        if not _text(decision.get(key), 400):
            problems.append(f"decision: {key} must be a short text")
    rows = decision.get("rows")
    if not isinstance(rows, list):
        problems.append("decision: rows must be a list")
        return
    seen = {}
    by_key = {}
    for index, row in enumerate(rows):
        row = _dict_of(row)
        label = f"decision row {index}"
        exposed = row.get("exposed")
        kev = row.get("kev")
        automatable = row.get("automatable")
        impact = row.get("impact")
        days = row.get("days")
        triage = row.get("triage")
        for field, value in (("exposed", exposed), ("kev", kev),
                             ("automatable", automatable), ("triage", triage)):
            if not isinstance(value, bool):
                problems.append(f"{label}: {field} must be true or false")
        if impact not in _IMPACTS:
            problems.append(f"{label}: impact must be total or partial")
        if days is not None and (
            not isinstance(days, int) or isinstance(days, bool) or days <= 0
        ):
            problems.append(f"{label}: days must be null or a positive integer")
        key = (exposed, kev, automatable, impact)
        if not all(isinstance(part, (bool, str)) for part in key):
            continue  # already reported
        if key in seen:
            problems.append(f"{label}: the combination {key} is used twice")
        seen[key] = row
        by_key[key] = row
    # exactly the 16 combinations, once each
    for exposed in (True, False):
        for kev in (True, False):
            for automatable in (True, False):
                for impact in _IMPACTS:
                    key = (exposed, kev, automatable, impact)
                    if key not in seen:
                        problems.append(
                            f"decision: the combination {key} is missing"
                        )
    if len(rows) != 16:
        problems.append(f"decision: expected 16 rows, found {len(rows)}")
    # a stronger fact never gives more days, whatever the other three say
    for position, fact in enumerate(("exposed", "kev", "automatable", "impact")):
        strong, weak = _IMPACTS if fact == "impact" else (True, False)
        for key in by_key:
            if key[position] == strong:
                weaker = key[:position] + (weak,) + key[position + 1:]
                _check_days_order(by_key, key, weaker, fact, problems)


def _check_days_order(by_key, key_more, key_less, fact, problems):
    """The row with the stronger fact must not name more days."""
    if key_less not in by_key:
        return  # reported as missing
    more = by_key[key_more]
    less = by_key[key_less]
    days_more = more.get("days")
    days_less = less.get("days")
    # null means "at the next upgrade": the largest there is
    rank_more = days_more if isinstance(days_more, int) else float("inf")
    rank_less = days_less if isinstance(days_less, int) else float("inf")
    if rank_more > rank_less:
        problems.append(
            f"decision: more {fact} gives more days "
            f"({key_more} {days_more} over {key_less} {days_less})"
        )


# --------------------------------------------------------------- entities

def _holds_stops(stops, flaw_cwe, target_id, entities_by_id, products_by_id,
                 weakness_groups):
    """Whether one entity's stops hold one flaw on one target.

    The rules of the guide: a weakness group the flaw's CWE must be in, and
    a target that answers web (or not). A product has the traits of its role.
    """
    held = True
    groups = _dict_of(weakness_groups)
    if "weakness" in stops:
        group = _dict_of(_get(groups, stops.get("weakness")))
        cwes = group.get("cwe")
        if not isinstance(cwes, list) or flaw_cwe not in cwes:
            held = False
    if "target_answers_web" in stops:
        wanted = bool(stops.get("target_answers_web"))
        traits = set()
        entity = _get(entities_by_id, target_id)
        if entity is not None:
            traits.update(t for t in _list_of(entity.get("traits")) if isinstance(t, str))
        else:
            product = _get(products_by_id, target_id)
            if product is not None:
                role = _get(entities_by_id, product.get("role"))
                if role is not None:
                    traits.update(t for t in _list_of(role.get("traits")) if isinstance(t, str))
                traits.update(t for t in _list_of(product.get("traits")) if isinstance(t, str))
        answers_web = "answers_web" in traits or "passes_traffic" in traits
        if answers_web != wanted:
            held = False
    return held


def _check_tags(item, problems):
    """The tags of one entity or product: a list of up to 12, each 2 to 24
    lower case letters, digits, space and "." "+" "-". A tag that repeats
    the entry's own name or one of its aliases is an error. A tag used only
    once is a hint, not an error (see `tag_hints`)."""
    item_id = item.get("id")
    tags = item.get("tags")
    if tags is None:
        return
    if not isinstance(tags, list):
        problems.append(f"{item_id}: tags must be a list")
        return
    if len(tags) > _MAX_TAGS:
        problems.append(f"{item_id}: at most {_MAX_TAGS} tags")
    name = item.get("name")
    name_lower = name.lower() if isinstance(name, str) else None
    alias_lowers = {
        alias.lower()
        for alias in _list_of(item.get("aliases")) if isinstance(alias, str)
    }
    for tag in tags:
        if not (isinstance(tag, str) and _TAG_RE.fullmatch(tag)):
            problems.append(
                f"{item_id}: tag {tag!r} must be 2 to 24 lower case "
                "letters, digits, space, . + -"
            )
        elif tag == name_lower or tag in alias_lowers:
            problems.append(
                f"{item_id}: tag {tag!r} repeats the name or an alias"
            )


# The file-wide list of cpe names no product offers, with a short reason.
# check-products reads it: a name in one of its two lists is decided when a
# product covers it or when a not_offered name is a prefix of it. Here only
# the shape: every entry is {"name": a prefix of a cpe id, "reason": text}.
# A cpe id can hold the punctuation NVD puts in a name, so the prefix may
# too; it just may not hold whitespace.
_NOT_OFFERED_NAME_RE = re.compile(
    r"[^\s:]+(?::[^\s:]*)?"
)


def _check_versions(versions, product_id, problems):
    """The optional `versions` field of a product: `starts` and `add` are
    lists of plain texts, `example` and `where` are texts; an unknown field
    is a problem. The lookup reads it to tell a version in a form the data
    does not use (answered "maybe", never "no") from one it can judge."""
    if not isinstance(versions, dict):
        problems.append(f"{product_id}: versions must be an object")
        return
    for key in versions:
        if key not in _VERSIONS_KEYS:
            problems.append(
                f"{product_id}: versions has unknown field {key}"
            )
    for key in ("starts", "add"):
        value = versions.get(key)
        if value is None:
            continue
        if not isinstance(value, list) or not all(
            isinstance(item, str) and item.strip() for item in value
        ):
            problems.append(
                f"{product_id}: versions.{key} must be a list of texts"
            )
    for key in ("example", "where"):
        value = versions.get(key)
        if value is not None and not (
            isinstance(value, str) and value.strip()
        ):
            problems.append(
                f"{product_id}: versions.{key} must be a text or left out"
            )


def _check_repos(product, repos, problems):
    """The optional `repos` and `repo_tags` of a product: the GitHub repos
    that hold its own code, and what stands before the version in their
    release tags. A repo belongs to one product only, in any case of its
    letters, or a reader would show the CVEs of the wrong one."""
    product_id = product["id"]
    if "repos" in product:
        listed = product["repos"]
        if not isinstance(listed, list) or not listed:
            problems.append(f"{product_id}: repos must be a list of owner/name")
        if not _list_of(product.get("cpe")):
            problems.append(
                f"{product_id}: repos without a cpe, there is nothing to look up"
            )
        for repo in _list_of(listed):
            if not (isinstance(repo, str) and _REPO_RE.fullmatch(repo)):
                problems.append(f"{product_id}: repo {repo} must be owner/name")
                continue
            owner = repos.setdefault(repo.lower(), product_id)
            if owner != product_id:
                problems.append(
                    f"{product_id}: repo {repo} already belongs to {owner}"
                )
    if "repo_tags" in product:
        starts = product["repo_tags"]
        if "repos" not in product:
            problems.append(f"{product_id}: repo_tags without repos")
        if not isinstance(starts, list) or not starts or not all(
            isinstance(start, str) and _REPO_TAG_RE.fullmatch(start)
            for start in starts
        ):
            problems.append(
                f"{product_id}: repo_tags must be a list of tag beginnings"
            )


def _check_not_offered(not_offered, problems):
    """entities.json `not_offered`: the names no product offers, each with
    a reason. A name is a prefix of a cpe id, so "qualcomm:" covers a whole
    vendor and "hikvision:ds-2cd" a beginning of its product names."""
    if not_offered is None:
        return
    if not isinstance(not_offered, list):
        problems.append("not_offered: must be a JSON list")
        return
    seen = set()
    for index, entry in enumerate(not_offered):
        entry = _dict_of(entry)
        label = f"not_offered {index}"
        for key in entry:
            if key not in ("name", "reason"):
                problems.append(f"{label}: unknown field {key}")
        name = entry.get("name")
        reason = entry.get("reason")
        if not (isinstance(name, str) and _NOT_OFFERED_NAME_RE.fullmatch(name)):
            problems.append(
                f"{label}: name {name!r} must be a cpe id or a vendor or a "
                "beginning of one"
            )
        elif name in seen:
            problems.append(f"{label}: name {name!r} is listed twice")
        else:
            seen.add(name)
        if not _text(reason, 140):
            problems.append(
                f"{label}: {name!r} needs a reason, up to 140 characters"
            )


# A joined id: one vendor:product name, the form the snapshot's products use.
# Product ids may hold "+", ".", "-" and digits (notepad++, webkitgtk+,
# 7-zip), so this is looser than a cpe and only rules out wildcards.
def _joined_id(value):
    """Whether `value` is one exact vendor:product name, never a wildcard."""
    if not isinstance(value, str) or not value:
        return False
    if "*" in value or "?" in value:
        return False
    vendor, sep, product = value.partition(":")
    return bool(sep) and bool(vendor) and bool(product) and ":" not in product


def _check_joined(joined, problems):
    """joined.json: version 1 and a list of groups; every group has an id
    and exactly one of `same` or `see`; the names are exact vendor:product
    ids; an id is used once; a product stands in at most one `same` group;
    a `see` never points at itself or at another `see` id (no chains). The
    optional `apart` is a list of pairs: names the spelling rule must never
    put in one group, every pair of two different well-formed ids."""
    joined = _dict_of(joined)
    if not joined:
        return
    version = joined.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        problems.append("joined.json: version must be 1")
        return
    groups = joined.get("joined")
    if not isinstance(groups, list):
        problems.append("joined.json: joined must be a list")
        return
    _check_joined_apart(joined.get("apart"), problems)
    seen_ids = set()
    in_same = set()
    # every `see` id first, so a target that is another see id is caught no
    # matter which group comes first in the file
    see_ids = {
        _dict_of(group).get("id")
        for group in groups
        if "see" in _dict_of(group)
    }
    for index, group in enumerate(groups):
        label = f"joined group {index}"
        group = _dict_of(group)
        unknown = set(group) - {"id", "same", "see"}
        if unknown:
            problems.append(f"{label}: unknown field {sorted(unknown)}")
        gid = group.get("id")
        if not _joined_id(gid):
            problems.append(f"{label}: id must be one vendor:product name")
            continue
        if gid in seen_ids:
            problems.append(f"{label}: id {gid} is used twice")
        seen_ids.add(gid)
        has_same = "same" in group
        has_see = "see" in group
        if has_same == has_see:
            problems.append(f"{label}: must have same or see, not both")
            continue
        if has_same:
            _check_joined_same(group, gid, label, in_same, problems)
        else:
            _check_joined_see(group, gid, label, see_ids, problems)


def _check_joined_same(group, gid, label, in_same, problems):
    """One `same` group: a non-empty list of other names, none of them the
    id, none standing in another `same` group."""
    members = group.get("same")
    if not isinstance(members, list) or not members:
        problems.append(f"{label}: same must be a non-empty list")
        return
    for name in members:
        if not _joined_id(name):
            problems.append(
                f"{label}: same name {name!r} is not one vendor:product name"
            )
        elif name == gid:
            problems.append(f"{label}: the id {gid} is in its own same list")
    for name in [gid] + [m for m in members if isinstance(m, str)]:
        if name in in_same:
            problems.append(f"{label}: {name} stands in two same groups")
        in_same.add(name)


def _check_joined_see(group, gid, label, see_ids, problems):
    """One `see` group: a non-empty list of near relatives, never the id
    itself and never another `see` id (that would chain)."""
    targets = group.get("see")
    if not isinstance(targets, list) or not targets:
        problems.append(f"{label}: see must be a non-empty list")
        return
    for name in targets:
        if not _joined_id(name):
            problems.append(
                f"{label}: see name {name!r} is not one vendor:product name"
            )
        elif name == gid:
            problems.append(f"{label}: the see target is the id {gid}")
        elif name in see_ids:
            problems.append(f"{label}: the see target {name} chains")


def _check_joined_apart(apart, problems):
    """joined.json `apart`: the pairs of names the spelling rule must
    never put in one group. Every entry a pair of two different
    well-formed vendor:product ids; the field is optional and the shipped
    file ships it as an empty list."""
    if apart is None:
        return
    if not isinstance(apart, list):
        problems.append("joined.json: apart must be a list")
        return
    for index, pair in enumerate(apart):
        label = f"joined apart {index}"
        if not isinstance(pair, list) or len(pair) != 2:
            problems.append(f"{label}: must be a pair of two names")
            continue
        first, second = pair
        well_formed = True
        for name in (first, second):
            if not _joined_id(name):
                problems.append(
                    f"{label}: {name!r} is not one vendor:product name"
                )
                well_formed = False
        if well_formed and first == second:
            problems.append(f"{label}: the two names must differ")


def _check_entities(entities, products, weakness_groups, problems):
    entities = [item for item in entities if isinstance(item, dict)]
    products = [item for item in products if isinstance(item, dict)]
    every = list(entities) + list(products)
    # every id that exists, so goes_with and the examples can name a product
    # that comes later in the file
    all_ids = {
        item.get("id") for item in every if isinstance(item.get("id"), str)
    }
    ids = {}  # every id, entities and products together
    names = {}  # entity ids and aliases

    # the id, name, traits and goes_with of every entity and product
    for item in every:
        item_id = item.get("id")
        if not (isinstance(item_id, str) and _ID_RE.fullmatch(item_id)):
            problems.append(f"{item_id}: id must be lower case letters, digits and _")
            continue
        if item_id in ids:
            problems.append(f"{item_id}: id is used twice")
            continue
        ids[item_id] = item
        if not _text(item.get("name"), 24):
            problems.append(f"{item_id}: name is missing or longer than 24")
        for trait in _list_of(item.get("traits")):
            if trait not in TRAITS:
                problems.append(f"{item_id}: unknown trait {trait}")
        for other in _list_of(item.get("goes_with")):
            if not isinstance(other, str) or other not in all_ids:
                problems.append(
                    f"{item_id}: goes_with names {other}, which does not exist"
                )

    entities_by_id = {
        entity.get("id"): entity for entity in entities
        if isinstance(entity.get("id"), str)
    }
    products_by_id = {
        product.get("id"): product for product in products
        if isinstance(product.get("id"), str)
    }

    # the entities on their own
    for entity in entities:
        entity_id = entity.get("id")
        if not (isinstance(entity_id, str) and entity_id in ids):
            continue  # already reported
        for key in entity:
            if key not in ENTITY_KEYS:
                problems.append(f"{entity_id}: unknown field {key}")
        if entity.get("group") not in GROUPS:
            problems.append(f"{entity_id}: unknown group")
        if entity.get("value") not in VALUES:
            problems.append(f"{entity_id}: value must be " + ", ".join(VALUES))
        if "no_icon" in entity and not isinstance(entity.get("no_icon"), bool):
            problems.append(f"{entity_id}: no_icon must be true or false")
        if entity.get("no_icon") is not True and not (
            _text(entity.get("icon"), 400)
            and _ICON_RE.fullmatch(entity.get("icon", ""))
        ):
            problems.append(
                f"{entity_id}: icon must be one SVG path for a 24 by 24 grid"
            )
        _check_tags(entity, problems)
        for alias in [entity_id] + [
            a for a in _list_of(entity.get("aliases")) if isinstance(a, str)
        ]:
            if alias in names and names[alias] != entity_id:
                problems.append(
                    f"{entity_id}: alias {alias} already belongs to {names[alias]}"
                )
            names[alias] = entity_id
        for product_id in _list_of(entity.get("products")):
            product = _get(products_by_id, product_id)
            if product is None or product.get("role") != entity_id:
                problems.append(
                    f"{entity_id}: product {product_id} is missing or has "
                    "another role"
                )
        _check_stops(entity, weakness_groups, problems)

    # the products on their own
    repos = {}  # every repo in lower case and its product
    for product in products:
        product_id = product.get("id")
        if not (isinstance(product_id, str) and product_id in ids):
            continue
        for key in product:
            if key not in PRODUCT_KEYS:
                problems.append(f"{product_id}: unknown field {key}")
        role_id = product.get("role")
        role = _get(entities_by_id, role_id)
        if role is None:
            problems.append(f"{product_id}: unknown role")
        elif product_id not in _list_of(role.get("products")):
            problems.append(
                f"{product_id}: not listed under products of {role_id}"
            )
        for image in _list_of(product.get("image")):
            if not (isinstance(image, str) and _IMAGE_RE.fullmatch(image)):
                problems.append(
                    f"{product_id}: image {image} must be a lower case image "
                    "name without a tag"
                )
            elif image != product_id and image in products_by_id:
                # the systems of that product would be judged by the wrong
                # CVEs, and look clean
                problems.append(
                    f"{product_id}: image {image} belongs to the product "
                    f"{image}"
                )
        for cpe in _list_of(product.get("cpe")):
            if not (isinstance(cpe, str) and _CPE_RE.fullmatch(cpe)):
                problems.append(f"{product_id}: cpe {cpe} must be vendor:product")
        # A product may carry many cpe names (Microsoft Office has 17), but
        # one system in a lookup may name at most MAX_PRODUCTS of them. The
        # lookup limit and this checker read the same constant, so a shipped
        # product can never be refused by a lookup.
        cpes = [cpe for cpe in _list_of(product.get("cpe"))
                if isinstance(cpe, str)]
        if len(cpes) > MAX_PRODUCTS:
            problems.append(
                f"{product_id}: {len(cpes)} cpe names, more than the "
                f"{MAX_PRODUCTS} one system may carry"
            )
        # order: an optional number, a tie-break only (a consumer shows a
        # product's releases newest first with it); used when everything
        # else is equal, never on its own
        if "order" in product:
            order = product.get("order")
            if isinstance(order, bool) or not isinstance(order, (int, float)):
                problems.append(
                    f"{product_id}: order must be a number or be left out"
                )
        if "versions" in product:
            _check_versions(product.get("versions"), product_id, problems)
        _check_repos(product, repos, problems)
        _check_tags(product, problems)
        # the aliases of a product: unique across entities and products.
        # The product's own id is not one of them: the Docker and Kubernetes
        # products have always shared their id with an entity alias.
        for alias in _list_of(product.get("aliases")):
            if not isinstance(alias, str):
                continue
            if alias in names and names[alias] != product_id:
                problems.append(
                    f"{product_id}: alias {alias} already belongs to "
                    f"{names[alias]}"
                )
            names[alias] = product_id
        # cpe_not: the similar snapshot names left out on purpose, each
        # with a reason. check-products reads it; here only the shape.
        cpe_not = product.get("cpe_not")
        own_cpes = {c for c in _list_of(product.get("cpe"))
                    if isinstance(c, str)}
        if cpe_not is not None:
            if not isinstance(cpe_not, list):
                problems.append(f"{product_id}: cpe_not must be a list")
            else:
                for entry in cpe_not:
                    entry = _dict_of(entry)
                    cpe = entry.get("cpe")
                    reason = entry.get("reason")
                    label = f"{product_id}: cpe_not"
                    if not (isinstance(cpe, str) and _CPE_RE.fullmatch(cpe)):
                        problems.append(
                            f"{label}: cpe {cpe!r} must be vendor:product"
                        )
                    elif cpe in own_cpes:
                        problems.append(
                            f"{label}: {cpe} is also listed under cpe"
                        )
                    if not _text(reason, 140):
                        problems.append(
                            f"{label}: {cpe} needs a reason, up to 140 "
                            "characters"
                        )

    # the examples, run through the stops rules of this module
    for entity in entities:
        entity_id = entity.get("id")
        if not (isinstance(entity_id, str) and entity_id in ids):
            continue
        stops = entity.get("stops")
        for example in _list_of(entity.get("examples")):
            example = _dict_of(example)
            target = example.get("on")
            if not isinstance(target, str) or target not in all_ids:
                problems.append(
                    f"{entity_id}: example on {target}, which does not exist"
                )
                continue
            flaw = _dict_of(example.get("flaw"))
            holds = bool(stops) and _holds_stops(
                stops, flaw.get("cwe"), target, entities_by_id,
                products_by_id, weakness_groups,
            )
            if holds != bool(example.get("held")):
                problems.append(
                    f"{entity_id}: example CWE-{flaw.get('cwe')} on {target} "
                    f"should be {'held' if holds else 'not held'}"
                )


def _check_stops(entity, weakness_groups, problems):
    entity_id = entity.get("id")
    stops = entity.get("stops")
    if stops is None:
        return
    stops = _dict_of(stops)
    for key in stops:
        if key not in STOPS_KEYS:
            problems.append(f"{entity_id}: unknown field stops.{key}")
    why = stops.get("why")
    if not _text(why, 70) or (isinstance(why, str) and why.endswith(".")):
        problems.append(
            f"{entity_id}: stops.why: up to 70 characters, no full stop"
        )
    if not _text(entity.get("does"), 140):
        problems.append(
            f"{entity_id}: does: one or two short sentences, up to 140 characters"
        )
    if "weakness" in stops:
        groups = _dict_of(weakness_groups)
        if _get(groups, stops.get("weakness")) is None:
            problems.append(
                f"{entity_id}: unknown weakness group {stops.get('weakness')}"
            )
    if "in_front" not in _list_of(entity.get("traits")):
        problems.append(
            f"{entity_id}: something that stops flaws needs the trait in_front"
        )
    examples = [
        item for item in _list_of(entity.get("examples")) if isinstance(item, dict)
    ]
    held_any = any(bool(item.get("held")) for item in examples)
    if len(examples) < 2 or not held_any:
        problems.append(
            f"{entity_id}: needs at least two examples, one of them held"
        )
    if len(stops) > 1 and held_any and not any(
        not bool(item.get("held")) for item in examples
    ):
        problems.append(f"{entity_id}: needs an example that is not held")


# --------------------------------------------------------------- parsers

def _check_condition(condition, where, problems):
    condition = _dict_of(condition)
    for key in condition:
        if key not in _CONDITION_KEYS:
            problems.append(f"{where}: unknown field condition.{key}")
    if not _is_path(condition.get("path")):
        problems.append(f"{where}: condition path is not a plain path")
    if "in" in condition and not isinstance(condition.get("in"), list):
        problems.append(f"{where}: condition in must be a list")
    if "contains" in condition and not isinstance(condition.get("contains"), str):
        problems.append(f"{where}: condition contains must be a string")


def _check_conditions(value, where, problems):
    if not isinstance(value, list):
        problems.append(f"{where}: must be a list")
        return
    for index, condition in enumerate(value):
        _check_condition(condition, f"{where}[{index}]", problems)


def _check_parsers(parsers, problems):
    for index, parser in enumerate(parsers):
        parser = _dict_of(parser)
        where = f"parser {index}"
        parser_id = parser.get("id")
        if isinstance(parser_id, str) and parser_id:
            where = f"parser {parser_id}"
        for key in parser:
            if key not in _PARSER_KEYS:
                problems.append(f"{where}: unknown field {key}")
        if not _text(parser.get("name"), 100):
            problems.append(f"{where}: name must be a short text")
        if parser.get("format") not in ("json", "yaml"):
            problems.append(f"{where}: format must be json or yaml")
        if not _is_path(parser.get("title")):
            problems.append(f"{where}: title is not a plain path")
        detect = parser.get("detect")
        if not isinstance(detect, list) or not all(_is_path(item) for item in detect):
            problems.append(f"{where}: detect must be a list of plain paths")

        systems = parser.get("systems")
        if systems is not None:
            systems = _dict_of(systems)
            for key in systems:
                if key not in _SYSTEMS_KEYS:
                    problems.append(f"{where}: unknown field systems.{key}")
            for field in ("each", "id", "name", "version", "cpe"):
                if field in systems and not _is_path(systems.get(field)):
                    problems.append(
                        f"{where}: systems.{field} is not a plain path"
                    )
            for field in ("product", "role"):
                if field in systems:
                    items = systems.get(field)
                    if not isinstance(items, list) or not all(
                        _is_path(item) for item in items
                    ):
                        problems.append(
                            f"{where}: systems.{field} must be a list of plain paths"
                        )
            for field in ("skip", "only"):
                if field in systems:
                    _check_conditions(systems.get(field), f"{where}: systems.{field}", problems)
            if "roles" in systems and not isinstance(systems.get("roles"), dict):
                problems.append(f"{where}: systems.roles must be an object")
            if "value" in systems:
                value = _dict_of(systems.get("value"))
                for key in value:
                    if key not in _VALUE_KEYS:
                        problems.append(f"{where}: unknown field systems.value.{key}")
                if "highest_of" in value and not isinstance(value.get("highest_of"), list):
                    problems.append(
                        f"{where}: systems.value.highest_of must be a list"
                    )
            if "runs_on" in systems:
                runs_on = systems.get("runs_on")
                if not isinstance(runs_on, list):
                    problems.append(f"{where}: systems.runs_on must be a list")
                else:
                    for run_index, run in enumerate(runs_on):
                        run = _dict_of(run)
                        for key in run:
                            if key not in _RUNS_ON_KEYS:
                                problems.append(
                                    f"{where}: unknown field systems.runs_on[{run_index}].{key}"
                                )
                        _check_condition(run.get("when"), f"{where}: runs_on[{run_index}].when", problems)

        internet = parser.get("internet")
        if internet is not None:
            internet = _dict_of(internet)
            for key in internet:
                if key not in _INTERNET_KEYS:
                    problems.append(f"{where}: unknown field internet.{key}")
            for field in ("each", "id"):
                if field in internet and not _is_path(internet.get(field)):
                    problems.append(f"{where}: internet.{field} is not a plain path")
            if "when" in internet:
                _check_conditions(internet.get("when"), f"{where}: internet.when", problems)

        links = parser.get("links")
        if links is not None:
            if not isinstance(links, list):
                problems.append(f"{where}: links must be a list")
            else:
                for link_index, link in enumerate(links):
                    link = _dict_of(link)
                    for key in link:
                        if key not in _LINK_KEYS:
                            problems.append(
                                f"{where}: unknown field links[{link_index}].{key}"
                            )
                    for field in ("each", "from", "to"):
                        if field in link and not _is_path(link.get(field)):
                            problems.append(
                                f"{where}: links[{link_index}].{field} is not a plain path"
                            )
                    for field in ("only", "when"):
                        if field in link:
                            _check_conditions(
                                link.get(field),
                                f"{where}: links[{link_index}].{field}",
                                problems,
                            )


# --------------------------------------------------------------- places

def _check_pattern_list(patterns, where, problems):
    """A non-empty list of regexes, every one of them compiling."""
    if not isinstance(patterns, list) or not patterns:
        problems.append(f"{where}: patterns must be a non-empty list")
        return
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern:
            problems.append(f"{where}: patterns must be non-empty text")
            continue
        try:
            re.compile(pattern, re.I)
        except re.error:
            problems.append(f"{where}: a pattern does not compile")


def _check_table_rows(rows, where, problems):
    """The kinds or the jobs list: ids, names and compiling patterns.
    Returns the ids found."""
    ids = set()
    for index, row in enumerate(_list_of(rows)):
        row = _dict_of(row)
        label = f"{where} {index}"
        row_id = row.get("id")
        if not (isinstance(row_id, str)
                and _KIND_JOB_ID_RE.fullmatch(row_id)
                and len(row_id) <= 24):
            problems.append(
                f"{label}: id must be lower case letters, digits, _ or -"
            )
            continue
        if row_id in ids:
            problems.append(f"{label}: id {row_id} is used twice")
            continue
        ids.add(row_id)
        for key in row:
            if key not in ("id", "name", "patterns"):
                problems.append(f"{label}: unknown field {key}")
        if not _text(row.get("name"), 40):
            problems.append(f"{label}: name must be a short text")
        _check_pattern_list(row.get("patterns"), label, problems)
    return ids


def _check_places(places, entity_ids, problems):
    """places.json: the kinds, the jobs, the boxes, the role map and the
    name exceptions. Returns the (kind ids, job ids) the layouts can
    use."""
    if places is None:
        return set(), set()
    if not isinstance(places, dict):
        problems.append("places: must be a JSON object")
        return set(), set()
    for key in places:
        if key not in ("kinds", "jobs", "boxes", "roles", "names"):
            problems.append(f"places: unknown field {key}")
    kind_ids = _check_table_rows(places.get("kinds"), "places kind", problems)
    job_ids = _check_table_rows(places.get("jobs"), "places job", problems)
    for row_id in sorted(kind_ids & job_ids):
        problems.append(f"places: {row_id} is both a kind and a job")
    _check_boxes(
        places.get("boxes"), entity_ids, kind_ids | job_ids | {"lib"},
        problems,
    )
    roles = places.get("roles")
    if not isinstance(roles, dict):
        problems.append("places: roles must be an object")
    else:
        for role, kind in roles.items():
            if not isinstance(role, str) or not role:
                problems.append("places: roles must have text keys")
            elif kind not in kind_ids:
                problems.append(
                    f"places: role {role} maps to unknown kind {kind!r}"
                )
    names = places.get("names")
    if not isinstance(names, dict):
        problems.append("places: names must be an object")
    else:
        for key, value in names.items():
            if not isinstance(key, str) or not key.strip():
                problems.append("places: names keys must be non-empty text")
            if not _text(value, 100):
                problems.append(
                    f"places: the name for {key!r} must be a short text"
                )
    return kind_ids, job_ids


def _check_boxes(boxes, entity_ids, usable_kinds, problems):
    """places.json `boxes`: the entity id to the kinds and jobs that can
    stand in its box on the first page. Every key must be an entity id;
    every value a non-empty list of a known kind or job ("lib" is one of
    them, the library kind); no kind twice in one list."""
    if boxes is None:
        return
    if not isinstance(boxes, dict):
        problems.append("places: boxes must be an object")
        return
    for entity_id, kinds in boxes.items():
        if not isinstance(entity_id, str) or entity_id not in entity_ids:
            problems.append(
                f"places: boxes names {entity_id!r}, which is no entity"
            )
            continue
        if not isinstance(kinds, list) or not kinds:
            problems.append(
                f"places: boxes {entity_id} must be a non-empty list"
            )
            continue
        seen = set()
        for kind in kinds:
            if not isinstance(kind, str) or kind not in usable_kinds:
                problems.append(
                    f"places: boxes {entity_id} names {kind!r}, "
                    "which is no kind"
                )
                continue  # an unknown name says nothing about twice
            if kind in seen:
                problems.append(
                    f"places: boxes {entity_id} names {kind!r} twice"
                )
            seen.add(kind)


def _check_does(does, problems):
    """does.json: weakness numbers to the plain words they allow."""
    if does is None:
        return
    if not isinstance(does, dict):
        problems.append("does: must be a JSON object")
        return
    for key, value in does.items():
        if not isinstance(key, str) or not key.isdigit():
            problems.append(f"does: key {key!r} must be a CWE number")
        if not _text(value, 200):
            problems.append(
                f"does: the words for {key!r} must be a short text"
            )


# --------------------------------------------------------------- layouts

def _check_start(start, entity_ids, label, problems):
    """One layout's `start`: the small drawing of where traffic comes in.
    `systems` are the nodes (each an entity `kind`, a unique `id`, a
    `name`); `uses` are the links, each a pair of an `id` or the fixed
    "internet". The checker tests the ids, the kinds, double links and
    links to a system that is not in the drawing."""
    if start is None:
        return
    if not isinstance(start, dict):
        problems.append(f"{label}: start must be an object")
        return
    for key in start:
        if key not in ("systems", "uses"):
            problems.append(f"{label}: start has unknown field {key}")
    systems = start.get("systems")
    uses = start.get("uses")
    sys_ids = set()
    if systems is not None:
        if not isinstance(systems, list):
            problems.append(f"{label}: start.systems must be a list")
        else:
            for index, system in enumerate(systems):
                system = _dict_of(system)
                item = f"{label}: start system {index}"
                for key in system:
                    if key not in ("id", "kind", "name"):
                        problems.append(f"{item}: unknown field {key}")
                sys_id = system.get("id")
                if not (isinstance(sys_id, str) and _ID_RE.fullmatch(sys_id)):
                    problems.append(
                        f"{item}: id must be lower case letters, digits and _"
                    )
                elif sys_id == "internet":
                    problems.append(
                        f"{item}: internet is fixed and is not listed"
                    )
                elif sys_id in sys_ids:
                    problems.append(f"{item}: id {sys_id} is used twice")
                else:
                    sys_ids.add(sys_id)
                kind = system.get("kind")
                if not (isinstance(kind, str) and kind in entity_ids):
                    problems.append(
                        f"{item}: kind {kind!r} is not an entity id"
                    )
                if not _text(system.get("name"), 40):
                    problems.append(f"{item}: name must be a short text")
    if uses is not None:
        if not isinstance(uses, list):
            problems.append(f"{label}: start.uses must be a list")
        else:
            seen = set()
            for index, link in enumerate(uses):
                item = f"{label}: start use {index}"
                if not isinstance(link, list) or len(link) != 2:
                    problems.append(f"{item}: must be a pair of two ids")
                    continue
                first, second = link
                known = True
                for end in (first, second):
                    if not (
                        isinstance(end, str)
                        and (end == "internet" or end in sys_ids)
                    ):
                        problems.append(
                            f"{item}: {end!r} is not internet or a system "
                            "of this start"
                        )
                        known = False
                if not known:
                    continue
                pair = tuple(sorted((first, second)))
                if pair in seen:
                    problems.append(
                        f"{item}: the link {first} to {second} is drawn twice"
                    )
                seen.add(pair)


def _check_layouts(layouts, kind_ids, job_ids, entity_ids, problems):
    """layouts.json: the pictures of a typical setup. Every value an
    accepts names must exist, and in one layout it belongs to one place
    only. A layout may carry a `start`: the small drawing of where the
    traffic comes in and what it reaches."""
    if layouts is None:
        return
    if not isinstance(layouts, list):
        problems.append("layouts: must be a JSON list")
        return
    usable_kinds = kind_ids | job_ids | {"lib"}
    seen_ids = set()
    for index, layout in enumerate(layouts):
        layout = _dict_of(layout)
        label = f"layout {index}"
        layout_id = layout.get("id")
        if not (isinstance(layout_id, str) and _ID_RE.fullmatch(layout_id)):
            problems.append(
                f"{label}: id must be lower case letters, digits and _"
            )
        elif layout_id in seen_ids:
            problems.append(f"{label}: id {layout_id} is used twice")
        else:
            seen_ids.add(layout_id)
        for key in layout:
            if key not in ("id", "name", "top", "use", "by", "rows", "start"):
                problems.append(f"{label}: unknown field {key}")
        if not _text(layout.get("name"), 40):
            problems.append(f"{label}: name must be a short text")
        if not _text(layout.get("top"), 100):
            problems.append(f"{label}: top must be a short text")
        use = layout.get("use")
        if use is not None and not _text(use, 100):
            problems.append(f"{label}: use must be null or a short text")
        _check_start(layout.get("start"), entity_ids, label, problems)
        by = layout.get("by")
        if by not in ("kind", "way"):
            problems.append(f"{label}: by must be kind or way")
            continue  # the accepts cannot be checked without it
        allowed = usable_kinds if by == "kind" else set(WAY_VALUES)
        rows = layout.get("rows")
        if not isinstance(rows, list) or not rows:
            problems.append(f"{label}: rows must be a non-empty list")
            continue
        seen_values = set()
        for row_index, row in enumerate(rows):
            row_label = f"{label} row {row_index}"
            if not isinstance(row, list) or not row:
                problems.append(f"{row_label}: must be a non-empty list")
                continue
            for cell_index, cell in enumerate(row):
                cell = _dict_of(cell)
                cell_label = f"{row_label} cell {cell_index}"
                for key in cell:
                    if key not in ("name", "accepts", "size"):
                        problems.append(f"{cell_label}: unknown field {key}")
                if not _text(cell.get("name"), 100):
                    problems.append(f"{cell_label}: name must be a short text")
                size = cell.get("size")
                if (
                    not isinstance(size, int)
                    or isinstance(size, bool)
                    or not 1 <= size <= 3
                ):
                    problems.append(f"{cell_label}: size must be 1, 2 or 3")
                accepts = cell.get("accepts")
                if not isinstance(accepts, list) or not accepts:
                    problems.append(
                        f"{cell_label}: accepts must be a non-empty list"
                    )
                    continue
                for value in accepts:
                    if not isinstance(value, str):
                        problems.append(f"{cell_label}: accepts must be text")
                        continue
                    if value not in allowed:
                        problems.append(
                            f"{cell_label}: {value} is not a known "
                            f"{'kind' if by == 'kind' else 'way'}"
                        )
                    if value in seen_values:
                        problems.append(
                            f"{cell_label}: {value} belongs to another place "
                            "in this layout"
                        )
                    seen_values.add(value)


# --------------------------------------------------------------- the served body

# The keys GET /environment serves, in order. The kinds, jobs and roles
# of places.json stay inside the library; the page sees only `places`,
# the served map of entity id to the kinds that fit its box.
SERVED_KEYS = (
    "decision", "weakness_groups", "entities", "products", "parsers",
    "layouts", "places", "does",
)

# The fields an entity carries for the checker alone: they are dropped
# from the served body, so the answer (and with it the ETag and the
# exported environment file) stays what it was before the field existed.
_UNSERVED_ENTITY_FIELDS = ("no_icon",)


def _served_places(data):
    """The `places` of the served body: for each entity id of
    entities.json, its line in the boxes table of places.json, else the
    one kind of its role, else no key. In the order of the entities."""
    places = _dict_of(data.get("places"))
    boxes = _dict_of(places.get("boxes"))
    roles = _dict_of(places.get("roles"))
    out = {}
    for entity in _list_of(data.get("entities")):
        if not isinstance(entity, dict):
            continue
        entity_id = entity.get("id")
        if not isinstance(entity_id, str) or not entity_id:
            continue
        line = boxes.get(entity_id)
        if isinstance(line, list):
            out[entity_id] = line
            continue
        role_kind = roles.get(entity_id)
        if isinstance(role_kind, str) and role_kind:
            out[entity_id] = [role_kind]
    return out


def served(data):
    """The GET /environment body: the contract's keys, in order."""
    data = _dict_of(data)
    body = {key: data.get(key) for key in SERVED_KEYS}
    body["places"] = _served_places(data)
    entities = body["entities"]
    if isinstance(entities, list):
        body["entities"] = [
            {
                key: value
                for key, value in entity.items()
                if key not in _UNSERVED_ENTITY_FIELDS
            }
            if isinstance(entity, dict)
            else entity
            for entity in entities
        ]
    return body


def version_forms(data):
    """{cpe name: the product's `versions` field} for every product that
    carries one, so the lookup can tell a version in a form the data does not
    use (a maybe, never a "no") from one it can judge. A cpe name a second
    product also lists keeps the first product's field."""
    out = {}
    for product in _list_of((data or {}).get("products")):
        if not isinstance(product, dict):
            continue
        versions = product.get("versions")
        if not isinstance(versions, dict) or not versions:
            continue
        for cpe in _list_of(product.get("cpe")):
            if isinstance(cpe, str) and cpe and cpe not in out:
                out[cpe] = versions
    return out


def _spell_names(spelling, groups):
    """The (name, group id) pairs of a spelling table that add something to
    the file's `groups`: both texts, neither empty. `spelling` is {name:
    group id} as `store.load_spelling` gives it, or anything else.

    The file decides. A snapshot may be older than the file, so a name the
    file has in a `same` group by now, and a `see` id, are left out here,
    and a group whose id the file has in a `same` group goes to that group:
    no name ever stands in two groups."""
    if not spelling:
        return ()
    same_of = {}
    see_ids = set()
    for group in groups:
        group = _dict_of(group)
        if isinstance(group.get("same"), list):
            for name in [group.get("id"), *group["same"]]:
                same_of[name] = group.get("id")
        else:
            see_ids.add(group.get("id"))
    found = []
    for name, gid in spelling.items():
        if not (
            isinstance(name, str) and name
            and isinstance(gid, str) and gid
        ):
            continue
        if name in same_of or name in see_ids or gid in see_ids:
            continue
        found.append((name, same_of.get(gid, gid)))
    return found


def joined_maps(data, spelling=None):
    """The joined groups as the maps the lookup and the search use:

    - ``same_of``: {product id: its group id} for every name of a ``same``
      group, the group id included, so any asked name widens to the group;
    - ``members``: {group id: every name of the group, the id first};
    - ``see_of``: {see id: its targets}, one way, from the id only;
    - ``names``: every id named anywhere in the file, so an asked id the
      group knows is never an ``unknown_product`` even without a snapshot.

    Only well-formed groups count; ``check`` has already refused the rest.

    ``spelling`` is the snapshot's spelling table as {name: group id}
    (``store.load_spelling``), or None: the groups the spelling rule makes
    are added to the file's ones - a name of a group the file knows joins
    that group, a new group joins its names - and the file's ``see``
    groups are untouched. The table is read once per snapshot and kept by
    the caller, not read at every request.
    """
    groups = _list_of(_dict_of((data or {}).get("joined")).get("joined"))
    same_of = {}
    members = {}
    see_of = {}
    names = set()
    for group in groups:
        group = _dict_of(group)
        gid = group.get("id")
        if not isinstance(gid, str) or not gid:
            continue
        names.add(gid)
        if isinstance(group.get("same"), list):
            all_names = [gid]
            for name in group["same"]:
                if isinstance(name, str) and name:
                    all_names.append(name)
                    names.add(name)
            members[gid] = all_names
            for name in all_names:
                same_of[name] = gid
        if isinstance(group.get("see"), list):
            targets = [n for n in group["see"] if isinstance(n, str) and n]
            see_of[gid] = targets
            for name in targets:
                names.add(name)
    for name, gid in _spell_names(spelling, groups):
        all_names = members.setdefault(gid, [gid])
        if name not in all_names:
            all_names.append(name)
        same_of[name] = gid
        names.add(name)
        names.add(gid)
    return {
        "same_of": same_of,
        "members": members,
        "see_of": see_of,
        "names": names,
    }


def merged_groups(data, spelling=None):
    """The joined groups as one list, the file's and the snapshot's
    spelling rule's merged: every ``same`` group of the file in the file's
    order, with the names the rule added at the end of its ``same`` list;
    every ``see`` group as it is; then the new groups the rule made, by
    id. ``spelling`` is the snapshot's spelling table as {name: group id}
    (``store.load_spelling``) or None. The export writes this list, each
    group with its ``cves``; the lookup and the search read the same
    groups through ``joined_maps``. Every id stands once and every name
    stands in at most one ``same`` group, so a reader that refuses a file
    with either twice takes this one."""
    file_groups = _list_of(_dict_of((data or {}).get("joined")).get("joined"))
    by_gid = {}
    for name, gid in _spell_names(spelling, file_groups):
        by_gid.setdefault(gid, []).append(name)
    out = []
    file_gids = set()
    for group in file_groups:
        group = _dict_of(group)
        gid = group.get("id")
        file_gids.add(gid)
        if isinstance(group.get("same"), list):
            same = list(group["same"])
            known = {gid, *same}
            added = sorted(
                name for name in by_gid.get(gid, ()) if name not in known
            )
            out.append({"id": gid, "same": same + added})
        else:
            out.append({"id": gid, "see": list(group.get("see") or [])})
    for gid in sorted(set(by_gid) - file_gids):
        names = sorted(set(by_gid[gid]))
        out.append({"id": gid, "same": [n for n in names if n != gid]})
    return out


# --------------------------------------------------------------- the version

_cache = None


def load_environment():
    """The shipped data, read and checked once; EnvironmentDataError on a mistake."""
    global _cache
    if _cache is None:
        data, problems = read_files(shipped_dir())
        problems = problems + check(data)
        if problems:
            raise EnvironmentDataError("\n".join(problems))
        _cache = data
    return _cache


def _canonical_body(data):
    """The exact bytes the answer is served as, so the ETag matches them."""
    return json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def version(data):
    """A version text of the environment data: the sha256 of its canonical
    JSON. The API turns it into the ETag of GET /environment."""
    return hashlib.sha256(_canonical_body(data)).hexdigest()


def counts(data):
    """The numbers of the "are fine" line: entities, products, rows, parsers."""
    data = _dict_of(data)
    decision = _dict_of(data.get("decision"))
    rows = decision.get("rows")
    return (
        len(_list_of(data.get("entities"))),
        len(_list_of(data.get("products"))),
        len(_list_of(rows)),
        len(_list_of(data.get("parsers"))),
    )


def tag_hints(data):
    """The tags used only once, as hints: a tag alone on one entry is not
    an error, but sharing it with a kindred entry (or dropping it) is worth
    a thought. Only well-formed tags count; the errors are already in
    `check`."""
    data = _dict_of(data)
    counts = {}
    for item in (
        _list_of(data.get("entities")) + _list_of(data.get("products"))
    ):
        item = _dict_of(item)
        for tag in _list_of(item.get("tags")):
            if isinstance(tag, str) and _TAG_RE.fullmatch(tag):
                counts[tag] = counts.get(tag, 0) + 1
    return [
        f"hint: the tag {tag!r} is used once"
        for tag in sorted(counts) if counts[tag] == 1
    ]