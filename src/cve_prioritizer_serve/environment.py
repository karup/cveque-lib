"""The environment data the page needs, and the checks on it.

The shipped files live next to this module, in ``environment/``: the CISA
decision table (``decision.json``), the entities, products and weakness
groups (``entities.json``) and the file parsers (``parsers/*.json``).

``load_environment()`` reads and checks them once at start; a mistake in a
shipped file stops the start with a clear message. ``check(data)`` holds
every rule of the prototype's ``check.mjs``, all problems at once, and never
raises for odd input. ``GET /environment`` serves the same content with an
ETag; ``environment_response()`` builds that answer, 304 included.
"""

import hashlib
import json
import re
from pathlib import Path

from starlette.responses import Response

# --------------------------------------------------------------- the rules

TRAITS = (
    "in_front", "passes_traffic", "part_of_host", "answers_web",
    "admin_only", "holds_data", "patched_by_provider",
)
VALUES = ("low", "medium", "high", "very high")
GROUPS = ("net", "guard", "run", "app", "data", "dev", "ops")

ENTITY_KEYS = frozenset({
    "id", "name", "group", "aliases", "does", "value", "traits", "stops",
    "examples", "goes_with", "products", "icon",
})
PRODUCT_KEYS = frozenset({"id", "name", "role", "image", "traits", "goes_with", "cpe"})
STOPS_KEYS = frozenset({"target_answers_web", "weakness", "why"})

_ID_RE = re.compile(r"[a-z][a-z0-9_]{1,23}")
_ICON_RE = re.compile(r"[MmLlHhVvCcSsQqAaZz0-9 .,\-]+")
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.\-]*")
_CPE_RE = re.compile(r"[a-z0-9_.\-]+:[a-z0-9_.\-]+")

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
        "parsers": parsers,
    }
    return data, problems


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
    _check_parsers(_list_of(data.get("parsers")), problems)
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
        if entity_id != "linux" and not (
            _text(entity.get("icon"), 400)
            and _ICON_RE.fullmatch(entity.get("icon", ""))
        ):
            problems.append(
                f"{entity_id}: icon must be one SVG path for a 24 by 24 grid"
            )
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
        for cpe in _list_of(product.get("cpe")):
            if not (isinstance(cpe, str) and _CPE_RE.fullmatch(cpe)):
                problems.append(f"{product_id}: cpe {cpe} must be vendor:product")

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


# --------------------------------------------------------------- serving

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


def _body_and_etag(data):
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return body, '"' + hashlib.sha256(body).hexdigest() + '"'


def _etag_matches(header, etag):
    """If-None-Match: "*" or a list of etags, one of them ours."""
    if not isinstance(header, str):
        return False
    for candidate in header.split(","):
        candidate = candidate.strip()
        if candidate.startswith(("W/", "w/")):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def environment_response(headers):
    """The GET /environment answer: 304 on a matching If-None-Match, else the
    data with its ETag. Cache-Control is set by the app's middleware."""
    body, etag = _body_and_etag(load_environment())
    base = {"ETag": etag}
    if _etag_matches(headers.get("if-none-match"), etag):
        return Response(status_code=304, headers=base)
    return Response(content=body, media_type="application/json", headers=base)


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