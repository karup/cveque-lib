"""The search box of the environment: find an entity or a product by the
name, an alias or a tag a person types.

The rules, in order, each better than the one after it:

1. the query equal to a whole name, alias or tag;
2. the query at the beginning of a whole name, alias or tag;
3. the query at the beginning of a word inside one ("netw" finds "SAP
   NetWeaver", "sql" finds "SQL Server");
4. one typing error, for a query of 5 letters or more, ranked last.

Parts inside a word never count, so "ai" is not in "email" and "ad" is
not in "load"; "server" is not in "fileserver". Text in brackets in a
name counts as a name of its own, so "Web filter (WAF)" is found as "waf"
and "Sign-in (IAM)" as "iam". Several words must all match, and they may
match in different fields of the same entry ("git self-hosted" finds the
product that is tagged both).

Within one rank the order is: a product whose own name or alias is equal
to the query first (the concrete thing a person meant), then the
entities, then the other products; a name match before an alias match,
which comes before a tag match; then the name. A query that matches
nothing finds nothing; that is an honest answer, never a guess.
"""

import re

# The fields a query can match on, best first: the name, then the
# aliases, then the tags.
_FIELDS = ("name", "aliases", "tags")

_BRACKET_RE = re.compile(r"[(\[]([^)]+)[)]")


def entries(data):
    """The searchable entries of the environment data: the entities and
    the products, each as {"id", "name", "type", "order", "terms"}. Products
    come first, so a product and an entity of the same name keep that
    order. `order` is the product's optional tie-break number, None for an
    entity."""
    data = data if isinstance(data, dict) else {}
    out = []
    for kind, items in (("product", data.get("products")),
                        ("entity", data.get("entities"))):
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            item_id = item.get("id")
            name = item.get("name")
            if not (isinstance(item_id, str) and isinstance(name, str)):
                continue
            order = item.get("order")
            if isinstance(order, bool) or not isinstance(order, (int, float)):
                order = None
            out.append({
                "id": item_id,
                "name": name,
                "type": kind,
                "order": order,
                "terms": _terms(item),
            })
    return out


def _terms(entry):
    """The lower case strings of one entry a query can match on, each as
    (field index, term): the name (and the text in its brackets, which is
    a name of its own), the aliases and the tags."""
    out = []
    for index, field in enumerate(_FIELDS):
        values = entry.get(field)
        if field == "name":
            values = [values] if isinstance(values, str) else []
        if not isinstance(values, list):
            continue
        for value in values:
            if not (isinstance(value, str) and value):
                continue
            low = value.lower()
            out.append((index, low))
            if field == "name":
                # "Web filter (WAF)" also answers to "waf"
                for piece in _BRACKET_RE.findall(value):
                    piece = piece.strip().lower()
                    if piece:
                        out.append((index, piece))
    return out


def _words(text):
    """The lower case words of a text, split on anything that is not a
    letter or a digit."""
    return [w for w in re.split(r"[^a-z0-9]+", text) if w]


def _within_one(a, b):
    """True when `a` and `b` are within one editing step: one typing
    error, which is a wrong letter, a missing or an extra letter, or two
    neighbours swapped ("ubunut" for "ubuntu"). The rows are kept to one
    plus the one before it, so a long text costs little."""
    if abs(len(a) - len(b)) > 1:
        return False
    prev2 = None
    previous = list(range(len(b) + 1))
    for index, char_a in enumerate(a, 1):
        current = [index]
        best = index
        for other, char_b in enumerate(b, 1):
            value = min(
                previous[other] + 1, current[other - 1] + 1,
                previous[other - 1] + (char_a != char_b),
            )
            if (
                prev2 is not None and index > 1 and other > 1
                and char_a == b[other - 2] and a[index - 2] == char_b
            ):
                value = min(value, prev2[other - 2] + 1)
            current.append(value)
            if value < best:
                best = value
        if best > 1:
            return False
        prev2 = previous
        previous = current
    return previous[-1] <= 1


def _rank_as_is(term, word):
    """The rank of one word against one term as it is: 0 equal, 1 at the
    beginning of the term, 2 at the beginning of a word inside the term,
    3 one typing error (a word of 5 letters or more); None when it does
    not match. A part inside a word never counts."""
    if term == word:
        return 0
    if term.startswith(word):
        return 1
    for part in _words(term):
        if part.startswith(word):
            return 2
    if len(word) >= 5 and _within_one(word, term):
        return 3
    return None


def _word_rank(term, word):
    """The best rank of one word against one term. A hyphen or a dot in
    the query stands for a space, so "site-to-site" finds the entry tagged
    "site to site" and "self-hosted" the one tagged "self hosted"; the
    word as it is is tried first, so an exact name like "pan-os" keeps
    its equal rank and a dotted name like "next.js" its own."""
    best = _rank_as_is(term, word)
    spaced = re.sub(r"[^a-z0-9]+", " ", word).strip()
    if spaced and spaced != word:
        alt = _rank_as_is(term, spaced)
        if alt is not None and (best is None or alt < best):
            best = alt
    return best


def _entry_rank(words, terms, whole=None):
    """The best (rank, field) of one entry for the query words, or None
    when any word matches nothing. Every word must match some term of
    the entry, and the words may match in different fields; the entry's
    rank is the weakest word's, its field the weakest word's field (the
    name before the alias before the tag).

    When the whole query, as one phrase, is equal to one of the entry's
    terms, that lifts the entry's rank to the phrase's: "python library"
    finds the Library entity, whose tag is "python library", ahead of a
    product that merely carries "python" and "library" as two tags."""
    worst = None
    for word in words:
        word_best = None
        for field, term in terms:
            rank = _word_rank(term, word)
            if rank is None:
                continue
            candidate = (rank, field)
            if word_best is None or candidate < word_best:
                word_best = candidate
        if word_best is None:
            return None
        if (
            worst is None
            or word_best[0] > worst[0]
            or (word_best[0] == worst[0] and word_best[1] < worst[1])
        ):
            worst = word_best
    if whole is not None and len(words) > 1:
        for field, term in terms:
            rank = _rank_as_is(term, whole)
            if rank is None:
                continue
            candidate = (rank, field)
            if worst is None or candidate < worst:
                worst = candidate
    return worst


def search(data, query):
    """The environment entries (entities and products) the query finds,
    best first. See the module docstring for the rules. Each result is
    {"id", "name", "type"} with type "product" or "entity"."""
    if not isinstance(query, str):
        return []
    # the query splits on whitespace, so a hyphenated or dotted token
    # ("pan-0s", "next.js") stays one piece for the equal, prefix and
    # typing-error rules; the terms split on non-alphanumerics for the
    # word-start rule
    words = query.lower().split()
    if not words:
        return []
    whole = " ".join(words)
    ranked = []
    for entry in entries(data):
        rank = _entry_rank(words, entry["terms"], whole)
        if rank is not None:
            ranked.append((rank, entry))

    def key(pair):
        (rank, field), entry = pair
        is_product = entry["type"] == "product"
        # a product whose own name or alias is equal to the whole query
        # comes first (the concrete thing a person meant, "Active
        # Directory" for "active directory"); then the entities; then the
        # other products
        exact = is_product and any(
            f in (0, 1) and t == whole for f, t in entry["terms"]
        )
        group = 0 if exact else (2 if is_product else 1)
        # the order number is a tie-break only, used when the rank, the
        # group and the field are all equal, so the Windows releases come
        # newest first; an entry without one keeps the name order
        order = entry["order"]
        order = 0 if order is None else order
        return (rank, group, field, order, entry["name"].lower())

    ranked.sort(key=key)
    return [
        {"id": entry["id"], "name": entry["name"], "type": entry["type"]}
        for _rank, entry in ranked
    ]