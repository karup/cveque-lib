"""One product under two spellings: the rule that joins them.

The public records file one product under several names that differ only
in signs, in the maker's own name, or in filler words: `cisco:ios` and
`cisco:cisco_ios`, `trend_micro:trend_micro_antivirus` and
`trendmicro:antivirus`. A person who picks one name misses the CVEs of
the other. The rule here works out the two keys of every product name of
a snapshot and groups the names whose maker key AND product key are
equal; the refresh keeps the groups in the snapshot (the `spelling`
table), and every reader merges them with the file's groups through
`environment.joined_maps` / `environment.merged_groups`.

The rule is exact and cheap: two keys per name, one pass over the
products, no reading of the CVE data and nothing to tune per product.
The hand-written groups of `joined.json` decide first (a name of two or
more of their `same` groups is never joined, the file decided), their
`see` ids stay out of the rule entirely, and their `apart` pairs are
never put in one group by the rule.

A name joins nothing when its key loses its letters: an empty key, or a
key with no a-z letter at all (a name in another alphabet), stands alone.
"""

import re

# The words that say what a maker is, not a part of its name: they fall
# out of the maker's words, so "juniper networks" and "juniper" are one
# maker. "software", "technologies", "networks", "systems", "project" and
# "team" are among them, and so are the short Latin forms of the company
# words.
_MAKER_WORDS_TO_DROP = frozenset({
    "inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "company",
    "limited", "ag", "sa", "bv", "b", "v", "srl", "plc", "the",
    "software", "foundation", "technologies", "networks", "systems",
    "project", "team",
})

# The filler words of a product name: they say what the product is, not
# which one it is, so they fall out of the product's words. "for" falls
# out too when "wordpress" follows it.
_PRODUCT_WORDS_TO_DROP = frozenset({
    "software", "firmware", "plugin", "wordpress",
})

# A maker's words: split at everything that is not a-z or 0-9.
_MAKER_SIGNS_RE = re.compile(r"[^a-z0-9]+")

# The same words glued to a maker's name: "paloaltonetworks" is
# "palo_alto_networks". Only these four, and only when at least four signs
# stay in front of them.
_GLUED_WORD_RE = re.compile(r"(?<=.{4})(?:networks|software|systems|technologies)$")

# A product's words: split at "_" and spaces only.
_PRODUCT_SIGNS_RE = re.compile(r"[_\s]+")

# A run of signs between two digits: one ".", so 1.1 and 11 stay apart.
_BETWEEN_DIGITS_RE = re.compile(r"(?<=\d)[^a-z0-9]+(?=\d)")

# The squash: every sign away, except the "." between two digits.
_SQUASH_RE = re.compile(r"[^a-z0-9.]+|(?<!\d)\.|\.(?!\d)")

# A key the rule may group by holds at least one letter.
_HAS_LETTER_RE = re.compile(r"[a-z]")


def maker_key(vendor):
    """The maker key of one vendor text: lower case, split at everything
    that is not a-z or 0-9, the words that say what a maker is dropped
    (see `_MAKER_WORDS_TO_DROP`), the rest joined without anything
    between, and one such word glued to the end cut off. When nothing is
    left, all the words are joined. A name in
    another alphabet keeps its characters and holds no letter, so the
    caller leaves it out (a key with no letter joins nothing)."""
    if not isinstance(vendor, str):
        return ""
    words = [word for word in _MAKER_SIGNS_RE.split(vendor.lower()) if word]
    kept = [word for word in words if word not in _MAKER_WORDS_TO_DROP]
    return _GLUED_WORD_RE.sub("", "".join(kept or words))


def product_key(vendor, product):
    """The product key of one name: lower case, split at "_" and spaces,
    the filler words dropped (see `_PRODUCT_WORDS_TO_DROP`, and "for"
    before "wordpress"), all the words kept when nothing is left; then
    squashed ("+" becomes "plus", "#" becomes "sharp", a run of other
    signs between two digits becomes one ".", every other sign goes
    away); then, when the text starts with the squashed vendor or with
    the maker key and at least two characters stay behind it, that start
    is cut off once. So `trend_micro_antivirus` under `trend_micro` is
    "antivirus", and `cisco_ios` under `cisco` is "ios"."""
    if not isinstance(vendor, str) or not isinstance(product, str):
        return ""
    words = [word for word in _PRODUCT_SIGNS_RE.split(product.lower()) if word]
    kept = [
        word for index, word in enumerate(words)
        if word not in _PRODUCT_WORDS_TO_DROP
        and not (word == "for" and words[index + 1:index + 2] == ["wordpress"])
    ]
    text = _squash("_".join(kept or words))
    for prefix in (_squash(vendor), maker_key(vendor)):
        if text.startswith(prefix) and len(text) > len(prefix) + 1:
            return text[len(prefix):]
    return text


def _squash(text):
    """The squashed form of a text: lower case, "+" becomes "plus", "#"
    becomes "sharp", a run of other signs between two digits becomes one
    "." (so 1.1 and 11 stay different), every other sign goes away."""
    text = text.lower().replace("+", "plus").replace("#", "sharp")
    text = _BETWEEN_DIGITS_RE.sub(".", text)
    return _SQUASH_RE.sub("", text)


def _usable(key):
    """Whether a key may group names: not empty and holding at least one
    letter, so a key that loses all its letters (a name in another
    alphabet) joins nothing."""
    return bool(key) and _HAS_LETTER_RE.search(key) is not None


def _file_groups(joined):
    """The file's `same` groups: (same_of, members), {name: group id} and
    {group id: [names, the id first]}, and the ids of the file's `see`
    groups, which stay out of the rule entirely. Only well-formed groups
    count."""
    joined = joined if isinstance(joined, dict) else {}
    groups = joined.get("joined")
    groups = groups if isinstance(groups, list) else []
    same_of = {}
    members = {}
    see_ids = set()
    for group in groups:
        if not isinstance(group, dict):
            continue
        gid = group.get("id")
        if not (isinstance(gid, str) and gid):
            continue
        if isinstance(group.get("same"), list):
            names = [gid] + [
                name for name in group["same"]
                if isinstance(name, str) and name
            ]
            members[gid] = names
            for name in names:
                same_of[name] = gid
        elif "see" in group:
            see_ids.add(gid)
    return same_of, members, see_ids


def _apart_pairs(joined):
    """The file's `apart` pairs: names the rule must never put in one
    group, as (first, second) texts. Malformed entries are left out; the
    checker of the file has already refused them."""
    joined = joined if isinstance(joined, dict) else {}
    apart = joined.get("apart")
    apart = apart if isinstance(apart, list) else []
    pairs = []
    for pair in apart:
        if (
            isinstance(pair, (list, tuple))
            and len(pair) == 2
            and isinstance(pair[0], str)
            and isinstance(pair[1], str)
        ):
            pairs.append((pair[0], pair[1]))
    return pairs


def spelling_groups(products, joined):
    """The groups the spelling rule makes from the products of a snapshot.

    `products` is an iterable of (product id, CVE count) pairs, the id in
    the "vendor:product" form of the products table; `joined` is the
    content of joined.json (its groups and its `apart` pairs). Two names
    are one product when their maker key AND their product key are equal
    (`maker_key`, `product_key`); a name of no usable key joins nothing,
    and a name that is a `see` id of the file stays out of the rule
    entirely (its targets may be joined).

    The file's groups decide first:

    - none of the names in a `same` group of the file: a new group, its
      id the name with the most CVEs (equal: the first in the alphabet),
      `same` the others sorted by id;
    - names of exactly one `same` group of the file: the remaining names
      are added to that group, its id stays;
    - names of two or more groups of the file: nothing is joined, the
      file decided.

    When a bucket holds an `apart` pair of the file, the second name of
    the pair stays out. `see` groups are untouched.

    Returns the groups the rule makes or extends as a list of
    {"id": group id, "same": [the other names, sorted]} dicts, every name
    of the group once, the group id included; the list is ordered by the
    group id, so the same products give the same groups whatever the
    order of the input. Each group stands once, even when several buckets
    add to one group of the file (its names may span two spelling keys).
    A group the rule extends holds every name of the merged group, the
    names of the file included, so the snapshot's table describes each
    group on its own.
    """
    same_of, members, see_ids = _file_groups(joined)
    apart_pairs = _apart_pairs(joined)

    # the buckets: (maker key, product key) -> [(name, CVE count), ...]
    buckets = {}
    for product_id, cves in products:
        if not isinstance(product_id, str):
            continue
        vendor, sep, product = product_id.partition(":")
        if not sep or not vendor or not product:
            continue  # no "vendor:product" name: no keys
        if product_id in see_ids:
            continue  # a see id stays out of the rule entirely
        maker = maker_key(vendor)
        item = product_key(vendor, product)
        if not _usable(maker) or not _usable(item):
            continue  # a key with no letter joins nothing
        buckets.setdefault((maker, item), []).append(
            (product_id, cves if isinstance(cves, int) else 0)
        )

    # the groups the rule makes: a new group id to its other names, and a
    # group of the file to the names the rule adds to it. Several buckets
    # may add to one group of the file, so the added names gather per id.
    new_groups = {}
    extensions = {}
    for bucket in buckets.values():
        if len(bucket) < 2:
            continue
        # an `apart` pair the bucket holds: the second name stays out
        names = {name for name, _cves in bucket}
        for first, second in apart_pairs:
            if first in names and second in names:
                names.discard(second)
        members_of_bucket = [
            (name, cves) for name, cves in bucket if name in names
        ]
        if len(members_of_bucket) < 2:
            continue
        in_file = {
            name for name, _cves in members_of_bucket if name in same_of
        }
        file_groups_of_bucket = {same_of[name] for name in in_file}
        if len(file_groups_of_bucket) > 1:
            continue  # two or more groups of the file: it decided
        if len(file_groups_of_bucket) == 1:
            gid = next(iter(file_groups_of_bucket))
            added = {
                name for name, _cves in members_of_bucket
                if name not in same_of
            }
            if added:
                extensions.setdefault(gid, set()).update(added)
        else:
            # a new group: its id the name with the most CVEs, equal
            # counts the first in the alphabet
            gid = min(
                members_of_bucket, key=lambda pair: (-pair[1], pair[0])
            )[0]
            new_groups.setdefault(gid, set()).update(
                name for name, _cves in members_of_bucket if name != gid
            )

    out = []
    for gid in sorted(set(new_groups) | set(extensions)):
        if gid in new_groups:
            same = sorted(new_groups[gid])
        else:
            # the group of the file as it stands with the rule's additions
            merged = set(members[gid]) | extensions[gid]
            merged.discard(gid)
            same = sorted(merged)
        out.append({"id": gid, "same": same})
    return out
