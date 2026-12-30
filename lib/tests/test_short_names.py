"""Task 120: the short names administrators write.

Two data files carry them. ``joined.json`` joins the leftover short NVD
names of a product to its long name, so the search gives one product with
the CVEs of every name; the DSM join is checked here through the
library's own search: the group id, ``also`` the other name, and the CVEs
of both names counted once. ``entities.json`` gives the products the
short names people type (``w2k19``, ``mssql``, ``cisco ise``, ...). The
library's Python environment search is gone from this repository (the
page searches in the browser and is proved with the exported search
cases), so these tests pin the binding in the environment the library
serves and the page searches: every new alias belongs to its product
alone, and the new products stand in their roles with the cpe names the
task lists. No network, no snapshot: a small built database for the
search.

Task 126 added the "iOS" tests at the bottom: "iOS" is the phone first,
proved with the documented search rules read over the served environment
(the same rules the page and the exported search cases follow).
"""

import re

import pytest

from cveque_lib import environment, store

# The Windows Server releases that have an entry in entities.json (2008
# has none, so it gets no aliases).
_SERVER_YEARS = ("2025", "2022", "2019", "2016", "2012")


def _server_aliases(year):
    """The short names of one Windows Server release."""
    product = f"windows_server_{year}"
    return [
        (f"w2k{year[-2:]}", product),
        (f"win{year}", product),
        (f"win srv {year}", product),
        (f"win server {year}", product),
        (f"windows srv {year}", product),
        (f"windows {year}", product),
    ]


# Every alias the task adds, as (alias, the product id it must belong
# to): the Windows releases, the newest Windows 10 and 11, SQL Server,
# vCenter, the Catalyst SD-WAN Manager, the Cisco Secure Firewall, and
# the four new products.
_NEW_ALIASES = (
    [pair for year in _SERVER_YEARS for pair in _server_aliases(year)]
    + [
        ("win10", "windows_10_22h2"), ("w10", "windows_10_22h2"),
        ("win11", "windows_11_26h2"), ("w11", "windows_11_26h2"),
        ("mssql", "sql_server"), ("ms sql", "sql_server"),
        ("ms sql server", "sql_server"),
        ("vcsa", "vmware"), ("vcenter server appliance", "vmware"),
        ("vmanage", "cisco_sdwan"), ("cisco vmanage", "cisco_sdwan"),
        ("ftd", "cisco_secure_firewall"),
        ("cisco ftd", "cisco_secure_firewall"),
        ("cisco firepower", "cisco_secure_firewall"),
        ("cucm", "cisco_unified_cm"), ("cisco cucm", "cisco_unified_cm"),
        ("call manager", "cisco_unified_cm"),
        ("cisco ise", "cisco_ise"),
        ("fmc", "cisco_fmc"), ("cisco fmc", "cisco_fmc"),
        ("cisco wlc", "cisco_wlc"),
        ("rhel eus", "rhel"), ("rhel aus", "rhel"), ("rhel tus", "rhel"),
        ("rhel e4s", "rhel"), ("rhel els", "rhel"),
    ]
)

# The four new products: id -> (role, the cpe names the task lists).
_NEW_PRODUCTS = {
    "cisco_unified_cm": ("calls", ["cisco:unified_communications_manager"]),
    "cisco_ise": ("network", ["cisco:identity_services_engine",
                              "cisco:identity_services_engine_software"]),
    "cisco_fmc": ("manage", ["cisco:secure_firewall_management_center",
                             "cisco:firepower_management_center"]),
    "cisco_wlc": ("network", ["cisco:wireless_lan_controller_software",
                              "cisco:wireless_lan_controller"]),
}


@pytest.fixture(scope="module")
def env_data():
    """The shipped environment data, known to load and check fine."""
    return environment.load_environment()


@pytest.fixture
def conn(tmp_path):
    connection = store.connect_new(tmp_path / "build.db")
    yield connection
    connection.close()


def _add_cve(conn, cve_id):
    store.insert_cves(conn, [{
        "id": cve_id,
        "feed_year": 2024,
        "status": "ok",
        "published": "2024-01-01T00:00Z",
        "modified": "2024-02-01T00:00Z",
        "vendor": "",
        "product": "",
        "description": "desc",
        "metrics": None,
        "kev_added": None,
    }])


def _name_row(conn, vendor, product, cve_id):
    """One affects row naming the product, committing."""
    num = store.product_number(conn, {}, vendor, product)
    store.insert_affects(conn, [(num, cve_id, "", "", "", 0, "", 0, 0)])
    conn.commit()


def test_dsm_join_counts_as_one_product(conn, env_data):
    """The DSM join counts as one product in the search: the id of the
    long name, `also` the leftover short name, and the CVEs of both
    names (a CVE under both is one). Every name of the group finds it,
    and the leftover name never stands as a hit of its own."""
    for cve_id in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"):
        _add_cve(conn, cve_id)
    _name_row(conn, "synology", "dsm", "CVE-2024-0001")
    _name_row(conn, "synology", "diskstation_manager", "CVE-2024-0001")
    _name_row(conn, "synology", "diskstation_manager", "CVE-2024-0002")
    _name_row(conn, "synology", "diskstation_manager", "CVE-2024-0003")
    store.finish_products(conn)
    joined = environment.joined_maps(env_data)
    # the shipped data joins the two names, both ways
    assert joined["same_of"]["synology:dsm"] == "synology:diskstation_manager"
    assert joined["same_of"]["synology:diskstation_manager"] == \
        "synology:diskstation_manager"
    for query in ("synology dsm", "synology diskstation manager", "dsm"):
        hits = store.search_products(conn, query, limit=10, joined=joined)
        groups = [h for h in hits
                  if h["id"] == "synology:diskstation_manager"]
        assert len(groups) == 1, query
        hit = groups[0]
        assert hit["also"] == ["synology:dsm"]
        assert hit["cves"] == 3  # the CVEs of both names, counted once
        assert all(h["id"] != "synology:dsm" for h in hits)


def _served_entries(data):
    """Every entity and product of the served environment, by id: what
    the page's search box reads."""
    served = environment.served(data)
    return {item["id"]: item
            for item in served["entities"] + served["products"]}


def test_every_new_alias_belongs_to_its_product(env_data):
    """Each new alias belongs to its product alone in the environment
    the library serves: the search of the page reads these aliases, and
    no other entry may carry the name."""
    entries = _served_entries(env_data)
    for alias, product_id in _NEW_ALIASES:
        owners = [
            item_id for item_id, item in entries.items()
            if alias in item.get("aliases", [])
        ]
        assert owners == [product_id], (alias, owners)


def test_the_new_products_stand_in_their_roles(env_data):
    """The four new products exist in the served environment, in the
    role the task places them, with the cpe names checked in the product
    list, and listed under their role."""
    served = environment.served(env_data)
    products = {p["id"]: p for p in served["products"]}
    entities = {e["id"]: e for e in served["entities"]}
    for product_id, (role, cpes) in _NEW_PRODUCTS.items():
        product = products[product_id]
        assert product["role"] == role
        assert product["cpe"] == cpes
        assert product_id in entities[role]["products"]


def test_debian_and_ubuntu_are_looked_up():
    # without a cpe name the page shows no CVE for them at all
    products = {
        p["id"]: p.get("cpe") for p in environment.load_environment()["products"]
    }
    assert products["debian"] == ["debian:debian_linux"]
    assert products["ubuntu"] == [
        "canonical:ubuntu_linux", "ubuntu:ubuntu_linux",
    ]


# ------------------------------------------------------- task 126: iOS
#
# "iOS" is the phone first. The library's Python search is gone, so the
# order is proved here with the documented rules of docs/data-files.md
# (the search.cases section), read over the served environment the same
# way the page and the exported search cases follow them: equal, then at
# the beginning, then at the beginning of a whole word inside one, then
# one typing error from five letters on, ranked last; a part inside a
# word never counts; text in brackets in a name counts as a name of its
# own; several words must all match. Within one rank a product whose own
# name or alias is equal to the whole query comes first, then the
# entities, a name before an alias before a tag; then the other products;
# then the name.

_SEARCH_BRACKET_RE = re.compile(r"[(\[]([^)]+)[)]")


def _search_terms(item):
    """The lower case strings of one entry a query can match on, each as
    (field, term): the name (and the text in its brackets, a name of its
    own) as field 0, the aliases as field 1, the tags as field 2."""
    out = []
    for index, field in enumerate(("name", "aliases", "tags")):
        values = item.get(field)
        if field == "name":
            values = [values] if isinstance(values, str) else []
        for value in values or ():
            if not (isinstance(value, str) and value):
                continue
            low = value.lower()
            out.append((index, low))
            if field == "name":
                for piece in _SEARCH_BRACKET_RE.findall(value):
                    piece = piece.strip().lower()
                    if piece:
                        out.append((index, piece))
    return out


def _search_words(text):
    """The words of a text, split on anything that is not a letter or a
    digit."""
    return [w for w in re.split(r"[^a-z0-9]+", text) if w]


def _search_within_one(a, b):
    """True when a and b are within one editing step: a wrong letter, a
    missing or an extra letter, or two neighbours swapped."""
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


def _search_rank_as_is(term, word):
    """0 equal, 1 at the beginning of the term, 2 at the beginning of a
    whole word inside the term, 3 one typing error (a word of 5 letters
    or more); None when the word does not match the term."""
    if term == word:
        return 0
    if term.startswith(word):
        return 1
    for part in _search_words(term):
        if part.startswith(word):
            return 2
    if len(word) >= 5 and _search_within_one(word, term):
        return 3
    return None


def _search_word_rank(term, word):
    """The best rank of one word against one term; a hyphen or a dot in
    the query stands for a space, so the word as it is is tried first."""
    best = _search_rank_as_is(term, word)
    spaced = re.sub(r"[^a-z0-9]+", " ", word).strip()
    if spaced and spaced != word:
        alt = _search_rank_as_is(term, spaced)
        if alt is not None and (best is None or alt < best):
            best = alt
    return best


def _search_entry_rank(words, terms, whole):
    """The best (rank, field) of one entry for the query words, or None
    when any word matches nothing. The whole query as one phrase lifts
    the rank when it is equal to one of the entry's terms."""
    worst = None
    for word in words:
        word_best = None
        for field, term in terms:
            rank = _search_word_rank(term, word)
            if rank is None:
                continue
            if word_best is None or (rank, field) < word_best:
                word_best = (rank, field)
        if word_best is None:
            return None
        if (
            worst is None
            or word_best[0] > worst[0]
            or (word_best[0] == worst[0] and word_best[1] < worst[1])
        ):
            worst = word_best
    if len(words) > 1:
        for field, term in terms:
            rank = _search_rank_as_is(term, whole)
            if rank is None:
                continue
            if worst is None or (rank, field) < worst:
                worst = (rank, field)
    return worst


def _search_items(served, query):
    """The entity and product ids the query finds, best first."""
    words = query.lower().split()
    if not words:
        return []
    whole = " ".join(words)
    ranked = []
    # products first, so a product and an entity of one name keep that
    # order when every key below is equal
    for kind, items in (("product", served["products"]),
                        ("entity", served["entities"])):
        for item in items:
            terms = _search_terms(item)
            rank = _search_entry_rank(words, terms, whole)
            if rank is not None:
                ranked.append((rank, item, kind))

    def key(triple):
        (rank, field), item, kind = triple
        is_product = kind == "product"
        # a product whose own name or alias is equal to the whole query
        # comes first; then the entities; then the other products
        exact = is_product and any(
            f in (0, 1) and t == whole for f, t in _search_terms(item)
        )
        group = 0 if exact else (2 if is_product else 1)
        order = item.get("order")
        if isinstance(order, bool) or not isinstance(order, (int, float)):
            order = None
        return (rank, group, field,
                0 if order is None else order, item["name"].lower())

    ranked.sort(key=key)
    return [item["id"] for _rank, item, _kind in ranked]


def test_the_iphone_entry_carries_the_phone_names(env_data):
    """The phone entry is named "iPhone (iOS)" and carries the names the
    phone is searched by; the id, the role and the cpe stay."""
    served = environment.served(env_data)
    iphone = next(
        p for p in served["products"] if p["id"] == "iphone"
    )
    assert iphone["name"] == "iPhone (iOS)"
    assert iphone["aliases"] == ["apple ios", "ios", "iphone os"]
    assert iphone["role"] == "phone"
    assert iphone["cpe"] == ["apple:iphone_os"]
    # the new aliases belong to the phone alone in the served data
    entries = served["entities"] + served["products"]
    for alias in ("apple ios", "ios", "iphone os"):
        owners = [
            item["id"] for item in entries
            if alias in item.get("aliases", [])
        ]
        assert owners == ["iphone"], (alias, owners)


def test_ios_finds_the_phone_first(env_data):
    """The word "ios" gives the phone first, and the Cisco device is
    still in the list."""
    ids = _search_items(environment.served(env_data), "ios")
    assert ids[0] == "iphone"
    assert "cisco_ios" in ids


def test_cisco_ios_finds_the_cisco_device_first(env_data):
    """The words "cisco ios" give the Cisco device first."""
    ids = _search_items(environment.served(env_data), "cisco ios")
    assert ids[0] == "cisco_ios"


def test_iphone_finds_the_phone_first(env_data):
    """The word "iphone" gives the phone first."""
    ids = _search_items(environment.served(env_data), "iphone")
    assert ids[0] == "iphone"
