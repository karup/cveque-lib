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
"""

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
