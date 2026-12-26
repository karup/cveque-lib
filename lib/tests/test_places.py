"""Places.place and Places.product_name: the order of the lookups, the
role map, the name exceptions. Hand-built data pins the order down; the
shipped data is tested in test_overview.py. No network, no snapshot."""

from cveque_lib.places import Places


def build():
    """A small places table and products list."""
    places_data = {
        "kinds": [
            {"id": "web", "name": "Web", "patterns": ["tomcat|\\bweb\\b"]},
            {"id": "language", "name": "Language", "patterns": ["\\bphp\\b"]},
            {"id": "store", "name": "Store", "patterns": ["\\bredis\\b"]},
        ],
        "jobs": [
            {"id": "lib-parse", "name": "Parser", "patterns": ["log4j"]},
            {"id": "lib-data", "name": "Data store", "patterns": ["redis"]},
        ],
        "roles": {"webapp": "web", "runtime": "language"},
        "names": {"vercel next.js": "Next.js"},
    }
    products = [
        {"id": "tomcat", "name": "Tomcat", "role": "webapp",
         "cpe": ["apache:tomcat"]},
        {"id": "php", "name": "PHP", "role": "runtime"},
        {"id": "orphan", "name": "Orphan", "role": "nowhere"},
    ]
    return Places(places_data, products)


# ---------------------------------------------------------------- place


def test_entity_cpe_goes_first():
    places = build()
    # the CPE names the product, whatever the text says
    assert places.place("anything", [], "", cpe="apache:tomcat") == (
        "web", None,
    )


def test_entity_name_goes_before_patterns():
    places = build()
    assert places.place("Tomcat", [], "") == ("web", None)
    # a product named in entities.json has the kind of its role, even
    # where a pattern would answer another kind
    assert places.place("PHP", [], "tomcat") == ("language", None)


def test_role_without_a_kind_falls_through():
    places = build()
    # "orphan" has the role "nowhere", which the roles map does not know:
    # the patterns still answer
    assert places.place("Orphan web", [], "") == ("web", "web")
    assert places.place("Orphan", [], "") == (None, None)


def test_order_product_kinds_then_packages():
    places = build()
    # the product against the kinds comes before the packages against the
    # jobs: "Web server" is a kind, "log4j" a job, and the product wins
    assert places.place("Web server", ["log4j"], "") == ("web", "Web")
    # with no product, the packages answer: jobs first
    assert places.place("", ["log4j"], "") == ("lib-parse", "log4j")


def test_packages_jobs_come_before_kinds():
    places = build()
    # "redis" is both a job (lib-data) and a kind (store): the job's turn
    # comes first
    assert places.place("", ["redis"], "") == ("lib-data", "redis")
    # a package that is only a kind answers the kind
    assert places.place("", ["web"], "") == ("web", "web")


def test_product_against_jobs_after_packages():
    places = build()
    # with a package and a product that both match, the package's job
    # comes before the product's job
    places2 = Places(
        {"kinds": [], "jobs": [
            {"id": "lib-parse", "name": "P", "patterns": ["parse"]},
        ]},
        [],
    )
    assert places2.place("parser", ["parse-thing"], "") == (
        "lib-parse", "parse",
    )


def test_lib_when_there_are_packages():
    places = build()
    # nothing matches, but there is a package: it is a library
    assert places.place("", ["mystery"], "") == ("lib", "mystery")
    assert places.place("mystery", ["mystery"], "") == ("lib", "mystery")


def test_description_is_a_kind_never_a_job():
    places = build()
    # the description answers kinds only: a description naming a library
    # with a job never makes it one
    assert places.place("", [], "a log4j flaw") == (None, None)
    assert places.place("", [], "flaw in Tomcat today") == ("web", "Tomcat")
    # and only the first 150 characters are searched
    assert places.place("", [], "x" * 149 + " tomcat") == (None, None)
    assert places.place("", [], "x" * 100 + " tomcat") == ("web", "tomcat")


def test_description_counts_whole_words_only():
    places = Places({"kinds": [
        {"id": "net", "name": "N", "patterns": ["unifi|router|d-link"]},
        {"id": "cms", "name": "C", "patterns": ["craft|roller"]},
        {"id": "calls", "name": "P", "patterns": ["micollab"]},
    ]}, [])

    def named(text):
        return places.place("", [], text)

    # a name inside a longer word is another word
    assert named("NuPoint Unified Messaging of Mitel MiCollab") == (
        "calls", "MiCollab")
    assert named("a crafted request to the controller") == (None, None)
    # a longer word first does not hide the name behind it
    assert named("a crafted request to Craft CMS") == ("cms", "Craft")
    # signs and the ends of the text are ends of a word, a plural s too
    assert named("Unifi") == ("net", "Unifi")
    assert named("in unifi_os (D-Link)") == ("net", "unifi")
    assert named("some routers, old") == ("net", "router")
    assert named("a routersx") == (None, None)
    # the product's own name still answers with a part of a word
    assert places.place("unifios", [], "") == ("net", "unifi")


def test_broken_pattern_is_skipped():
    places = Places({"kinds": [
        {"id": "good", "name": "G", "patterns": ["(unclosed", "fine"]},
    ]}, [])
    # the checker reported the broken pattern; place() works with the rest
    assert places.place("fine product", [], "") == ("good", "fine")


def test_null_is_honest():
    places = build()
    assert places.place("", [], "") == (None, None)
    assert places.place("", [], "nothing here") == (None, None)


# ---------------------------------------------------------------- product_name


def test_name_exception_table():
    places = build()
    assert places.product_name("Vercel", "Next.js", None, None) == "Next.js"
    # the key is the lower case "vendor product"
    assert places.product_name("vercel", "next.js", None, None) == "Next.js"


def test_name_multiple_products_is_the_vendor():
    places = build()
    assert places.product_name("Apple", "Multiple Products", None, None) \
        == "Apple"


def test_name_empty_product_is_the_vendor():
    places = build()
    assert places.product_name("Apache", None, None, None) == "Apache"
    assert places.product_name("Apache", "", None, None) == "Apache"


def test_name_prefix_overlap_either_way():
    places = build()
    # product starting with the vendor: not doubled
    assert places.product_name("PHP Group", "PHP", None, None) == "PHP"
    # vendor starting with the product: the product name stands alone
    assert places.product_name("Acronis", "Acronis Backup", None, None) \
        == "Acronis Backup"


def test_name_kev_vendor_and_product():
    places = build()
    assert places.product_name("Mitel", "MiCollab", None, None) \
        == "Mitel MiCollab"


def test_name_without_kev_the_product_then_the_vendor():
    places = build()
    # the product, every word capitalized, underscores become spaces
    assert places.product_name(None, None, "apache", "tomcat") == "Tomcat"
    assert places.product_name(
        None, None, "microsoft", "windows_server_2019"
    ) == "Windows Server 2019"
    # no product: the vendor
    assert places.product_name(None, None, "apache", None) == "Apache"
    assert places.product_name(None, None, None, "tomcat") == "Tomcat"


def test_name_when_nothing_is_named():
    places = build()
    assert places.product_name(None, None, None, None) == "No product named"
    assert places.product_name("", "", None, None) == "No product named"