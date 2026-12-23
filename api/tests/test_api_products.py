"""Tests for GET /products and POST /lookup: shapes, order, limits, privacy.

The snapshot is built by hand through the store, so no refresh and no
network. The feed side of the same feature is tested in test_refresh.py and
the matching in test_versions.py.
"""

import json
import logging
import sqlite3
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_lib import service, store, versions
from .test_api import make_settings


def metrics(score):
    return {
        "cvssMetricV31": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": score,
                    "baseSeverity": "HIGH",
                },
            }
        ]
    }


def add_cve(conn, cve_id, *, status="ok", score=None, vendor=None, product=None):
    store.insert_cves(conn, [
        {
            "id": cve_id,
            "feed_year": 2025,
            "status": status,
            "published": "2025-01-01T00:00:00Z",
            "modified": "2025-02-01T00:00:00Z",
            "vendor": vendor,
            "product": product,
            "description": f"about {cve_id}",
            "metrics": json.dumps(metrics(score) if score is not None else {}),
            "kev_added": None,
        }
    ])


def add_row(conn, numbers, cve_id, product_id, **over):
    """One affects row; `over` holds the columns it differs from empty in."""
    vendor, _, product = product_id.partition(":")
    num = store.product_number(conn, numbers, vendor, product)
    row = {
        "version": "",
        "version_update": "",
        "start": "",
        "start_incl": 0,
        "end": "",
        "end_incl": 0,
        "platform": 0,
    }
    row.update(over)
    store.insert_affects(conn, [
        (
            num,
            cve_id,
            row["version"],
            row["version_update"],
            row["start"],
            row["start_incl"],
            row["end"],
            row["end_incl"],
            row["platform"],
        )
    ])
    return num


@pytest.fixture
def data_dir(tmp_path):
    """A small snapshot: nginx, log4j, openssl and the rows a lookup needs."""
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    numbers = {}

    # f5:nginx, the product of the example in the contract
    add_cve(conn, "CVE-2025-23419", score=9.8, vendor="f5", product="nginx")
    add_row(conn, numbers, "CVE-2025-23419", "f5:nginx",
            start="1.11.4", start_incl=1, end="1.26.3", end_incl=0)
    add_cve(conn, "CVE-2016-7798", vendor="f5", product="nginx")
    add_row(conn, numbers, "CVE-2016-7798", "f5:nginx", version="1.9.5")
    add_cve(conn, "CVE-2024-0002")
    add_row(conn, numbers, "CVE-2024-0002", "f5:nginx", version="*", platform=1)
    add_cve(conn, "CVE-2024-0003")
    add_row(conn, numbers, "CVE-2024-0003", "f5:nginx", version="*",
            version_update="sp1")
    add_cve(conn, "CVE-2024-0004", status="rejected")
    add_row(conn, numbers, "CVE-2024-0004", "f5:nginx", version="1.25.3")
    add_cve(conn, "CVE-2024-0007", score=9.0)
    add_row(conn, numbers, "CVE-2024-0007", "f5:nginx", version="*")
    add_cve(conn, "CVE-2024-0008", score=9.0)
    add_row(conn, numbers, "CVE-2024-0008", "f5:nginx", version="*")

    # a second vendor with the same product name, deliberately NOT in any
    # joined group, so the lookup and search mechanics below are judged one
    # product at a time; the joined f5:nginx/nginx:nginx pair is tested on
    # its own (lib/tests/test_service.py) and by the recorded responses
    add_cve(conn, "CVE-2025-99999")
    add_row(conn, numbers, "CVE-2025-99999", "globex:nginx", version="*")

    # apache:log4j
    add_cve(conn, "CVE-2021-44228", score=10.0, vendor="apache", product="log4j")
    add_row(conn, numbers, "CVE-2021-44228", "apache:log4j",
            start="2.13.0", start_incl=1, end="2.15.0", end_incl=0)
    add_cve(conn, "CVE-2021-4104", vendor="apache", product="log4j")
    add_row(conn, numbers, "CVE-2021-4104", "apache:log4j", version="1.2")
    add_cve(conn, "CVE-2024-0006")
    add_row(conn, numbers, "CVE-2024-0006", "apache:log4j", version="16.1")

    # openssl:openssl
    add_cve(conn, "CVE-2022-0778", score=9.8, vendor="openssl", product="openssl")
    add_row(conn, numbers, "CVE-2022-0778", "openssl:openssl",
            start="1.1.0", start_incl=1, end="1.1.1n", end_incl=0)

    # CVEs a lookup cannot find, and products that differ only in a separator
    add_cve(conn, "CVE-2024-0005")
    add_cve(conn, "CVE-2024-0009", status="rejected")
    add_cve(conn, "CVE-2024-0010")
    add_row(conn, numbers, "CVE-2024-0010", "acme:big_box", version="*")
    add_cve(conn, "CVE-2024-0011")
    add_row(conn, numbers, "CVE-2024-0011", "acme:xngin", version="*")

    store.replace_epss(conn, [
        ("CVE-2025-23419", 0.5, 0.9),
        ("CVE-2024-0007", 0.3, 0.6),
        ("CVE-2024-0008", 0.8, 0.95),
        ("CVE-2021-44228", 0.97, 0.99),
        ("CVE-2022-0778", 0.4, 0.7),
    ])
    store.replace_kev(conn, [
        {"id": "CVE-2025-23419", "added": "2025-03-01", "due": "2025-03-15",
         "ransomware": 0, "name": "nginx thing"},
        {"id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
         "ransomware": 1, "name": "Apache Log4j2 RCE"},
    ])
    store.set_meta_many(conn, {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": "2026-12-21",
        "kev_version": "2026.12.18",
        "cve_count": str(store.count_cves(conn)),
        "schema_version": store.SCHEMA_VERSION,
        "partial": "false",
    })
    store.finish_products(conn)  # as the refresh does: counts and orphans
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    return tmp_path


@pytest.fixture
def client(data_dir):
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as test_client:
        yield test_client


def lookup(client, systems, **over):
    return client.post("/api/v1/lookup", json={"systems": systems, **over})


# ---------------------------------------------------------------- GET /products


def test_products_finds_by_name_and_orders(client):
    response = client.get("/api/v1/products", params={"q": "ngin"})
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"products"}
    # the product starting with q first, most CVEs first, then the rest
    assert [entry["id"] for entry in body["products"]] == [
        "f5:nginx", "globex:nginx", "acme:xngin"
    ]
    first = body["products"][0]
    # f5:nginx stands in a joined group with nginx:nginx, so the hit is the
    # group with its other names; nginx:nginx is not in this small snapshot,
    # so the group's CVEs are f5:nginx's alone
    assert set(first) == {"id", "vendor", "product", "cves", "also"}
    assert first == {"id": "f5:nginx", "vendor": "f5", "product": "nginx",
                     "cves": 7, "also": ["nginx:nginx", "f5:nginx_open_source"]}


def test_products_exact_product_name_comes_first(client):
    response = client.get("/api/v1/products", params={"q": "nginx"})
    ids = [entry["id"] for entry in response.json()["products"]]
    # both are an exact product name; acme:xngin is not in the answer at all
    assert ids == ["f5:nginx", "globex:nginx"]


def test_products_matches_the_vendor_too(client):
    response = client.get("/api/v1/products", params={"q": "openssl"})
    assert [entry["id"] for entry in response.json()["products"]] == [
        "openssl:openssl"
    ]
    response = client.get("/api/v1/products", params={"q": "acme"})
    ids = [entry["id"] for entry in response.json()["products"]]
    assert ids == ["acme:big_box", "acme:xngin"]  # same CVE count, then id


def test_products_case_and_separators_are_the_same(client):
    for query in ("big box", "big_box", "big-box", "BIG BOX", " Big Box "):
        response = client.get("/api/v1/products", params={"q": query})
        assert response.status_code == 200, query
        assert [entry["id"] for entry in response.json()["products"]] == [
            "acme:big_box"
        ], query


def test_products_percent_and_underscore_are_plain_characters(client):
    # a wildcard would match every product; these match none
    for query in ("%%", "%_", "big%", "%box"):
        response = client.get("/api/v1/products", params={"q": query})
        assert response.status_code == 200, query
        assert response.json() == {"products": []}, query


def test_products_limit(client):
    everything = client.get("/api/v1/products", params={"q": "ngin"}).json()
    assert len(everything["products"]) == 3
    one = client.get("/api/v1/products", params={"q": "ngin", "limit": 1})
    assert [entry["id"] for entry in one.json()["products"]] == ["f5:nginx"]
    assert client.get(
        "/api/v1/products", params={"q": "ngin", "limit": 50}
    ).status_code == 200


def test_products_default_limit_is_20(data_dir, tmp_path):
    db = tmp_path / (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    conn = sqlite3.connect(str(db))
    numbers = {}
    for i in range(30):
        num = store.product_number(conn, numbers, "many", f"product{i:02d}")
        store.insert_affects(conn, [
            (num, f"CVE-2024-{100 + i:05d}", "", "", "", 0, "", 0, 0)
        ])
    conn.commit()
    conn.close()
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as client:
        default = client.get("/api/v1/products", params={"q": "product"})
        assert len(default.json()["products"]) == 20
        every = client.get(
            "/api/v1/products", params={"q": "product", "limit": 50}
        )
        assert len(every.json()["products"]) == 30


@pytest.mark.parametrize(
    "query",
    [
        {},
        {"q": ""},
        {"q": "n"},
        {"q": "n" * 65},
        {"q": "ngin", "limit": 0},
        {"q": "ngin", "limit": 51},
        {"q": "ngin", "limit": "abc"},
        {"q": "ngin", "limit": "2.5"},
        {"q": "ngin", "limit": "9" * 5000},
    ],
)
def test_products_validation(client, query):
    response = client.get("/api/v1/products", params=query)
    assert response.status_code == 422, query
    assert response.json()["error"]["code"] == "validation"


def test_products_huge_digit_limit_is_not_500(client):
    response = client.get("/api/v1/products", params={"q": "ngin", "limit": "9" * 5000})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_products_head_works(client):
    assert client.head("/api/v1/products?q=ngin").status_code == 200


def test_products_no_data(tmp_path):
    app = api.create_app(make_settings(tmp_path / "empty"))
    with TestClient(app) as client:
        assert client.get("/api/v1/products", params={"q": "ngin"}).status_code == 503


def test_products_without_the_product_tables(tmp_path):
    # a snapshot built before products: an empty answer, not a 500
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    conn.execute("DROP TABLE products")
    conn.execute("DROP TABLE affects")
    conn.commit()
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    app = api.create_app(make_settings(tmp_path))
    with TestClient(app) as client:
        response = client.get("/api/v1/products", params={"q": "ngin"})
        assert response.status_code == 200
        assert response.json() == {"products": []}


# ----------------------------------------------------------------- POST /lookup


def test_lookup_answers_every_row(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "globex:nginx"], "version": "1.25.3"},
    ])
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"meta", "systems", "results"}
    assert set(body["meta"]) == {
        "built_at", "epss_date", "cvss_threshold", "epss_threshold",
        "cvss_version", "without_products",
    }
    system = body["systems"][0]
    assert set(system) == {
        "ref", "unknown_products", "not_affected", "version_form",
        "version_example", "version_where", "version_used", "update",
        "near", "affected", "maybe",
    }
    assert system["ref"] == "t1"
    assert system["unknown_products"] == []
    # no version form is declared for these products and nothing completes
    # the version, so the version judged is the version given
    assert system["version_used"] is None
    assert system["not_affected"] == 1  # CVE-2016-7798 names another version
    # only CVE-2025-23419 names a fix, so updating to it repairs 1 of 4;
    # three CVEs of these products affect 1.26.3 itself (the two "*" rows
    # and the globex:nginx one), two of them urgent at the default options
    assert system["update"] == {
        "version": "1.26.3", "later_than": False, "repairs": 1,
        "maybe": 0, "of": 4, "own": 3, "own_urgent": 2,
    }
    # 1.26.3 is not in the 1.25 line of the version, so there is no near
    assert system["near"] is None
    assert [(entry["cve"], entry["fixed_in"], entry["last_affected"])
            for entry in system["affected"]] == [
        ("CVE-2025-23419", "1.26.3", None),
        ("CVE-2024-0008", None, None),
        ("CVE-2024-0007", None, None),
        ("CVE-2025-99999", None, None),
    ]
    assert [(entry["cve"], entry["why"]) for entry in system["maybe"]] == [
        ("CVE-2024-0002", "platform"),
        ("CVE-2024-0003", "update"),
    ]
    assert all(entry["fixed_in"] is None for entry in system["maybe"])
    # every CVE named once, best priority first, then EPSS, then id;
    # CVE-2016-7798 is judged "no", so the results do not name it
    assert [result["cve"] for result in body["results"]] == [
        "CVE-2025-23419", "CVE-2024-0008", "CVE-2024-0007",
        "CVE-2024-0002", "CVE-2024-0003", "CVE-2025-99999",
    ]
    assert body["meta"]["without_products"] == 1


def test_lookup_without_products_counts_only_what_a_lookup_cannot_find(client):
    # CVE-2024-0005 has no product data and is not rejected; CVE-2024-0009
    # is rejected; every other CVE has a row
    response = lookup(client, [{"ref": "t1", "products": ["f5:nginx"]}])
    assert response.json()["meta"]["without_products"] == 1


def test_lookup_without_products_takes_the_stored_count(data_dir, tmp_path):
    db = tmp_path / (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    conn = sqlite3.connect(str(db))
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('without_products', '7')"
    )
    conn.commit()
    conn.close()
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as client:
        response = lookup(client, [{"ref": "t1", "products": ["f5:nginx"]}])
    assert response.json()["meta"]["without_products"] == 7


def test_lookup_one_cve_in_two_systems_appears_once(client):
    response = lookup(client, [
        {"ref": "old", "products": ["f5:nginx"], "version": "1.25.3"},
        {"ref": "new", "products": ["f5:nginx"], "version": "1.26.3"},
    ])
    body = response.json()
    assert [system["ref"] for system in body["systems"]] == ["old", "new"]
    ids = [result["cve"] for result in body["results"]]
    assert ids.count("CVE-2025-23419") == 1
    # 1.25.3 is inside the range, 1.26.3 is not
    assert [entry["cve"] for entry in body["systems"][0]["affected"]] == [
        "CVE-2025-23419", "CVE-2024-0008", "CVE-2024-0007"
    ]
    assert [entry["cve"] for entry in body["systems"][1]["affected"]] == [
        "CVE-2024-0008", "CVE-2024-0007"
    ]
    assert body["systems"][1]["not_affected"] == 2  # 23419 and 7798


def test_lookup_log4j_and_openssl(client):
    response = lookup(client, [
        {"ref": "log4j", "products": ["apache:log4j"], "version": "2.14.1"},
        {"ref": "openssl", "products": ["openssl:openssl"], "version": "1.1.1k"},
    ])
    body = response.json()
    log4j, openssl = body["systems"]
    assert [(entry["cve"], entry["fixed_in"]) for entry in log4j["affected"]] == [
        ("CVE-2021-44228", "2.15.0")
    ]
    assert log4j["not_affected"] == 2  # CVE-2021-4104 names 1.2, 0006 names 16.1
    assert [(entry["cve"], entry["fixed_in"]) for entry in openssl["affected"]] == [
        ("CVE-2022-0778", "1.1.1n")
    ]
    assert openssl["not_affected"] == 0
    # the KEV listing puts Log4Shell first in the results
    assert body["results"][0]["cve"] == "CVE-2021-44228"
    assert body["results"][0]["priority"] == "P1+"


def test_lookup_maybe_when_the_versions_cannot_be_compared(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["apache:log4j"], "version": "16.1-rc1"},
    ])
    system = response.json()["systems"][0]
    assert system["affected"] == []
    assert system["maybe"] == [
        {"cve": "CVE-2024-0006", "why": "version", "fixed_in": None}
    ]
    assert system["not_affected"] == 2


def test_lookup_without_a_version(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "apache:log4j"]},
    ])
    system = response.json()["systems"][0]
    # a row that means every version still decides; the rest cannot
    assert [entry["cve"] for entry in system["affected"]] == [
        "CVE-2024-0008", "CVE-2024-0007"
    ]
    assert {entry["why"] for entry in system["maybe"]} == {"version", "platform", "update"}
    assert system["not_affected"] == 0


def test_lookup_version_is_trimmed_and_the_v_removed(client):
    plain = lookup(client, [{"ref": "a", "products": ["f5:nginx"], "version": "1.25.3"}])
    for text in ("1.25.3", "  1.25.3  ", "v1.25.3", "V1.25.3"):
        response = lookup(client, [{"ref": "a", "products": ["f5:nginx"], "version": text}])
        assert response.json() == plain.json(), text
    # an empty version means none: only the rows that mean every version decide
    empty = lookup(client, [{"ref": "a", "products": ["f5:nginx"], "version": ""}])
    assert [(entry["cve"], entry["fixed_in"], entry["last_affected"])
            for entry in empty.json()["systems"][0]["affected"]] == [
        ("CVE-2024-0008", None, None),
        ("CVE-2024-0007", None, None),
    ]


def test_lookup_unknown_products(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "nope:nope", "nope:nope"],
         "version": "1.25.3"},
    ])
    system = response.json()["systems"][0]
    assert system["unknown_products"] == ["nope:nope"]
    assert system["not_affected"] == 1
    response = lookup(client, [{"ref": "t1", "products": ["nope:nope"]}])
    system = response.json()["systems"][0]
    assert system["unknown_products"] == ["nope:nope"]
    assert system["affected"] == [] and system["maybe"] == []
    assert response.json()["results"] == []


def test_lookup_leaves_rejected_cves_out(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    body = response.json()
    assert "CVE-2024-0004" not in [result["cve"] for result in body["results"]]
    assert "CVE-2024-0004" not in [
        entry["cve"] for entry in body["systems"][0]["affected"]
    ]
    # the rejected row would have been a second "no", so only 7798 is left
    assert body["systems"][0]["not_affected"] == 1


def test_lookup_results_are_the_same_as_score(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "apache:log4j"], "version": "2.14.1"},
    ])
    looked_up = {result["cve"]: result for result in response.json()["results"]}
    scored = client.post(
        "/api/v1/score", json={"cves": sorted(looked_up)}
    ).json()
    assert {result["cve"]: result for result in scored["results"]} == looked_up


def test_lookup_options_are_the_ones_of_score(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"]},
    ], cvss_threshold=7.5, epss_threshold=0.3, cvss_version=4)
    assert response.status_code == 200
    meta = response.json()["meta"]
    assert meta["cvss_threshold"] == 7.5
    assert meta["epss_threshold"] == 0.3
    assert meta["cvss_version"] == 4


def test_lookup_metrics_add_extra_and_unknown_ones_are_422(client):
    response = lookup(client, [{"ref": "t1", "products": ["f5:nginx"]}],
                      metrics=["no.such"])
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"
    response = lookup(client, [{"ref": "t1", "products": ["f5:nginx"]}], metrics=[])
    assert response.status_code == 200
    assert "extra" not in response.json()["results"][0]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"systems": "t1"},
        {"systems": []},
        {"systems": [{"ref": "t1"}]},
        {"systems": [{"ref": "t1", "products": []}]},
        {"systems": [{"ref": "t1", "products": "f5:nginx"}]},
        {"systems": [{"ref": "t1", "products": [""]} ]},
        {"systems": [{"ref": "t1", "products": [None]}]},
        {"systems": [{"products": ["f5:nginx"]}]},
        {"systems": [{"ref": "", "products": ["f5:nginx"]}]},
        {"systems": [{"ref": "r" * 65, "products": ["f5:nginx"]}]},
        {"systems": [{"ref": 7, "products": ["f5:nginx"]}]},
        {"systems": ["t1"]},
        {"systems": [{"ref": "a", "products": ["f5:nginx"], "version": 1.25}]},
        {"systems": [{"ref": "a", "products": ["f5:nginx"], "version": "9" * 65}]},
        {"cvss_threshold": 11, "systems": [{"ref": "a", "products": ["f5:nginx"]}]},
        {"epss_threshold": 2, "systems": [{"ref": "a", "products": ["f5:nginx"]}]},
        {"cvss_version": 5, "systems": [{"ref": "a", "products": ["f5:nginx"]}]},
    ],
)
def test_lookup_validation(client, payload):
    response = client.post("/api/v1/lookup", json=payload)
    assert response.status_code == 422, payload
    assert response.json()["error"]["code"] == "validation"


def test_lookup_too_many_refuses_never_cuts(client, monkeypatch):
    monkeypatch.setattr(service, "MAX_LOOKUP_CVES", 2)
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "apache:log4j"]},
    ])
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "too_many_results"
    # the message asks for versions or fewer systems and names nothing
    assert "version" in body["error"]["message"]
    assert "f5:nginx" not in response.text


def test_lookup_too_many_names_the_systems_with_the_most(client, monkeypatch):
    # over the limit, the answer names the systems with the most CVEs, so
    # the page can say which one to remove; the refs are the user's own
    # labels, given back to the same user
    monkeypatch.setattr(service, "MAX_LOOKUP_CVES", 4)
    response = lookup(client, [
        {"ref": "small", "products": ["apache:log4j"]},
        {"ref": "big", "products": ["f5:nginx"]},
    ])
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "too_many_results"
    message = body["error"]["message"]
    # the system with the most CVEs is named first, then the other
    assert "big (6)" in message
    assert "small (3)" in message
    assert message.index("big") < message.index("small")
    # and the advice is still there
    assert "name a version" in message
    # no product name is quoted
    assert "f5:nginx" not in response.text


def test_lookup_too_many_systems_and_products(client, monkeypatch):
    monkeypatch.setattr("cveque_lib.operations.MAX_SYSTEMS", 2)
    systems = [{"ref": f"t{i}", "products": ["f5:nginx"]} for i in range(3)]
    assert lookup(client, systems).status_code == 422
    monkeypatch.setattr("cveque_lib.operations.MAX_SYSTEMS", 100)
    monkeypatch.setattr("cveque_lib.operations.MAX_PRODUCTS", 1)
    systems = [{"ref": "t1", "products": ["f5:nginx", "globex:nginx"]}]
    assert lookup(client, systems).status_code == 422


def test_lookup_duplicate_refs_are_refused(client):
    response = lookup(client, [
        {"ref": "same", "products": ["f5:nginx"]},
        {"ref": "same", "products": ["globex:nginx"]},
    ])
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_a_refused_lookup_writes_no_ref_to_the_log(client, caplog):
    # a refused lookup (over the CVE limit) names the systems' refs in its
    # answer, so the page can say which one to remove; the refs are the
    # user's own labels and must never reach the server log. The caplog
    # here is the whole log at debug level, so any ref written would show.
    caplog.set_level(logging.DEBUG)
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(service, "MAX_LOOKUP_CVES", 2)
    try:
        response = lookup(client, [
            {"ref": "private-ref-abc", "products": ["f5:nginx", "apache:log4j"]},
        ])
    finally:
        monkeypatch.undo()
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "too_many_results"
    # the ref is in the answer (the page shows it), never in the log
    assert "private-ref-abc" in response.text
    assert "private-ref-abc" not in caplog.text


def test_lookup_no_data(tmp_path):
    app = api.create_app(make_settings(tmp_path / "empty"))
    with TestClient(app) as client:
        response = lookup(client, [{"ref": "t1", "products": ["f5:nginx"]}])
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "no_data"


def test_lookup_bad_json_body(client):
    response = client.post("/api/v1/lookup", content=b"{not json",
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_lookup_user_text_is_never_returned_or_logged(client, caplog):
    caplog.set_level(logging.DEBUG)
    response = client.post("/api/v1/lookup", json={
        "systems": [{"ref": "ref-thing", "products": ["f5:secretproduct"],
                     "version": "9.9.9-secret"}],
        "cvss_threshold": 99,
    })
    assert response.status_code == 422
    text = response.text + caplog.text
    for private in ("secretproduct", "9.9.9-secret", "ref-thing"):
        assert private not in text


def test_lookup_internal_error_has_no_text(data_dir, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)

    def boom(*args, **kwargs):
        raise RuntimeError("secret internals f5:secretproduct")

    monkeypatch.setattr(service, "lookup", boom)
    app = api.create_app(make_settings(data_dir))
    with TestClient(app, raise_server_exceptions=False) as client:
        response = lookup(client, [{"ref": "t1", "products": ["f5:secretproduct"],
                                    "version": "9.9.9-secret"}])
    assert response.status_code == 500
    assert response.json() == {"error": {"code": "internal",
                                         "message": "internal server error"}}
    assert "secret" not in response.text
    assert "secretproduct" not in caplog.text


def test_lookup_lone_surrogate_is_replaced_not_500(client):
    response = client.post(
        "/api/v1/lookup",
        content=b'{"systems": [{"ref": "t\\ud800", "products": ["f5:nginx"]}]}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200
    system = response.json()["systems"][0]
    assert system["ref"] == "t\ufffd"
    assert system["affected"]


def test_lookup_product_id_with_a_surrogate_is_unknown_not_500(client):
    response = client.post(
        "/api/v1/lookup",
        content=b'{"systems": [{"ref": "t1", "products": ["f5:n\\ud800gin"]}]}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200
    system = response.json()["systems"][0]
    assert system["unknown_products"] == ["f5:n\ufffdgin"]
    assert system["affected"] == []


def test_lookup_head_is_not_allowed(client):
    assert client.head("/api/v1/lookup").status_code == 405

# ------------------------------------------------------- 17b: what results hold


def test_lookup_results_hold_only_affected_and_maybe(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    body = response.json()
    system = body["systems"][0]
    ids = [result["cve"] for result in body["results"]]
    # CVE-2016-7798 names another version, so the answer does not name it
    assert "CVE-2016-7798" not in ids
    assert set(ids) == {
        entry["cve"] for entry in system["affected"]
    } | {entry["cve"] for entry in system["maybe"]}
    assert len(ids) == len(system["affected"]) + len(system["maybe"])
    # every result is a CVE of this system that applies or may apply
    assert all(result["status"] != "rejected" for result in body["results"])


def test_lookup_does_not_score_what_it_does_not_return(client, monkeypatch):
    scored = []
    original = service.score_ids

    def spy(conn, ids, **kwargs):
        scored.extend(ids)
        return original(conn, ids, **kwargs)

    monkeypatch.setattr(service, "score_ids", spy)
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    assert response.status_code == 200
    assert "CVE-2016-7798" not in scored  # judged "no"
    assert "CVE-2024-0004" not in scored  # rejected
    assert "CVE-2025-23419" in scored


def test_lookup_limit_counts_only_affected_and_maybe(client, monkeypatch):
    # f5:nginx at 1.25.3: 3 affected, 2 maybe, 1 not affected, 1 rejected
    monkeypatch.setattr(service, "MAX_LOOKUP_CVES", 5)
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    assert response.status_code == 200
    body = response.json()
    assert len(body["results"]) == 5
    assert body["systems"][0]["not_affected"] == 1


def test_lookup_a_cve_of_two_systems_is_named_once(client):
    # affected for the old version, not for the new one: still named once
    response = lookup(client, [
        {"ref": "old", "products": ["f5:nginx"], "version": "1.25.3"},
        {"ref": "new", "products": ["f5:nginx"], "version": "1.26.3"},
    ])
    body = response.json()
    ids = [result["cve"] for result in body["results"]]
    assert ids.count("CVE-2025-23419") == 1
    assert "CVE-2025-23419" in [entry["cve"] for entry in body["systems"][0]["affected"]]
    assert "CVE-2025-23419" not in [entry["cve"] for entry in body["systems"][1]["affected"]]
    assert body["systems"][1]["not_affected"] == 2


# ------------------------------------------------------------- 17b: the work


def test_lookup_refuses_too_much_product_data(client, monkeypatch):
    monkeypatch.setattr(service, "MAX_LOOKUP_ROWS", 3)
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "too_many_results"
    assert body["error"]["message"] == (
        "too much product data for one request: use fewer systems"
    )


def test_lookup_joins_the_same_products_and_version_once(client, monkeypatch):
    calls = []
    original = versions.judge

    def counted(row, version, precise_exact=None, **kw):
        calls.append(version)
        return original(row, version, precise_exact, **kw)

    monkeypatch.setattr(versions, "judge", counted)
    one = lookup(client, [
        {"ref": "a", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    assert one.status_code == 200
    alone = len(calls)
    calls.clear()
    two = lookup(client, [
        {"ref": "a", "products": ["f5:nginx"], "version": "1.25.3"},
        {"ref": "b", "products": ["f5:nginx"], "version": "1.25.3"},
    ])
    assert two.status_code == 200
    # the rows of one system, not of two
    assert len(calls) == alone
    bodies = two.json()["systems"]
    assert [body["ref"] for body in bodies] == ["a", "b"]
    assert bodies[0]["affected"] == bodies[1]["affected"]
    assert bodies[0]["maybe"] == bodies[1]["maybe"]
    assert bodies[0]["not_affected"] == bodies[1]["not_affected"]


def test_the_same_two_texts_are_not_compared_twice(tmp_path, monkeypatch):
    # a product whose 20 rows all name the same range around the version
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    numbers = {}
    for i in range(20):
        cve_id = f"CVE-2024-{i:05d}"
        add_cve(conn, cve_id)
        add_row(conn, numbers, cve_id, "acme:thing",
                start="1.0", start_incl=1, end="3.0", end_incl=0)
    store.finish_products(conn)
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")

    versions._compare.cache_clear()
    calls = []
    original = versions.compare_versions

    def counted(a, b):
        calls.append((a, b))
        return original(a, b)

    monkeypatch.setattr(versions, "compare_versions", counted)
    app = api.create_app(make_settings(tmp_path))
    with TestClient(app) as client:
        response = lookup(client, [
            {"ref": "t1", "products": ["acme:thing"], "version": "2.0"},
        ])
    assert response.status_code == 200
    assert len(response.json()["results"]) == 20
    # 20 rows, but only a few pairs of texts, and each is compared exactly
    # once, however often it comes up: the cache means the same two texts
    # are never compared twice, whatever more the repair rule asks for
    assert len(calls) == len(set(calls))
    assert len(calls) > 0


def test_affects_rows_are_read_as_a_stream(data_dir, tmp_path):
    import inspect

    db = tmp_path / (tmp_path / "current.txt").read_text(encoding="utf-8").strip()
    conn = store.open_read(db)
    try:
        numbers = store.lookup_product_numbers(conn, ["f5:nginx"])
        stream = store.iter_affects(conn, numbers.values())
        assert inspect.isgenerator(stream)
        first = next(stream)
        assert set(first) == set(store._AFFECTS_COLUMNS)
        assert len(list(stream)) == 6  # seven rows, the first already read
    finally:
        conn.close()


# ------------------------------------------------------- the "update" answer

def _urow(cve, start="", start_incl=0, end="", end_incl=0, version=""):
    """One affects row carrying its CVE, for the update tests."""
    return {"cve": cve, "version": version, "version_update": "",
            "start": start, "start_incl": start_incl, "end": end,
            "end_incl": end_incl, "platform": 0}


def test_update_is_null_when_no_fix_is_named():
    assert service._repair_from_rows({}, 0, None) == (None, None, {})
    # two affected CVEs, neither row names an end: no candidate at all
    rows = {
        "CVE-2024-0001": [_urow("CVE-2024-0001", version="1.0")],
        "CVE-2024-0002": [_urow("CVE-2024-0002", version="2.0")],
    }
    update, near, _repaired = service._repair_from_rows(rows, 2, None)
    assert update is None and near is None


def test_update_of_one_fix():
    rows = {"CVE-2024-0001": [_urow("CVE-2024-0001", start="1.0",
                                     start_incl=1, end="1.26.3", end_incl=0)]}
    update, _near, _repaired = service._repair_from_rows(rows, 1, None)
    assert update == {"version": "1.26.3", "later_than": False,
                      "repairs": 1, "maybe": 0, "of": 1,
                      "own": 0, "own_urgent": None}


def test_update_takes_the_highest_fix_and_counts_what_it_repairs():
    rows = {
        "A": [_urow("A", start="1.0", start_incl=1, end="1.26.3", end_incl=0)],
        "B": [_urow("B", start="1.0", start_incl=1, end="1.27.0", end_incl=0)],
        "C": [_urow("C", start="1.0", start_incl=1, end="1.26.3", end_incl=0)],
        "D": [_urow("D", version="1.0")],  # no end: judged, not a bound
    }
    update, _near, _repaired = service._repair_from_rows(rows, 4, None)
    # 1.27.0 judges every row "no", D included; 1.26.3 leaves B affected
    assert update == {"version": "1.27.0", "later_than": False,
                      "repairs": 4, "maybe": 0, "of": 4,
                      "own": 0, "own_urgent": None}


def test_update_leaves_out_a_value_that_cannot_be_compared():
    rows = {
        "A": [_urow("A", start="1.0", start_incl=1, end="1.26.3", end_incl=0)],
        "B": [_urow("B", start="1.0", start_incl=1, end="1.27.0", end_incl=0)],
        "C": [_urow("C", start="1.0", start_incl=1,
                    end="not a version", end_incl=0)],
    }
    update, _near, _repaired = service._repair_from_rows(rows, 3, None)
    # at 1.27.0 A and B are "no"; C cannot be compared, so a maybe, not a
    # repair: repairs + maybe is at most of
    assert update == {"version": "1.27.0", "later_than": False,
                      "repairs": 2, "maybe": 1, "of": 3,
                      "own": 0, "own_urgent": None}


def test_lookup_update_null_when_no_fix_is_named(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["globex:nginx"], "version": "1.0"},
    ])
    system = response.json()["systems"][0]
    # CVE-2025-99999 names every version, so it is affected, but names no fix
    assert [entry["cve"] for entry in system["affected"]] == ["CVE-2025-99999"]
    assert system["update"] is None


def test_lookup_update_is_the_highest_fix(client):
    response = lookup(client, [
        {"ref": "t1", "products": ["f5:nginx", "globex:nginx"],
         "version": "1.25.3"},
    ])
    system = response.json()["systems"][0]
    # CVE-2025-23419 names 1.26.3; the other affected name no fix
    assert system["update"] == {
        "version": "1.26.3", "later_than": False, "repairs": 1,
        "maybe": 0, "of": 4, "own": 3, "own_urgent": 2,
    }
