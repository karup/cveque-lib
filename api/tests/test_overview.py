"""GET /overview through the API: the route, the shape, the period, the
errors. The snapshot is the fixture one of the library tests, built here
with the real store API; no network.
"""

import json

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_api.settings import Settings as ApiSettings
from cveque_lib import environment, overview, store
from cveque_lib.config import Settings as LibSettings

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def make_settings(data_dir):
    return ApiSettings(
        lib=LibSettings(data_dir=data_dir, auto_refresh=False),
        host="127.0.0.1", port=0, cors_origins=(),
    )


@pytest.fixture
def data_dir(tmp_path):
    """A snapshot with one P1+ CVE, the overviews stored."""
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2026-0001",
        "feed_year": 2026,
        "status": "ok",
        "published": "2026-12-20T10:00:00Z",
        "modified": "2026-12-21T10:00:00Z",
        "vendor": "apache",
        "product": "tomcat",
        "description": "A remote code execution flaw in Apache Tomcat.",
        "metrics": json.dumps({
            "cvssMetricV31": [{
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": VECTOR,
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                },
            }],
        }),
        "kev_added": None,
    }])
    store.replace_epss(conn, [("CVE-2026-0001", 0.9, 0.9)])
    store.replace_kev(conn, [{
        "id": "CVE-2026-0001", "added": "2026-12-14", "due": "2027-01-01",
        "ransomware": 0, "name": "Apache Tomcat",
        "vendor_project": "Apache", "product": "Tomcat",
    }])
    places, does = overview.from_environment(environment.load_environment())
    overview.build_overviews(conn, places=places, does=does)
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    return tmp_path


def test_the_route_is_in_the_table():
    routes = {
        (method, path) for methods, path, _op in api.ROUTES
        for method in methods
    }
    assert ("GET", "/api/v1/overview") in routes
    assert ("HEAD", "/api/v1/overview") in routes


def test_get_overview_shape(data_dir):
    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.get("/api/v1/overview")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "period", "since", "total", "unscored", "counts",
        "first_total", "first", "next_total", "next", "dots",
    }
    assert body["period"] == "week"
    assert body["since"] == "2026-12-13"  # anchor 2026-12-20 minus 7
    assert body["total"] == 1
    assert body["unscored"] == 0
    assert body["counts"] == {
        "P1+": 1, "P1": 0, "P2": 0, "P3": 0, "P4": 0,
    }
    assert body["first_total"] == 1
    entry = body["first"][0]
    assert entry["cve"] == "CVE-2026-0001"
    assert entry["priority"] == "P1+"
    assert entry["name"] == "Apache Tomcat"
    # the fixture snapshot names no product for this CVE: null, never
    # invented from the name
    assert entry["product"] is None
    assert entry["kind"] == "web"
    assert entry["way"] == "direct"
    assert entry["packages"] == []
    assert entry["packages_total"] == 0
    assert entry["can"] is None
    assert entry["weakness"] is None
    assert entry["cvss"] == 9.8
    assert entry["epss"] == 0.9
    assert entry["kev_added"] == "2026-12-14"
    assert entry["exploit"] is None  # no exploit fact in the snapshot
    assert body["dots"] == []


def test_head_overview(data_dir):
    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.head("/api/v1/overview")
    assert response.status_code == 200
    assert response.text == ""  # HEAD carries no body


@pytest.mark.parametrize("period", ["week", "month", "year"])
def test_every_period_answers(data_dir, period):
    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.get("/api/v1/overview", params={"period": period})
    assert response.status_code == 200
    assert response.json()["period"] == period


def test_bad_period_is_422(data_dir):
    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.get("/api/v1/overview", params={"period": "decade"})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation"


def test_no_snapshot_is_503(tmp_path):
    client = TestClient(api.create_app(make_settings(tmp_path / "empty")))
    response = client.get("/api/v1/overview")
    assert response.status_code == 503
    assert response.json() == {
        "error": {"code": "no_data", "message": "no snapshot data available"},
    }


def test_overview_works_without_plugins(data_dir):
    # the overview never needs a plugin: packages and weakness simply
    # absent, the route still answers
    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.get("/api/v1/overview")
    assert response.status_code == 200


def test_overview_next_passes_through(tmp_path):
    # a snapshot with one P2 CVE CISA calls automatable with total
    # impact: the answer passes through the API, "next" and "next_total"
    # and all
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2026-0001",
        "feed_year": 2026,
        "status": "ok",
        "published": "2026-12-20T10:00:00Z",
        "modified": "2026-12-21T10:00:00Z",
        "vendor": "apache",
        "product": "tomcat",
        "description": "A flaw with a low EPSS.",
        "metrics": json.dumps({
            "cvssMetricV31": [{
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": VECTOR,
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                },
            }],
        }),
        "kev_added": None,
    }])
    store.replace_epss(conn, [("CVE-2026-0001", 0.1, 0.1)])  # a P2
    manifest = json.dumps({
        "id": "cisa", "name": "CISA", "description": "",
        "url": None, "licence": "", "version": 1,
        "metrics": [
            {"id": "automatable", "label": "Automatable", "type": "flag",
             "help": "", "fact": "automatable"},
            {"id": "impact", "label": "Impact", "type": "category",
             "help": "", "fact": "impact"},
        ],
        "records": [],
    })
    store.set_source_row(conn, "cisa", manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(
        conn, "cisa", {"automatable": 1, "impact": "total"}
    )
    conn.executemany(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        [("CVE-2026-0001", nums["automatable"], 1),
         ("CVE-2026-0001", nums["impact"], "total")],
    )
    places, does = overview.from_environment(environment.load_environment())
    overview.build_overviews(conn, places=places, does=does)
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    client = TestClient(api.create_app(make_settings(tmp_path)))
    body = client.get("/api/v1/overview").json()
    assert body["next_total"] == 1
    assert [e["cve"] for e in body["next"]] == ["CVE-2026-0001"]
    assert body["next"][0]["priority"] == "P2"