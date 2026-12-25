"""Tests for the facts a CVE gets for the CISA decision table.

The vector rules are tested for CVSS 2, 3.0, 3.1 and 4.0 and for broken
vectors; then the facts through POST /score, POST /lookup and GET /cves/{id},
including that they are absent unless asked for and that a snapshot without
the nvd_extra plugin estimates everything and never fails.
"""

import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_lib import facts, store
from .test_api import make_settings


def facts_from(vector, version, stored=None, kev=False, status="ok"):
    cvss = None if vector is None else {"vector": vector, "version": version}
    return facts.build_facts(status, stored or {}, kev, cvss)


# ------------------------------------------------------------- the vectors

def test_cvss_3_1_automatable_total():
    got = facts_from(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1"
    )
    assert got["automatable"] is True
    assert got["impact"] == "total"
    assert got["estimated"] == ["automatable", "impact"]
    assert got["network"] is True


def test_cvss_3_0_same_rules_as_3_1():
    got = facts_from("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.0")
    assert got["automatable"] is True
    assert got["impact"] == "total"


def test_cvss_3_not_automatable_when_a_condition_fails():
    for vector in (
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # AV not N
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",  # AC not L
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",  # PR not N
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",  # UI not N
    ):
        assert facts_from(vector, "3.1")["automatable"] is False, vector


def test_cvss_3_partial_impact():
    got = facts_from("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H", "3.1")
    assert got["impact"] == "partial"
    assert got["automatable"] is True


def test_cvss_4_uses_vc_vi_and_at():
    got = facts_from(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/SC:N/SI:N/SA:N", "4.0"
    )
    assert got["automatable"] is True
    assert got["impact"] == "total"


def test_cvss_4_with_at_present_is_not_automatable():
    got = facts_from(
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/SC:N/SI:N/SA:N", "4.0"
    )
    assert got["automatable"] is False
    assert got["impact"] == "total"


def test_cvss_4_partial_impact():
    got = facts_from(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/SC:N/SI:N/SA:N", "4.0"
    )
    assert got["impact"] == "partial"


def test_cvss_2_uses_au_and_complete():
    got = facts_from("AV:N/AC:L/Au:N/C:C/I:C/A:C", "2.0")
    assert got["automatable"] is True
    assert got["impact"] == "total"


def test_cvss_2_not_automatable_or_partial():
    assert facts_from("AV:N/AC:M/Au:N/C:C/I:C/A:C", "2.0")["automatable"] is False
    assert facts_from("AV:N/AC:L/Au:S/C:C/I:C/A:C", "2.0")["automatable"] is False
    assert facts_from("AV:N/AC:L/Au:N/C:P/I:P/A:C", "2.0")["impact"] == "partial"


def test_broken_vector_falls_back_to_the_cisa_default():
    for vector in ("not-a-vector", "", "CVSS:3.1", "garbage/with/slashes"):
        got = facts_from(vector, "3.1")
        assert got["automatable"] is False, vector
        assert got["impact"] == "total", vector
        assert got["estimated"] == ["automatable", "impact"]
        assert got["network"] is None, vector


def test_no_vector_at_all_falls_back_to_the_cisa_default():
    got = facts_from(None, "3.1")
    assert got["automatable"] is False
    assert got["impact"] == "total"
    assert got["estimated"] == ["automatable", "impact"]
    assert got["network"] is None


def test_vector_without_a_version_still_gives_the_network():
    # the version names the rules for automatable and impact; without it those
    # fall back to the CISA default, but the network vector needs no version
    got = facts_from("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None)
    assert got["automatable"] is False
    assert got["impact"] == "total"
    assert got["estimated"] == ["automatable", "impact"]
    assert got["network"] is True


def test_network_from_the_vector_when_not_stored():
    assert facts_from("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "3.1")["network"] is False
    # network is never listed in estimated
    assert "network" not in facts_from(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1"
    )["estimated"]


# ------------------------------------------------------------- stored values

def test_stored_values_are_used_and_not_estimated():
    # stored maps the fact to the winning raw value, not the metric id
    stored = {
        "automatable": 0,      # stored False
        "impact": "partial",
        "network": 1,
        "weakness": "CWE-89",
    }
    got = facts.build_facts(
        "ok", stored, True,
        {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "version": "3.1"},
    )
    assert got == {
        "kev": True, "automatable": False, "impact": "partial",
        "estimated": [], "network": True, "weakness": "CWE-89",
        "exploit": None,
    }


def test_one_stored_one_estimated():
    got = facts.build_facts(
        "ok", {"impact": "partial"}, False,
        {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "version": "3.1"},
    )
    assert got["automatable"] is True       # estimated from the vector
    assert got["impact"] == "partial"       # stored
    assert got["estimated"] == ["automatable"]


def test_rejected_and_unknown_have_no_facts():
    assert facts.build_facts("rejected", {}, True, None) is None
    assert facts.build_facts("not found", {}, False, None) is None
    # awaiting analysis is a known CVE: it gets facts, all estimated
    got = facts.build_facts("awaiting analysis", {}, False, None)
    assert got["estimated"] == ["automatable", "impact"]


def test_weakness_only_when_a_text_is_stored():
    assert facts.build_facts("ok", {}, False, None)["weakness"] is None
    assert facts.build_facts(
        "ok", {"weakness": "CWE-77"}, False, None
    )["weakness"] == "CWE-77"


# ------------------------------------------------------------- the endpoints

VECTOR_AUTO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VECTOR_NOT = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L"


def _metrics(vector, version="3.1", key="cvssMetricV31"):
    return json.dumps({
        key: [{
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": version, "vectorString": vector,
                         "baseScore": 9.8, "baseSeverity": "CRITICAL"},
        }]
    })


@pytest.fixture
def data_dir(tmp_path):
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    rows = [
        ("CVE-2024-0001", "ok", _metrics(VECTOR_AUTO)),
        ("CVE-2024-0002", "ok", _metrics(VECTOR_NOT)),
        ("CVE-2024-0003", "rejected", _metrics(VECTOR_AUTO)),
        ("CVE-2024-0004", "ok", None),  # no CVSS at all
        ("CVE-2024-0005", "ok", _metrics(VECTOR_AUTO)),
    ]
    store.insert_cves(conn, [
        {
            "id": cve_id, "feed_year": 2024, "status": status,
            "published": "2024-01-01T00:00:00Z",
            "modified": "2024-02-01T00:00:00Z", "vendor": None,
            "product": None, "description": f"about {cve_id}",
            "metrics": metrics, "kev_added": None,
        }
        for cve_id, status, metrics in rows
    ])
    store.replace_kev(conn, [{
        "id": "CVE-2024-0005", "added": "2024-03-01", "due": "2024-03-15",
        "ransomware": 0, "name": "a known exploited one",
    }])
    # one product with one row, so POST /lookup has something to answer
    numbers = {}
    num = store.product_number(conn, numbers, "acme", "thing")
    store.insert_affects(conn, [
        (num, "CVE-2024-0001", "", "", "1.0", 1, "3.0", 0, 0)
    ])
    store.finish_products(conn)
    store.set_meta_many(conn, {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": "2026-12-21", "kev_version": "2026.12.18",
        "cve_count": str(store.count_cves(conn)),
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
    })
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    return tmp_path


@pytest.fixture
def client(data_dir):
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as test_client:
        yield test_client


def test_score_facts_absent_unless_asked(client):
    plain = client.post("/api/v1/score", json={"cves": ["CVE-2024-0001"]})
    assert "facts" not in plain.json()["results"][0]
    asked = client.post(
        "/api/v1/score", json={"cves": ["CVE-2024-0001"], "facts": True}
    )
    assert "facts" in asked.json()["results"][0]


def test_score_facts_shape_and_values(client):
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003",
                       "CVE-2024-0004", "CVE-2024-0005", "CVE-2099-00001"],
              "facts": True},
    )
    assert response.status_code == 200
    by_cve = {r["cve"]: r for r in response.json()["results"]}
    assert set(by_cve["CVE-2024-0001"]["facts"]) == {
        "kev", "automatable", "impact", "estimated", "network", "weakness",
        "exploit",
    }
    # automatable total, worked out from the vector, not in the KEV catalogue
    assert by_cve["CVE-2024-0001"]["facts"] == {
        "kev": False, "automatable": True, "impact": "total",
        "estimated": ["automatable", "impact"], "network": True,
        "weakness": None, "exploit": None,
    }
    # not automatable, partial, from a harder vector
    assert by_cve["CVE-2024-0002"]["facts"]["automatable"] is False
    assert by_cve["CVE-2024-0002"]["facts"]["impact"] == "partial"
    assert by_cve["CVE-2024-0002"]["facts"]["network"] is False
    # rejected: no facts
    assert by_cve["CVE-2024-0003"]["facts"] is None
    # no CVSS: the CISA default, both estimated
    assert by_cve["CVE-2024-0004"]["facts"] == {
        "kev": False, "automatable": False, "impact": "total",
        "estimated": ["automatable", "impact"], "network": None,
        "weakness": None, "exploit": None,
    }
    # in the KEV catalogue
    assert by_cve["CVE-2024-0005"]["facts"]["kev"] is True
    # unknown: no facts
    assert by_cve["CVE-2099-00001"]["facts"] is None


def test_score_facts_exploit_true_when_stored(tmp_path):
    # a stored exploit value reaches the facts as true, through the API;
    # the snapshot has one CVE and one public source answering the fact
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2024-0001", "feed_year": 2024, "status": "ok",
        "published": "2024-01-01T00:00:00Z",
        "modified": "2024-02-01T00:00:00Z", "vendor": None,
        "product": None, "description": "about it",
        "metrics": _metrics(VECTOR_AUTO), "kev_added": None,
    }])
    manifest = json.dumps({
        "id": "nvd_extra", "name": "NVD extra", "description": "",
        "url": None, "licence": "", "version": 2,
        "metrics": [{"id": "exploit_public", "label": "Exploit public",
                     "type": "flag", "help": "", "fact": "exploit"}],
        "records": [],
    })
    store.set_source_row(conn, "nvd_extra", manifest, 2, "ok",
                         "2026-12-22T00:00:00Z", 1, None)
    nums = store.register_source_metrics(
        conn, "nvd_extra", {"exploit_public": None}
    )
    conn.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2024-0001", nums["exploit_public"], 1),
    )
    store.set_meta_many(conn, {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": "2026-12-21", "kev_version": "2026.12.18",
        "cve_count": "1", "schema_version": store.SCHEMA_VERSION,
        "partial": "false",
    })
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    with TestClient(api.create_app(make_settings(tmp_path))) as client:
        response = client.post(
            "/api/v1/score",
            json={"cves": ["CVE-2024-0001"], "facts": True},
        )
    assert response.status_code == 200
    assert response.json()["results"][0]["facts"]["exploit"] is True


def test_score_facts_must_be_a_boolean(client):
    for bad in ("true", 1, 0, None, [], {}):
        response = client.post(
            "/api/v1/score", json={"cves": ["CVE-2024-0001"], "facts": bad}
        )
        assert response.status_code == 422, bad
    # absent means false, and the real booleans are accepted
    for payload in (
        {"cves": ["CVE-2024-0001"]},
        {"cves": ["CVE-2024-0001"], "facts": True},
        {"cves": ["CVE-2024-0001"], "facts": False},
    ):
        assert client.post("/api/v1/score", json=payload).status_code == 200


def test_lookup_facts(client):
    response = client.post(
        "/api/v1/lookup",
        json={"systems": [{"ref": "t", "products": ["acme:thing"],
                           "version": "2.0"}], "facts": True},
    )
    assert response.status_code == 200
    body = response.json()
    assert [r["cve"] for r in body["results"]] == ["CVE-2024-0001"]
    assert body["results"][0]["facts"]["automatable"] is True
    assert body["results"][0]["facts"]["impact"] == "total"
    # without the option there are no facts
    plain = client.post(
        "/api/v1/lookup",
        json={"systems": [{"ref": "t", "products": ["acme:thing"],
                           "version": "2.0"}]},
    )
    assert "facts" not in plain.json()["results"][0]


def test_cve_detail_always_has_facts(client):
    response = client.get("/api/v1/cves/CVE-2024-0001")
    assert response.status_code == 200
    body = response.json()
    assert body["facts"]["automatable"] is True
    assert body["facts"]["kev"] is False
    # a rejected CVE is answered too, with no facts
    rejected = client.get("/api/v1/cves/CVE-2024-0003")
    assert rejected.status_code == 200
    assert rejected.json()["facts"] is None


def test_facts_without_the_nvd_extra_plugin_estimate_everything(client):
    # this snapshot has no plugin values at all: every automatable and impact
    # is worked out from the vector, and nothing fails
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2024-0001", "CVE-2024-0002"], "facts": True},
    )
    assert response.status_code == 200
    for result in response.json()["results"]:
        got = result["facts"]
        assert got["estimated"] == ["automatable", "impact"]
        assert got["weakness"] is None


def test_facts_single_query_through_score(data_dir, monkeypatch):
    calls = []
    original = store.lookup_extra_values

    def counted(conn, ids, numbers):
        calls.append(list(ids))
        return original(conn, ids, numbers)

    monkeypatch.setattr(store, "lookup_extra_values", counted)
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/score",
            json={"cves": ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004"],
                  "facts": True},
        )
    assert response.status_code == 200
    # exactly one query, carrying all three ids
    assert len(calls) == 1
    assert sorted(calls[0]) == ["CVE-2024-0001", "CVE-2024-0002",
                                "CVE-2024-0004"]