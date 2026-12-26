"""Tests for the plugin parts of the API: GET /sources, the metrics option
of POST /score and extra in the answers. No network, no plugin code runs.
"""

import json
import sys
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_lib import store
from .test_api import LOG4J_METRICS, make_settings

BUILT_AT = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

NVD_EXTRA_MANIFEST = json.dumps({
    "id": "nvd_extra",
    "name": "CISA assessment and links",
    "description": "CISA assessment",
    "url": "https://nvd.nist.gov",
    "licence": "Public domain",
    "version": 1,
    "spec": "nvd_extra",  # stored for the refresh; the API never shows it
    "metrics": [
        {"id": "exploitation", "label": "Exploitation", "type": "category",
         "help": "CISA SSVC status", "scale": None,
         "values": [["none", "None known"], ["poc", "Proof of concept"],
                    ["active", "In attacks"]]},
        {"id": "exploit_link", "label": "Exploit link", "type": "flag",
         "help": "", "scale": None, "values": []},
    ],
})


@pytest.fixture
def plugin_data_dir(tmp_path):
    """A snapshot whose plugin source holds values for the Log4Shell CVE."""
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2021-44228",
        "feed_year": 2021,
        "status": "ok",
        "published": "2021-12-10T06:45Z",
        "modified": "2023-08-01T19:03Z",
        "vendor": "apache",
        "product": "log4j",
        "description": "Apache Log4j2 JNDI features do not validate...",
        "metrics": json.dumps(LOG4J_METRICS),
        "kev_added": None,
    }, {
        # a known CVE without any plugin value
        "id": "CVE-2020-00001",
        "feed_year": 2020,
        "status": "ok",
        "published": "2020-01-01T00:00Z",
        "modified": "2020-02-01T00:00Z",
        "vendor": None,
        "product": None,
        "description": "no plugin values here",
        "metrics": None,
        "kev_added": None,
    }])
    store.replace_epss(conn, [("CVE-2021-44228", 0.97322, 0.99871)])
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "Apache Log4j2 RCE",
    }])
    nums = store.register_source_metrics(conn, "nvd_extra",
                                         ["exploitation", "exploit_link"])
    store.set_source_row(conn, "nvd_extra", NVD_EXTRA_MANIFEST, 1, "ok",
                         BUILT_AT, 1, None)
    conn.executemany(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        [("CVE-2021-44228", nums["exploitation"], "active"),
         ("CVE-2021-44228", nums["exploit_link"], 1)],
    )
    store.set_meta_many(conn, {
        "built_at": BUILT_AT,
        "epss_date": "2026-12-21",
        "kev_version": "2026.12.18",
        "cve_count": "2",
        "schema_version": store.SCHEMA_VERSION,
        "partial": "false",
    })
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    return tmp_path


@pytest.fixture
def plugin_client(plugin_data_dir):
    app = api.create_app(make_settings(plugin_data_dir))
    with TestClient(app) as test_client:
        yield test_client


# ---------------------------------------------------------------- GET /sources


def test_sources_shape(plugin_client):
    response = plugin_client.get("/api/v1/sources")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"sources", "not_loaded"}
    assert body["not_loaded"] == 0  # the snapshot has no not_loaded key
    sources = body["sources"]
    # built-in sources first, then plugins by id
    assert [s["id"] for s in sources] == ["nvd", "epss", "kev", "nvd_extra"]
    nvd = sources[0]
    assert set(nvd) == {
        "id", "name", "description", "url", "licence", "builtin", "status",
        "updated_at", "cves", "error", "skipped", "metrics",
    }
    assert nvd["builtin"] is True
    assert nvd["status"] == "ok"
    assert nvd["updated_at"] == BUILT_AT
    assert nvd["cves"] == 2  # the row count of the snapshot
    assert nvd["error"] is None
    assert nvd["skipped"] is None  # built-in sources have no skipped count
    metric_ids = [m["id"] for m in nvd["metrics"]]
    assert metric_ids == ["cvss.score", "published"]
    for metric in nvd["metrics"]:
        assert set(metric) == {"id", "label", "help", "type", "scale", "field"}
        assert metric["id"] == metric["field"]  # built-in: id equals field
    assert nvd["metrics"][0]["type"] == "number"
    assert nvd["metrics"][0]["scale"] == "linear"
    assert nvd["metrics"][1]["type"] == "date"
    assert nvd["metrics"][1]["scale"] is None

    epss = sources[1]
    assert [m["id"] for m in epss["metrics"]] == ["epss.score"]
    assert epss["metrics"][0]["type"] == "percent"
    assert epss["cves"] == 1

    kev = sources[2]
    assert [m["id"] for m in kev["metrics"]] == [
        "kev.added", "kev.due", "kev.ransomware",
    ]
    assert [m["type"] for m in kev["metrics"]] == ["date", "date", "flag"]

    # the plugin source, from the stored manifest; the API never reads code
    extra = sources[3]
    assert extra["builtin"] is False
    assert extra["name"] == "CISA assessment and links"
    assert extra["description"] == "CISA assessment"
    assert extra["url"] == "https://nvd.nist.gov"
    assert extra["licence"] == "Public domain"
    assert extra["status"] == "ok"
    assert extra["updated_at"] == BUILT_AT
    assert extra["cves"] == 1
    assert extra["error"] is None
    # nvd_extra reads the NVD feeds: no skipped count before a first update
    assert extra["skipped"] is None
    # the manifest carries the THREAT_PLUGINS spec; the answer must not
    assert "spec" not in extra
    assert set(extra["metrics"][0]) == {
        "id", "label", "help", "type", "scale", "field", "values",
    }
    assert extra["metrics"][0]["id"] == "nvd_extra.exploitation"
    assert extra["metrics"][0]["field"] == "extra"
    assert extra["metrics"][0]["values"] == [
        {"value": "none", "label": "None known"},
        {"value": "poc", "label": "Proof of concept"},
        {"value": "active", "label": "In attacks"},
    ]
    # values only for category; scale null outside number
    assert "values" not in extra["metrics"][1]
    assert extra["metrics"][1]["scale"] is None


def test_sources_head_works(plugin_client):
    assert plugin_client.head("/api/v1/sources").status_code == 200


def test_sources_no_data(tmp_path):
    client = TestClient(api.create_app(make_settings(tmp_path / "empty")))
    response = client.get("/api/v1/sources")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "no_data"


def test_sources_without_plugin_tables(tmp_path):
    # a snapshot from before plugins: built-in sources only
    data_dir = tmp_path
    db = data_dir / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    conn.execute("DROP TABLE sources")
    conn.execute("DROP TABLE source_metrics")
    conn.execute("DROP TABLE source_values")
    conn.commit()
    store.set_meta_many(conn, {
        "built_at": BUILT_AT, "cve_count": "0", "schema_version": "2",
        "partial": "false",
    })
    conn.close()
    (data_dir / "current.txt").write_text(db.name, encoding="utf-8")

    client = TestClient(api.create_app(make_settings(data_dir)))
    response = client.get("/api/v1/sources")
    assert response.status_code == 200
    ids = [s["id"] for s in response.json()["sources"]]
    assert ids == ["nvd", "epss", "kev"]


def test_sources_counts_computed_once_per_snapshot(plugin_data_dir, monkeypatch):
    # the row counts are worked out once per snapshot, not per request
    calls = []
    real_count_cves = store.count_cves

    def counting(conn):
        calls.append(1)
        return real_count_cves(conn)

    monkeypatch.setattr(store, "count_cves", counting)
    client = TestClient(api.create_app(make_settings(plugin_data_dir)))
    for _ in range(3):
        assert client.get("/api/v1/sources").status_code == 200
    assert len(calls) == 1


def test_sources_skipped_counts_and_not_loaded(tmp_path):
    # a source carries its skipped counts; not_loaded is a top-level count
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2021-44228", "feed_year": 2021, "status": "ok",
        "published": None, "modified": None, "vendor": None, "product": None,
        "description": None, "metrics": None, "kev_added": None,
    }])
    cost_nums = store.register_source_metrics(conn, "asset_cost", ["cost"])
    store.set_source_row(
        conn, "asset_cost",
        json.dumps({"id": "asset_cost", "name": "cost", "description": "",
                    "url": None, "licence": "", "version": 1,
                    "metrics": [{"id": "cost", "label": "Cost", "type": "number",
                                 "help": "", "scale": "linear", "values": []}]}),
        1, "ok", BUILT_AT, 1, None,
    )
    conn.execute(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        ("CVE-2021-44228", cost_nums["cost"], 5),
    )
    store.set_meta_many(conn, {
        "built_at": BUILT_AT, "cve_count": "1",
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
        "plugin_asset_cost_skipped": '{"values": 2, "ids": 1}',
        "plugins_not_loaded": "3",
    })
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")

    client = TestClient(api.create_app(make_settings(tmp_path)))
    response = client.get("/api/v1/sources")
    assert response.status_code == 200
    body = response.json()
    assert body["not_loaded"] == 3
    by_id = {s["id"]: s for s in body["sources"]}
    assert by_id["asset_cost"]["skipped"] == {"values": 2, "ids": 1}
    assert by_id["nvd"]["skipped"] is None  # built-in source


# ---------------------------------------------------------------- score metrics


def test_score_with_metrics_adds_extra(plugin_client):
    response = plugin_client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228", "CVE-2099-00001"],
              "metrics": ["nvd_extra.exploitation", "nvd_extra.exploit_link"]},
    )
    assert response.status_code == 200
    results = response.json()["results"]
    known, unknown = results[0], results[1]
    assert known["extra"] == {
        "nvd_extra.exploitation": "active",
        "nvd_extra.exploit_link": True,  # the flag leaves as true/false
    }
    # unknown means null, never "no"
    assert unknown["extra"] == {
        "nvd_extra.exploitation": None,
        "nvd_extra.exploit_link": None,
    }


def test_score_without_metrics_has_no_extra(plugin_client):
    response = plugin_client.post(
        "/api/v1/score", json={"cves": ["CVE-2021-44228"]}
    )
    assert response.status_code == 200
    assert "extra" not in response.json()["results"][0]


def test_score_metrics_deduplicated(plugin_client):
    response = plugin_client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"],
              "metrics": ["nvd_extra.exploitation", "nvd_extra.exploitation"]},
    )
    assert response.status_code == 200
    extra = response.json()["results"][0]["extra"]
    assert extra == {"nvd_extra.exploitation": "active"}


def test_score_metrics_unknown_is_422(plugin_client):
    response = plugin_client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"], "metrics": ["nvd_extra.nope"]},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"

    # built-in metric names are not plugin metrics
    response = plugin_client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"], "metrics": ["cvss.score"]},
    )
    assert response.status_code == 422


def test_score_metrics_without_plugin_tables_is_422(tmp_path):
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    conn.execute("DROP TABLE sources")
    conn.execute("DROP TABLE source_metrics")
    conn.execute("DROP TABLE source_values")
    store.set_meta_many(conn, {"built_at": BUILT_AT, "schema_version": "2",
                               "partial": "false"})
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")

    client = TestClient(api.create_app(make_settings(tmp_path)))
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"], "metrics": ["nvd_extra.exploitation"]},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_metrics_too_many_is_422(plugin_client):
    metrics = [f"nvd_extra.m{i}" for i in range(21)]
    response = plugin_client.post(
        "/api/v1/score", json={"cves": ["CVE-2021-44228"], "metrics": metrics}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"

    # 20 is fine in shape (unknown ones then give 422, not 413)
    metrics = [f"nvd_extra.m{i}" for i in range(20)]
    response = plugin_client.post(
        "/api/v1/score", json={"cves": [], "metrics": metrics}
    )
    assert response.status_code == 422  # unknown metric, not "too many"
    assert response.json()["error"]["code"] == "validation"


def test_score_metrics_bad_shapes_are_422(plugin_client):
    for bad in ("nvd_extra.exploitation", 5, {"a": 1}, [1], [None], [{}]):
        response = plugin_client.post(
            "/api/v1/score", json={"cves": ["CVE-2021-44228"], "metrics": bad}
        )
        assert response.status_code == 422, bad
        assert response.json()["error"]["code"] == "validation"


def test_score_metric_with_unpaired_surrogate_is_422(plugin_client):
    # an unpaired surrogate cannot be stored or queried; it is an unknown
    # metric (422), never a 500. httpx refuses to encode a lone surrogate,
    # so send the escaped form as raw bytes.
    response = plugin_client.post(
        "/api/v1/score",
        content=b'{"cves": ["CVE-2021-44228"], "metrics": ["\\ud800"]}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_extra_holds_values_from_two_sources(tmp_path):
    # two sources for one CVE: both values in one Result
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2021-44228", "feed_year": 2021, "status": "ok",
        "published": None, "modified": None, "vendor": None, "product": None,
        "description": None, "metrics": None, "kev_added": None,
    }])
    cost_nums = store.register_source_metrics(conn, "asset_cost", ["cost"])
    owner_nums = store.register_source_metrics(conn, "asset_owner", ["owner"])
    store.set_source_row(
        conn, "asset_cost",
        json.dumps({"id": "asset_cost", "name": "cost", "description": "",
                    "url": None, "licence": "", "version": 1,
                    "metrics": [{"id": "cost", "label": "Cost", "type": "number",
                                 "help": "", "scale": "linear", "values": []}]}),
        1, "ok", BUILT_AT, 1, None,
    )
    store.set_source_row(
        conn, "asset_owner",
        json.dumps({"id": "asset_owner", "name": "owner", "description": "",
                    "url": None, "licence": "", "version": 1,
                    "metrics": [{"id": "owner", "label": "Owner", "type": "text",
                                 "help": "", "scale": None, "values": []}]}),
        1, "ok", BUILT_AT, 1, None,
    )
    conn.executemany(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        [("CVE-2021-44228", cost_nums["cost"], 5),
         ("CVE-2021-44228", owner_nums["owner"], "Acme")],
    )
    store.set_meta_many(conn, {"built_at": BUILT_AT, "cve_count": "1",
                               "schema_version": store.SCHEMA_VERSION,
                               "partial": "false"})
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")

    client = TestClient(api.create_app(make_settings(tmp_path)))
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"],
              "metrics": ["asset_cost.cost", "asset_owner.owner"]},
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["extra"] == {
        "asset_cost.cost": 5,
        "asset_owner.owner": "Acme",
    }


def test_score_plugin_data_never_changes_priority(plugin_client):
    without = plugin_client.post(
        "/api/v1/score", json={"cves": ["CVE-2021-44228"]}
    ).json()["results"][0]
    with_metrics = plugin_client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"],
              "metrics": ["nvd_extra.exploitation", "nvd_extra.exploit_link"]},
    ).json()["results"][0]
    assert with_metrics["priority"] == without["priority"] == "P1+"
    assert with_metrics["reason"] == without["reason"]
    assert set(with_metrics) - {"extra"} == set(without)


# ---------------------------------------------------------------- cves/{id} extra


def test_cve_detail_extra_holds_every_known_value(plugin_client):
    response = plugin_client.get("/api/v1/cves/CVE-2021-44228")
    assert response.status_code == 200
    body = response.json()
    assert body["extra"] == {
        "nvd_extra.exploitation": "active",
        "nvd_extra.exploit_link": True,
    }
    # the contract Result keys, plus description/modified/extra/facts
    assert set(body) == {
        "cve", "priority", "reason", "status", "cvss", "epss", "kev",
        "vendor", "product", "published", "description", "modified", "extra",
        "facts",
    }
    # facts is always here; this snapshot stores no fact values, so they are
    # worked out from the vector or null
    assert set(body["facts"]) == {
        "kev", "automatable", "impact", "estimated", "network", "weakness",
        "exploit",
    }


def test_cve_detail_extra_empty_when_nothing_known(plugin_client):
    # CVE-2020-00001 is known but has no plugin values: extra is {}
    response = plugin_client.get("/api/v1/cves/CVE-2020-00001")
    assert response.status_code == 200
    assert response.json()["extra"] == {}

    # an unknown id is still 404
    response = plugin_client.get("/api/v1/cves/CVE-2099-00001")
    assert response.status_code == 404


def test_flags_leave_as_json_true_and_false(tmp_path):
    # a flag metric, one CVE true and one false: the answers must carry the
    # JSON literals true and false on the response text, never 1 and 0
    # (in Python 1 == True, so a dict comparison would not catch it)
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [
        {"id": "CVE-2021-44228", "feed_year": 2021, "status": "ok",
         "published": None, "modified": None, "vendor": None, "product": None,
         "description": None, "metrics": None, "kev_added": None},
        {"id": "CVE-2020-00001", "feed_year": 2020, "status": "ok",
         "published": None, "modified": None, "vendor": None, "product": None,
         "description": None, "metrics": None, "kev_added": None},
    ])
    nums = store.register_source_metrics(conn, "nvd_extra", ["exploit_link"])
    store.set_source_row(
        conn, "nvd_extra",
        json.dumps({"id": "nvd_extra", "name": "CISA", "description": "",
                    "url": None, "licence": "", "version": 1,
                    "metrics": [{"id": "exploit_link", "label": "Exploit link",
                                 "type": "flag", "help": "", "scale": None,
                                 "values": []}]}),
        1, "ok", BUILT_AT, 2, None,
    )
    conn.execute(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        ("CVE-2021-44228", nums["exploit_link"], 1),
    )
    conn.execute(
        "INSERT OR REPLACE INTO source_values (cve, metric, value) "
        "VALUES (?,?,?)",
        ("CVE-2020-00001", nums["exploit_link"], 0),
    )
    store.set_meta_many(conn, {"built_at": BUILT_AT, "cve_count": "2",
                               "schema_version": store.SCHEMA_VERSION,
                               "partial": "false"})
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")

    client = TestClient(api.create_app(make_settings(tmp_path)))

    # /score: the flag leaves as true and false in the answer text
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228", "CVE-2020-00001"],
              "metrics": ["nvd_extra.exploit_link"]},
    )
    assert response.status_code == 200
    text = response.text
    assert '"nvd_extra.exploit_link":true' in text
    assert '"nvd_extra.exploit_link":false' in text
    assert '"nvd_extra.exploit_link":1' not in text
    assert '"nvd_extra.exploit_link":0' not in text

    # /cves/{id}: true for one CVE, false for the other
    assert '"nvd_extra.exploit_link":true' in client.get(
        "/api/v1/cves/CVE-2021-44228").text
    assert '"nvd_extra.exploit_link":false' in client.get(
        "/api/v1/cves/CVE-2020-00001").text


# ---------------------------------------------------------------- no plugin code


def test_no_plugin_code_runs_during_requests(plugin_data_dir, monkeypatch, tmp_path):
    # THREAT_PLUGINS names a plugin whose methods raise and a module that
    # cannot be imported; the API must answer from the snapshot alone and
    # must never import either
    monkeypatch.setenv(
        "THREAT_PLUGINS", "tpmod_poison:Poison,tpmod_missing:Nope"
    )
    poison = tmp_path / "tpmod_poison.py"
    poison.write_text(
        "import cveque_api.plugins as plugins\n"
        "class Poison(plugins.Plugin):\n"
        "    id = 'poison'\n"
        "    name = 'Poison'\n"
        "    metrics = (plugins.Metric('x', 'X', 'number'),)\n"
        "    def rows(self, ctx):\n"
        "        raise RuntimeError('poison rows')\n"
        "        yield\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in ("tpmod_poison", "tpmod_missing"):
        sys.modules.pop(name, None)

    client = TestClient(api.create_app(make_settings(plugin_data_dir)))
    assert client.get("/api/v1/sources").status_code == 200
    assert client.get("/api/v1/meta").status_code == 200
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"],
              "metrics": ["nvd_extra.exploitation"]},
    )
    assert response.status_code == 200
    assert response.json()["results"][0]["extra"] == {
        "nvd_extra.exploitation": "active",
    }
    assert client.get("/api/v1/cves/CVE-2021-44228").status_code == 200

    # nothing was imported, nothing ran
    assert "tpmod_poison" not in sys.modules
    assert "tpmod_missing" not in sys.modules
