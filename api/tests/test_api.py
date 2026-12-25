"""Tests for app.py: contract shapes, errors, limits. No network."""

import asyncio
import inspect
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_api.settings import Settings as ApiSettings
from cveque_lib import NVD_NOTICE, service, store
from cveque_lib.config import Settings as LibSettings

LOG4J_METRICS = {
    "cvssMetricV31": [
        {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "baseScore": 10.0,
                "baseSeverity": "CRITICAL",
            },
        }
    ]
}

# The settings the library owns; the rest belong to the API.
_LIB_KEYS = frozenset({
    "max_cves", "cvss_threshold", "epss_threshold", "cvss_version",
    "auto_refresh", "plugins",
})


def make_settings(data_dir, **over):
    """An API Settings with the library settings nested, for the tests."""
    lib_over = {k: over.pop(k) for k in list(over) if k in _LIB_KEYS}
    lib = LibSettings(data_dir=data_dir, **lib_over)
    api_defaults = dict(host="127.0.0.1", port=0, cors_origins=())
    api_defaults.update(over)
    return ApiSettings(lib=lib, **api_defaults)


@pytest.fixture
def data_dir(tmp_path):
    """A small snapshot with Log4Shell in cves, epss and kev."""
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
    }])
    store.replace_epss(conn, [("CVE-2021-44228", 0.97322, 0.99871)])
    store.replace_kev(conn, [{
        "id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
        "ransomware": 1, "name": "Apache Log4j2 RCE",
    }])
    store.set_meta_many(conn, {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": "2026-12-21",
        "kev_version": "2026.12.18",
        "cve_count": "1",
        "schema_version": store.SCHEMA_VERSION,
        "partial": "false",
    })
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    return tmp_path


@pytest.fixture
def client(data_dir):
    app = api.create_app(make_settings(data_dir))
    with TestClient(app) as test_client:
        yield test_client


# ---------------------------------------------------------------- health / meta


def test_health_ok(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "refreshing": False}


def test_health_no_data(tmp_path):
    app = api.create_app(make_settings(tmp_path / "empty"))
    client = TestClient(app)
    response = client.get("/api/v1/health")
    assert response.status_code == 503
    assert response.json() == {"status": "no_data", "refreshing": False}


def test_meta_shape(client):
    response = client.get("/api/v1/meta")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "built_at", "epss_date", "kev_version", "cve_count", "kev_count",
        "stale", "refreshing", "last_refresh_error", "limits", "defaults",
        "notice",
    }
    assert body["epss_date"] == "2026-12-21"
    assert body["kev_version"] == "2026.12.18"
    assert body["cve_count"] == 1
    assert body["kev_count"] == 1
    assert body["stale"] is False
    assert body["refreshing"] is False
    assert body["last_refresh_error"] is None
    assert body["limits"] == {"max_cves": 10000}
    assert body["defaults"] == {
        "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3,
    }
    assert body["notice"] == NVD_NOTICE


def test_meta_stale_when_old(tmp_path):
    old = (datetime.now(timezone.utc) - timedelta(hours=72)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.set_meta(conn, "built_at", old)
    conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    client = TestClient(api.create_app(make_settings(tmp_path)))
    assert client.get("/api/v1/meta").json()["stale"] is True


# ---------------------------------------------------------------- score


def test_score_contract_shape(client):
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228", "cve-2021-44228", "not-a-cve",
                       "CVE-2099-00001"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"meta", "summary", "invalid", "results"}
    assert set(body["meta"]) == {
        "built_at", "epss_date", "cvss_threshold", "epss_threshold", "cvss_version",
    }
    assert body["meta"]["cvss_threshold"] == 6.0
    assert body["meta"]["epss_threshold"] == 0.2
    assert body["meta"]["cvss_version"] == 3
    assert body["invalid"] == ["NOT-A-CVE"]
    # one row per unique valid id, in request order
    assert [r["cve"] for r in body["results"]] == ["CVE-2021-44228", "CVE-2099-00001"]
    result = body["results"][0]
    assert set(result) == {
        "cve", "priority", "reason", "status", "cvss", "epss", "kev",
        "vendor", "product", "published",
    }
    assert result["status"] == "ok"
    assert result["priority"] == "P1+"  # in KEV
    assert result["cvss"]["score"] == 10.0
    assert result["epss"] == {"score": 0.97322, "percentile": 0.99871}
    assert result["kev"]["ransomware"] is True
    assert result["vendor"] == "apache"
    assert result["product"] == "log4j"
    assert result["published"] == "2021-12-10T06:45Z"
    assert body["summary"] == {
        "submitted": 2, "P1+": 1, "P1": 0, "P2": 0, "P3": 0, "P4": 0,
        "Unscored": 1,
    }


def test_score_options_and_echo(client):
    response = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"], "cvss_threshold": 7.5,
              "epss_threshold": 0.3, "cvss_version": 4},
    )
    assert response.status_code == 200
    meta = response.json()["meta"]
    assert meta["cvss_threshold"] == 7.5
    assert meta["epss_threshold"] == 0.3
    assert meta["cvss_version"] == 4


def test_score_validation_errors(client):
    cases = [
        ("missing cves", {}),
        ("cves not a list", {"cves": "CVE-2021-44228"}),
        ("bad cvss threshold", {"cves": [], "cvss_threshold": 11}),
        ("negative cvss threshold", {"cves": [], "cvss_threshold": -0.5}),
        ("bad epss threshold", {"cves": [], "epss_threshold": 1.5}),
        ("bad cvss version", {"cves": [], "cvss_version": 5}),
        ("cvss version not integer", {"cves": [], "cvss_version": 3.5}),
    ]
    for name, payload in cases:
        response = client.post("/api/v1/score", json=payload)
        assert response.status_code == 422, name
        body = response.json()
        assert set(body) == {"error"}, name
        assert body["error"]["code"] == "validation", name


def test_score_nan_threshold_rejected(client):
    response = client.post(
        "/api/v1/score",
        content=json.dumps({"cves": [], "cvss_threshold": float("nan")}),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_lone_surrogate_is_replaced_not_500(client):
    # a lone surrogate cannot be encoded in the JSON answer; the server
    # must replace it and answer 200, not 500. Send the escaped form as
    # raw bytes (httpx itself refuses to encode a lone surrogate).
    response = client.post(
        "/api/v1/score",
        content=b'{"cves": ["\\ud800"]}',
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["invalid"] == ["\ufffd"]
    assert body["results"] == []
    assert body["summary"]["submitted"] == 0


def test_score_huge_threshold_is_validation_not_500(client):
    # a 401-digit integer overflows float(); that must be a 422, not a 500
    huge = int("1" + "0" * 400)
    response = client.post("/api/v1/score", json={"cves": [], "cvss_threshold": huge})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_invalid_json_body(client):
    response = client.post("/api/v1/score", content=b"{not json",
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_deeply_nested_json_is_validation_not_500(client):
    deep = b"[" * 5000 + b"]" * 5000
    response = client.post(
        "/api/v1/score", content=deep,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation"


def test_score_non_string_ids_are_not_text(client):
    response = client.post(
        "/api/v1/score",
        json={"cves": [1, None, {"a": 1}, ["x"], "CVE-2021-44228"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["invalid"] == ["(not text)"]
    assert [r["cve"] for r in body["results"]] == ["CVE-2021-44228"]


def test_score_too_many_cves(tmp_path):
    client = TestClient(api.create_app(make_settings(tmp_path, max_cves=3)))
    # note: no data needed to hit the count check? data is required first?
    response = client.post("/api/v1/score", json={"cves": ["CVE-2021-00001"] * 4})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "too_many_cves"


def test_score_no_data(tmp_path):
    client = TestClient(api.create_app(make_settings(tmp_path / "empty")))
    response = client.post("/api/v1/score", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "no_data"


def test_score_10000_ids_under_3s(data_dir):
    conn = store.open_read(data_dir / "threat-20261222T000000Z.db")
    rows = [
        {
            "id": f"CVE-2015-{i:06d}", "feed_year": 2015, "status": "ok",
            "published": None, "modified": None, "vendor": None, "product": None,
            "description": None, "metrics": json.dumps(LOG4J_METRICS),
            "kev_added": None,
        }
        for i in range(10000)
    ]
    conn.close()
    write_conn = store.connect_new(data_dir / "threat-20261222T000000Z.db")
    store.insert_cves(write_conn, rows)
    write_conn.close()

    ids = [f"CVE-2015-{i:06d}" for i in range(10000)]
    with TestClient(api.create_app(make_settings(data_dir))) as client:
        started = time.monotonic()
        response = client.post("/api/v1/score", json={"cves": ids})
        elapsed = time.monotonic() - started
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["submitted"] == 10000
    assert len(body["results"]) == 10000
    assert elapsed < 3.0, f"10k ids took {elapsed:.2f}s"


def test_score_10000_ids_with_facts_under_5s(data_dir):
    # the facts for every id come from one query, not one each; with them
    # the whole score still runs fast enough
    conn = store.open_read(data_dir / "threat-20261222T000000Z.db")
    rows = [
        {
            "id": f"CVE-2015-{i:06d}", "feed_year": 2015, "status": "ok",
            "published": None, "modified": None, "vendor": None, "product": None,
            "description": None, "metrics": json.dumps(LOG4J_METRICS),
            "kev_added": None,
        }
        for i in range(10000)
    ]
    conn.close()
    write_conn = store.connect_new(data_dir / "threat-20261222T000000Z.db")
    store.insert_cves(write_conn, rows)
    write_conn.close()

    ids = [f"CVE-2015-{i:06d}" for i in range(10000)]
    with TestClient(api.create_app(make_settings(data_dir))) as client:
        started = time.monotonic()
        response = client.post(
            "/api/v1/score", json={"cves": ids, "facts": True}
        )
        elapsed = time.monotonic() - started
    assert response.status_code == 200
    body = response.json()
    assert len(body["results"]) == 10000
    assert body["results"][0]["facts"] is not None
    assert elapsed < 5.0, f"10k ids with facts took {elapsed:.2f}s"


# ---------------------------------------------------------------- cves/{id}


def test_cve_detail_shape(client):
    response = client.get("/api/v1/cves/CVE-2021-44228")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "cve", "priority", "reason", "status", "cvss", "epss", "kev",
        "vendor", "product", "published", "description", "modified", "extra",
        "facts",
    }
    assert body["description"].startswith("Apache Log4j2")
    assert body["published"] == "2021-12-10T06:45Z"
    assert body["priority"] == "P1+"
    # no plugin values in this snapshot: extra is empty, and the facts are
    # worked out from the vector (CVE-2021-44228 is in the KEV catalogue)
    assert body["extra"] == {}
    assert body["facts"] == {
        "kev": True, "automatable": True, "impact": "total",
        "estimated": ["automatable", "impact"], "network": True,
        "weakness": None, "exploit": None,
    }


def test_cve_detail_query_options(client):
    response = client.get(
        "/api/v1/cves/CVE-2021-44228",
        params={"cvss_threshold": "8", "epss_threshold": "0.5",
                "cvss_version": "4"},
    )
    assert response.status_code == 200
    bad = client.get("/api/v1/cves/CVE-2021-44228", params={"cvss_threshold": "99"})
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "validation"


def test_cve_detail_unknown_and_malformed(client):
    unknown = client.get("/api/v1/cves/CVE-2099-00001")
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "not_found"

    malformed = client.get("/api/v1/cves/not-a-cve")
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation"


def test_cve_detail_no_data(tmp_path):
    client = TestClient(api.create_app(make_settings(tmp_path / "empty")))
    response = client.get("/api/v1/cves/CVE-2021-44228")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "no_data"


# ---------------------------------------------------------------- errors


def test_internal_error_has_no_exception_text(data_dir, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("secret internals with a path C:\\data\\x.db")

    monkeypatch.setattr(service, "score_ids", boom)
    client = TestClient(api.create_app(make_settings(data_dir)),
                        raise_server_exceptions=False)
    response = client.post("/api/v1/score", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 500
    body = response.json()
    assert body == {"error": {"code": "internal",
                              "message": "internal server error"}}
    assert "secret" not in response.text


def test_internal_error_has_security_headers(data_dir, monkeypatch):
    # the generic handler runs outside the security-headers middleware,
    # so it must set the headers itself
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(service, "score_ids", boom)
    client = TestClient(api.create_app(make_settings(data_dir)),
                        raise_server_exceptions=False)
    response = client.post("/api/v1/score", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 500
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["content-security-policy"].startswith("default-src 'none'")
    assert response.headers["cache-control"] == "no-store"
    # task 59: the two cross-origin headers on every answer
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["cross-origin-opener-policy"] == "same-origin"


def test_head_works_like_get_on_get_routes(client):
    assert client.head("/api/v1/health").status_code == 200
    assert client.head("/api/v1/meta").status_code == 200
    assert client.head("/api/v1/cves/CVE-2021-44228").status_code == 200
    # HEAD on a POST-only route is still a method error (HTTP does not
    # deliver bodies on HEAD; the shape is covered by the GET test above)
    assert client.head("/api/v1/score").status_code == 405


def test_head_on_site(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    (site / "app.js").write_text("console.log(1);", encoding="utf-8")
    client = TestClient(api.create_app(make_settings(data_dir, site_dir=site)))
    assert client.head("/").status_code == 200
    assert client.head("/app.js").status_code == 200


def test_pointer_naming_outside_file_is_not_served(tmp_path):
    # A pointer with ".." or an absolute path must not be followed,
    # even when the target is a valid build outside the data dir
    data = tmp_path / "data"
    data.mkdir()
    outside = tmp_path / "outside.db"
    conn = store.connect_new(outside)
    store.set_meta(conn, "built_at", "2026-12-22T00:00:00Z")
    conn.close()

    for name in ("..\\outside.db", "../outside.db", str(outside)):
        (data / "current.txt").write_text(name, encoding="utf-8")
        client = TestClient(api.create_app(make_settings(data)))
        response = client.get("/api/v1/health")
        assert response.status_code == 503, name
        assert response.json()["status"] == "no_data", name
        response = client.post("/api/v1/score", json={"cves": ["CVE-2021-44228"]})
        assert response.status_code == 503, name
        assert response.json()["error"]["code"] == "no_data", name


def test_pointer_to_plain_inner_build_still_served(data_dir):
    client = TestClient(api.create_app(make_settings(data_dir)))
    assert client.get("/api/v1/health").status_code == 200


def test_corrupt_current_build_answers_no_data(data_dir, monkeypatch):
    from .support import FakeFeeds

    from cveque_lib import refresh as refresh_module

    db = data_dir / "threat-20261222T000000Z.db"
    db.write_bytes(b"this is not a sqlite database" * 100)
    client = TestClient(api.create_app(make_settings(data_dir)))

    response = client.get("/api/v1/health")
    assert response.status_code == 503
    assert response.json() == {"status": "no_data", "refreshing": False}

    response = client.get("/api/v1/meta")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "no_data"

    response = client.post("/api/v1/score", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "no_data"

    # a fresh refresh builds a new one and service comes back
    monkeypatch.setattr(refresh_module, "FULL_BUILD_START_YEAR", 2024)
    feeds = FakeFeeds()
    feeds.years = {2024: ["CVE-2024-0001"]}
    refresh_module.refresh(data_dir, session=feeds.build())

    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    response = client.post("/api/v1/score", json={"cves": ["CVE-2024-0001"]})
    assert response.status_code == 200
    assert response.json()["summary"]["submitted"] == 1


# ---------------------------------------------------------------- CORS


def test_cors_off_by_default(client):
    response = client.get("/api/v1/health", headers={"Origin": "https://x.example"})
    assert "access-control-allow-origin" not in response.headers


def test_cors_exact_origins_only(tmp_path):
    settings = make_settings(tmp_path, cors_origins=("https://app.example",))
    client = TestClient(api.create_app(settings))
    response = client.get("/api/v1/health", headers={"Origin": "https://app.example"})
    assert response.headers.get("access-control-allow-origin") == "https://app.example"
    other = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in other.headers


# ---------------------------------------------------------------- body limit


async def call_asgi_async(app, method, path, body_chunks, query=b"", headers=None):
    """Drive the ASGI app with streamed chunks and no Content-Length.
    headers=None means the TestClient's own name; an explicit list (even
    an empty one) is sent as it is."""
    if headers is None:
        headers = [(b"host", b"testserver")]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query,
        "root_path": "",
        "server": ("testserver", 80),
        "client": ("testclient", 12345),
        "headers": headers,
    }
    chunks = list(body_chunks)
    position = 0
    state = {"status": None, "headers": [], "body": b""}

    async def receive():
        nonlocal position
        if position < len(chunks):
            body = chunks[position]
            position += 1
            return {
                "type": "http.request",
                "body": body,
                "more_body": position < len(chunks),
            }
        return {"type": "http.disconnect"}

    async def send(message):
        if message["type"] == "http.response.start":
            state["status"] = message["status"]
            state["headers"] = message.get("headers", [])
        elif message["type"] == "http.response.body":
            state["body"] += message.get("body", b"")

    await app(scope, receive, send)
    return state


def call_asgi(app, method, path, body_chunks, query=b"", headers=None):
    return asyncio.run(
        call_asgi_async(app, method, path, body_chunks, query, headers)
    )


def test_score_runs_concurrently(data_dir, monkeypatch):
    """score must not block the event loop.

    Two requests must be inside the scoring work at the same time: the stub
    waits on a barrier that only opens when both have arrived. A blocking
    (serialized) implementation can never open the barrier and fails.
    """
    import threading

    app = api.create_app(make_settings(data_dir))
    original = service.score_ids
    barrier = threading.Barrier(2, timeout=5)

    def gated_score(*args, **kwargs):
        barrier.wait()  # raises BrokenBarrierError if requests are serialized
        return original(*args, **kwargs)

    monkeypatch.setattr(service, "score_ids", gated_score)
    body = b'{"cves": ["CVE-2021-44228"]}'

    async def main():
        return await asyncio.gather(
            call_asgi_async(app, "POST", "/api/v1/score", [body]),
            call_asgi_async(app, "POST", "/api/v1/score", [body]),
        )

    results = asyncio.run(main())
    assert all(state["status"] == 200 for state in results)


def test_blocking_endpoints_are_plain_defs():
    app = api.create_app(make_settings(Path("unused")))
    routes = {
        route.path: route.endpoint
        for route in app.routes
        if hasattr(route, "endpoint")
    }
    assert not inspect.iscoroutinefunction(routes["/api/v1/health"])
    assert not inspect.iscoroutinefunction(routes["/api/v1/meta"])
    assert not inspect.iscoroutinefunction(routes["/api/v1/cves/{cve_id}"])
    assert not inspect.iscoroutinefunction(routes["/api/v1/products"])
    # score reads the body asynchronously, then delegates blocking work
    assert inspect.iscoroutinefunction(routes["/api/v1/score"])
    assert inspect.iscoroutinefunction(routes["/api/v1/lookup"])


def test_body_limit_without_content_length(data_dir):
    app = api.create_app(make_settings(data_dir))

    # a body over 1 MiB, streamed in chunks, with no Content-Length header
    pad = b'"' + b"x" * (1024 * 1024 + 100) + b'"'
    big_body = b'{"cves": [' + pad + b']}'
    chunks = [big_body[i:i + 64 * 1024] for i in range(0, len(big_body), 64 * 1024)]
    assert len(chunks) > 1
    state = call_asgi(app, "POST", "/api/v1/score", chunks)
    assert state["status"] == 413
    error = json.loads(state["body"])
    assert error["error"]["code"] == "body_too_large"

    # a body under the limit passes the middleware and is served
    small = b'{"cves": ["CVE-2021-44228"]}'
    state = call_asgi(app, "POST", "/api/v1/score", [small[:20], small[20:]])
    assert state["status"] == 200
    assert json.loads(state["body"])["summary"]["submitted"] == 1


def test_auto_refresh_loop_refreshes_when_needed(data_dir):
    app = api.create_app(make_settings(data_dir, auto_refresh=False))
    calls = []

    class StopLoop(Exception):
        pass

    def fake_sleep(_seconds):
        raise StopLoop()

    def fake_check(_dir):
        calls.append("check")
        return True

    def fake_refresh(_dir, log=None):
        calls.append("refresh")
        raise RuntimeError("feed unavailable")

    with pytest.raises(StopLoop):
        app.state.library._auto_refresh_loop(
            sleep=fake_sleep, check=fake_check, do_refresh=fake_refresh,
        )
    assert calls == ["check", "refresh"]
    assert app.state.library.refreshing is False
    assert app.state.library.last_refresh_error == "Refresh failed"


def test_auto_refresh_loop_passes_a_log_to_refresh(data_dir, caplog):
    # the refresh log lines must reach the module logger, not be dropped
    import logging

    app = api.create_app(make_settings(data_dir, auto_refresh=False))
    received = {}

    class StopLoop(Exception):
        pass

    def fake_sleep(_seconds):
        raise StopLoop()

    def fake_refresh(_dir, log=None):
        received["log"] = log
        if log is not None:
            log("feed 2024: 5 cves imported")

    caplog.set_level(logging.INFO)
    with pytest.raises(StopLoop):
        app.state.library._auto_refresh_loop(
            sleep=fake_sleep, check=lambda _dir: True, do_refresh=fake_refresh,
        )
    assert received["log"] is not None  # a log was passed
    assert any(
        record.name == "cveque_lib"
        and record.levelno == logging.INFO
        and "feed 2024" in record.getMessage()
        for record in caplog.records
    )  # and it writes to the library logger at INFO


def test_error_sentence_mapping():
    from cveque_lib import _error_sentence
    from cveque_lib import refresh as refresh_module
    from cveque_lib import sources as sources_module

    assert (
        _error_sentence(sources_module.SourceError("x")) == "Download failed"
    )
    assert (
        _error_sentence(refresh_module.RefreshError("x"))
        == "Downloaded data failed checks"
    )
    assert (
        _error_sentence(refresh_module.RefreshLocked("x"))
        == "Another refresh is running"
    )
    assert _error_sentence(RuntimeError("x")) == "Refresh failed"


def test_refresh_error_never_leaks_raw_text(data_dir):
    app = api.create_app(make_settings(data_dir, auto_refresh=False))

    class StopLoop(Exception):
        pass

    def fake_sleep(_seconds):
        raise StopLoop()

    def do_refresh(_dir, log=None):
        raise RuntimeError("feed unavailable at C:\\secret\\path\\x.db")

    with pytest.raises(StopLoop):
        app.state.library._auto_refresh_loop(
            sleep=fake_sleep, check=lambda _dir: True, do_refresh=do_refresh,
        )
    assert app.state.library.last_refresh_error == "Refresh failed"
    assert "secret" not in app.state.library.last_refresh_error


def test_loop_rechecks_every_hour(data_dir):
    app = api.create_app(make_settings(data_dir, auto_refresh=False))
    slept = []

    class StopLoop(Exception):
        pass

    def fake_sleep(seconds):
        slept.append(seconds)
        raise StopLoop()

    with pytest.raises(StopLoop):
        app.state.library._auto_refresh_loop(
            sleep=fake_sleep, check=lambda _dir: False,
            do_refresh=lambda _dir, log=None: None,
        )
    assert slept == [3600]  # every hour, not every 24 h


def test_loop_retries_sooner_without_data(tmp_path):
    slept = []

    class StopLoop(Exception):
        pass

    def fake_sleep(seconds):
        slept.append(seconds)
        raise StopLoop()

    def failing_refresh(_dir, log=None):
        raise RuntimeError("feed unavailable")

    app = api.create_app(make_settings(tmp_path, auto_refresh=False))
    with pytest.raises(StopLoop):
        app.state.library._auto_refresh_loop(
            sleep=fake_sleep, do_refresh=failing_refresh,
        )
    assert slept == [300]


def test_auto_refresh_thread_starts(data_dir):
    settings = make_settings(data_dir, auto_refresh=True)
    # needs data missing so the thread would try; point at empty dir but keep
    # app usable: we only assert the thread is running.
    app = api.create_app(settings)
    thread = app.state.library._auto_thread
    assert thread is not None
    assert thread.daemon is True
    assert thread.name == "auto-refresh"
    thread.join(timeout=0.1)  # loop sleeps; thread stays alive


# ---------------------------------------------------------------- site, headers, gzip


def test_unknown_api_route_uses_contract_shape(client):
    response = client.get("/api/v1/nope")
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "not_found", "message": "not found"}}

    response = client.get("/api")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"

    response = client.post("/api/v1/nope", json={})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_wrong_method_uses_contract_shape(client):
    response = client.get("/api/v1/score")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"
    assert "POST" in response.headers.get("allow", "")

    response = client.post("/api/v1/health")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


def test_unknown_api_path_with_site_does_not_fall_through(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    (site / "secret.txt").write_text("site secret", encoding="utf-8")
    client = TestClient(api.create_app(make_settings(data_dir, site_dir=site)))

    response = client.get("/api/v1/nope")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert "secret" not in response.text

    # a known path with the wrong method is still 405, not a site answer
    response = client.get("/api/v1/score")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"

    # the site itself still works
    assert client.get("/secret.txt").status_code == 200


def test_site_refuses_dot_paths(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    (site / ".env").write_text("SECRET=1", encoding="utf-8")
    (site / "sub").mkdir()
    (site / "sub" / ".hidden").write_text("HIDDEN", encoding="utf-8")
    client = TestClient(api.create_app(make_settings(data_dir, site_dir=site)))
    for path in ("/.env", "/sub/.hidden"):
        response = client.get(path)
        assert response.status_code == 404, path
        assert "SECRET" not in response.text
        assert "HIDDEN" not in response.text
    # ordinary files are still served; "/./index.html" normalises to the
    # public index.html and is fine
    assert client.get("/index.html").status_code == 200
    assert client.get("/./index.html").status_code == 200


def test_site_traversal_paths_rejected(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP SECRET", encoding="utf-8")
    app = api.create_app(make_settings(data_dir, site_dir=site))

    # raw ASGI so no client normalises the paths first
    cases = [
        "/../outside/secret.txt",
        "/%2e%2e%2foutside%2fsecret.txt",      # encoded
        "/..\\outside\\secret.txt",             # backslash
        "/C:\\Windows\\win.ini",                # drive letter
        "/%2e%2e/outside/secret.txt",           # encoded, unix style
    ]
    for path in cases:
        state = call_asgi(app, "GET", path, [])
        assert state["status"] == 404, (path, state["status"])
        assert b"TOP SECRET" not in state["body"]


def test_body_limit_exact_1mib_boundary(data_dir):
    app = api.create_app(make_settings(data_dir))
    prefix = b'{"cves": ["'
    suffix = b'"]}'
    payload_len = 1024 * 1024 - len(prefix) - len(suffix)
    body = prefix + b"x" * payload_len + suffix
    assert len(body) == 1024 * 1024

    chunks = [body[i:i + 64 * 1024] for i in range(0, len(body), 64 * 1024)]
    state = call_asgi(app, "POST", "/api/v1/score", chunks)
    assert state["status"] == 200  # exactly 1 MiB is allowed
    parsed = json.loads(state["body"])
    assert parsed["summary"]["submitted"] == 0
    assert len(parsed["invalid"]) == 1

    over = prefix + b"x" * (payload_len + 1) + suffix
    chunks = [over[i:i + 64 * 1024] for i in range(0, len(over), 64 * 1024)]
    state = call_asgi(app, "POST", "/api/v1/score", chunks)
    assert state["status"] == 413
    assert json.loads(state["body"])["error"]["code"] == "body_too_large"


def test_site_index_and_static_files(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text(
        "<html><body>the site</body></html>", encoding="utf-8"
    )
    (site / "app.js").write_text("console.log(1);", encoding="utf-8")
    client = TestClient(api.create_app(make_settings(data_dir, site_dir=site)))

    root = client.get("/")
    assert root.status_code == 200
    assert "the site" in root.text
    assert root.headers["content-type"].startswith("text/html")

    asset = client.get("/app.js")
    assert asset.status_code == 200
    assert "console.log" in asset.text

    # API routes win over the site mount
    assert client.get("/api/v1/health").status_code == 200
    assert client.post("/api/v1/score", json={"cves": []}).status_code == 200

    assert client.get("/missing.js").status_code == 404


def test_site_dir_must_exist_with_index(data_dir, tmp_path):
    with pytest.raises(ValueError):
        api.create_app(make_settings(data_dir, site_dir=tmp_path / "missing"))
    empty = tmp_path / "empty-site"
    empty.mkdir()
    with pytest.raises(ValueError):
        api.create_app(make_settings(data_dir, site_dir=empty))


# ---------------------------------------------------------------- the warning
# task 59: `python -m cveque_api --host 0.0.0.0` says what start.py says:
# the one function in cveque_api.web; start.py starts this same server, so
# the sentence is printed for both entry points.

def test_host_warning_only_for_a_wildcard_or_foreign_bind():
    from cveque_api import web

    assert web.host_warning("127.0.0.1") is None
    warning = web.host_warning("0.0.0.0")
    assert warning and "no login" in warning and "0.0.0.0" in warning
    warning = web.host_warning("192.168.1.5")
    assert warning and "no login" in warning and "192.168.1.5" in warning


def test_cli_warns_before_the_server_starts(tmp_path, monkeypatch, capsys):
    from cveque_api import __main__ as cli

    monkeypatch.setenv("THREAT_DATA_DIR", str(tmp_path / "empty"))
    monkeypatch.setattr(
        "cveque_lib.Library.start_auto_refresh",
        lambda self, **kwargs: None,
    )
    recorded = {}

    def fake_run(app, host=None, port=None, access_log=True, **kwargs):
        recorded.update(app=app, host=host, port=port, access_log=access_log,
                        kwargs=kwargs)

    monkeypatch.setattr("uvicorn.run", fake_run)
    code = cli.main(["--host", "0.0.0.0"])
    assert code == 0
    # the warning printed to stderr, before the server started
    captured = capsys.readouterr()
    assert "no login" in captured.err
    assert "0.0.0.0" in captured.err
    assert recorded["host"] == "0.0.0.0"
    # task 59: no server: uvicorn header
    assert recorded["kwargs"].get("server_header") is False


def test_cli_says_no_warning_on_the_local_bind(tmp_path, monkeypatch, capsys):
    from cveque_api import __main__ as cli

    monkeypatch.setenv("THREAT_DATA_DIR", str(tmp_path / "empty"))
    monkeypatch.setattr(
        "cveque_lib.Library.start_auto_refresh",
        lambda self, **kwargs: None,
    )
    monkeypatch.setattr("uvicorn.run", lambda *args, **kwargs: None)
    code = cli.main(["--host", "127.0.0.1"])
    assert code == 0
    captured = capsys.readouterr()
    assert "no login" not in captured.err


def test_no_server_uvicorn_header_in_a_recorded_answer(client):
    # task 59: no `server: uvicorn` on any answer
    for path in ("/api/v1/health", "/api/v1/meta", "/api/v1/environment"):
        response = client.get(path)
        assert "server" not in response.headers, (
            f"{path} names the server: {response.headers.get('server')}"
        )


def test_cli_site_validation(tmp_path):
    from cveque_api import __main__ as cli

    assert cli.main(["--site", str(tmp_path / "nope")]) == 2
    empty = tmp_path / "s"
    empty.mkdir()
    assert cli.main(["--site", str(empty)]) == 2


def test_cli_flags_override_settings(tmp_path, monkeypatch):
    from cveque_api import __main__ as cli

    monkeypatch.setenv("THREAT_DATA_DIR", str(tmp_path / "empty"))
    # keep the background thread from starting; the flag is what we check
    monkeypatch.setattr(
        "cveque_lib.Library.start_auto_refresh",
        lambda self, **kwargs: None,
    )
    recorded = {}

    def fake_run(app, host=None, port=None, access_log=True, **kwargs):
        recorded.update(app=app, host=host, port=port, access_log=access_log)

    monkeypatch.setattr("uvicorn.run", fake_run)
    code = cli.main(["--host", "127.0.0.1", "--port", "9911", "--auto-refresh"])
    assert code == 0
    assert recorded["host"] == "127.0.0.1"
    assert recorded["port"] == 9911
    assert recorded["access_log"] is False
    assert recorded["app"].state.library.settings.auto_refresh is True


def test_security_headers_on_api(client):
    response = client.get("/api/v1/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["content-security-policy"].startswith("default-src 'none'")
    assert response.headers["cache-control"] == "no-store"
    # task 59: the two cross-origin headers on every answer
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["cross-origin-opener-policy"] == "same-origin"


def test_site_headers_use_no_cache(data_dir, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    client = TestClient(api.create_app(make_settings(data_dir, site_dir=site)))
    response = client.get("/")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    # task 59: the two cross-origin headers on every answer
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["cross-origin-opener-policy"] == "same-origin"


def test_gzip_only_over_1kb(client):
    small = client.post(
        "/api/v1/score",
        json={"cves": ["CVE-2021-44228"]},
        headers={"Accept-Encoding": "gzip"},
    )
    assert small.status_code == 200
    assert "content-encoding" not in small.headers

    ids = [f"CVE-2010-{i:06d}" for i in range(3000)]
    big = client.post(
        "/api/v1/score", json={"cves": ids}, headers={"Accept-Encoding": "gzip"}
    )
    assert big.status_code == 200
    assert big.headers.get("content-encoding") == "gzip"
    assert big.json()["summary"]["submitted"] == 3000  # decoded transparently


# ---------------------------------------------------------------- auto-refresh startup


def test_health_refreshing_true_without_data_and_auto_refresh(tmp_path, monkeypatch):
    def fake_loop(self, *args, **kwargs):
        time.sleep(30)  # daemon thread: pretend the first build is running

    monkeypatch.setattr(
        "cveque_lib.Library._auto_refresh_loop", fake_loop
    )
    app = api.create_app(make_settings(tmp_path / "empty", auto_refresh=True))
    assert app.state.library.refreshing is True
    client = TestClient(app)
    response = client.get("/api/v1/health")
    assert response.status_code == 503
    assert response.json() == {"status": "no_data", "refreshing": True}


def test_health_refreshing_false_when_data_fresh(data_dir, monkeypatch):
    monkeypatch.setattr(
        "cveque_lib.Library._auto_refresh_loop",
        lambda self, *args, **kwargs: None,
    )
    app = api.create_app(make_settings(data_dir, auto_refresh=True))
    assert app.state.library.refreshing is False


def test_load_settings_site_dir_and_default_port(monkeypatch):
    from cveque_api.settings import load_settings

    monkeypatch.delenv("THREAT_PORT", raising=False)
    monkeypatch.delenv("THREAT_SITE_DIR", raising=False)
    settings = load_settings()
    assert settings.port == 8765
    assert settings.site_dir is None

    monkeypatch.setenv("THREAT_SITE_DIR", "web")
    assert load_settings().site_dir == Path("web")
