"""The Host check (task 35): the server answers only the Host names it
serves, so no website in the user's browser can read the local API by
pointing its own request at 127.0.0.1. No network, no real data."""

import json

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_api import web
from cveque_api.settings import Settings as ApiSettings
from cveque_lib.config import Settings as LibSettings

# The production default, captured at import: the suite's autouse fixture
# adds "testserver" to the module constant so the other tests still run,
# but the shipped default is what this test pins.
PRODUCTION_DEFAULTS = frozenset(web.DEFAULT_ALLOWED_HOSTS)


def make_settings(data_dir, **over):
    lib = LibSettings(data_dir=data_dir)
    api_defaults = dict(host="127.0.0.1", port=0, cors_origins=())
    api_defaults.update(over)
    return ApiSettings(lib=lib, **api_defaults)


@pytest.fixture
def client(tmp_path):
    app = api.create_app(make_settings(tmp_path / "empty"))
    with TestClient(app) as test_client:
        yield test_client


# ---------------------------------------------------------------- the default names


def test_the_production_default_is_the_three_local_names():
    assert PRODUCTION_DEFAULTS == frozenset({"127.0.0.1", "localhost", "::1"})


@pytest.mark.parametrize("host_header", [
    "127.0.0.1",
    "127.0.0.1:8765",
    "localhost",
    "LOCALHOST:80",
    "[::1]",
    "[::1]:8765",
])
def test_the_local_names_pass(client, host_header):
    response = client.get("/api/v1/health", headers={"Host": host_header})
    assert response.status_code in (200, 503), host_header


@pytest.mark.parametrize("host_header", [
    "evil.example",
    "evil.example:8765",
    "127.0.0.1.evil.example",
    "localhost.evil.example",
    "notlocalhost",
    "127.0.0.2",
])
def test_any_other_name_is_403(client, host_header):
    response = client.get("/api/v1/health", headers={"Host": host_header})
    assert response.status_code == 403, host_header
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == "invalid_host"


def test_missing_host_is_403(client):
    # raw ASGI: no Host header at all
    from .test_api import call_asgi

    app = client.app if hasattr(client, "app") else None
    assert app is not None
    state = call_asgi(app, "GET", "/api/v1/health", [], headers=[])
    assert state["status"] == 403
    body = json.loads(state["body"])
    assert body["error"]["code"] == "invalid_host"


@pytest.mark.parametrize("host_header", [
    "example.com:abc",     # a port that is not a number
    "example.com:",        # an empty port
    "[::1",                # an unfinished bracket
    "[example.com]",       # a bracket that holds no IPv6
    "a:b:c",               # two colons, no brackets
    "ex ample",            # a space
    "exa_mple",            # an underscore
    "-bad.example",        # a name that starts with a hyphen
])
def test_malformed_hosts_are_403(client, host_header):
    response = client.get("/api/v1/health", headers={"Host": host_header})
    assert response.status_code == 403, host_header
    assert response.json()["error"]["code"] == "invalid_host"


def test_the_403_carries_the_contract_shape_and_security_headers(client):
    response = client.get("/api/v1/health", headers={"Host": "evil.example"})
    assert response.json() == {
        "error": {"code": "invalid_host", "message": "host not allowed"}
    }
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    # the Host value is never echoed back
    assert "evil.example" not in response.text


# ---------------------------------------------------------------- the bind address


def test_the_bind_address_is_allowed(tmp_path):
    app = api.create_app(
        make_settings(tmp_path / "empty", host="192.168.1.5")
    )
    with TestClient(app) as client:
        ok = client.get("/api/v1/health", headers={"Host": "192.168.1.5:9"})
        assert ok.status_code in (200, 503)
        no = client.get("/api/v1/health", headers={"Host": "192.168.1.6:9"})
        assert no.status_code == 403


def test_an_ipv6_bind_address_is_allowed(tmp_path):
    app = api.create_app(make_settings(tmp_path / "empty", host="::"))
    with TestClient(app) as client:
        # "::" is a wildcard, never a Host name; "::1" passes by default
        ok = client.get("/api/v1/health", headers={"Host": "[::1]:8765"})
        assert ok.status_code in (200, 503)


# ---------------------------------------------------------------- THREAT_ALLOWED_HOSTS


def test_the_setting_adds_names(tmp_path):
    app = api.create_app(
        make_settings(tmp_path / "empty",
                      allowed_hosts=("app.example", "[LAB-1]"))
    )
    with TestClient(app) as client:
        ok = client.get("/api/v1/health", headers={"Host": "app.example:80"})
        assert ok.status_code in (200, 503)
        bracketed = client.get("/api/v1/health", headers={"Host": "lab-1"})
        assert bracketed.status_code in (200, 503)
        no = client.get("/api/v1/health", headers={"Host": "other.example"})
        assert no.status_code == 403


def test_the_setting_cannot_wildcard(tmp_path):
    # "*" is not a Host name any browser sends, so it never matches
    app = api.create_app(
        make_settings(tmp_path / "empty", allowed_hosts=("*",))
    )
    with TestClient(app) as client:
        response = client.get("/api/v1/health",
                              headers={"Host": "anything.example"})
        assert response.status_code == 403


# ---------------------------------------------------------------- the other routes

def test_the_check_covers_the_site_and_data_routes_too(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html>site</html>", encoding="utf-8")
    app = api.create_app(make_settings(tmp_path / "empty", site_dir=site))
    with TestClient(app) as client:
        assert client.get("/", headers={"Host": "evil.example"}).status_code == 403
        assert client.get("/", headers={"Host": "localhost"}).status_code == 200


def test_a_port_of_odd_digits_is_refused():
    """The sign ² is a digit for Python and not a number: refused, no error."""
    assert web.split_host_header("127.0.0.1:876\u00b2") is None
    assert web.split_host_header("127.0.0.1:" + "1" * 5000) is None
    assert web.split_host_header("127.0.0.1:8765") == ("127.0.0.1", "8765")
