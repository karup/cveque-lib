"""Shared fixtures for the API suite. No network, no real data."""

import pytest
import requests


@pytest.fixture(autouse=True)
def no_network_no_real_data(monkeypatch, tmp_path_factory):
    """A test that reaches the real refresh fails instead of downloading."""

    def blocked(*_args, **_kwargs):
        raise AssertionError("tests must not use the network")

    monkeypatch.setattr(requests.Session, "request", blocked)
    monkeypatch.setattr("uvicorn.run", blocked)
    monkeypatch.setenv("THREAT_DATA_DIR", str(tmp_path_factory.mktemp("data")))


@pytest.fixture(autouse=True)
def no_plugins_by_default(monkeypatch):
    """Tests start without plugins; plugin tests set THREAT_PLUGINS."""
    monkeypatch.setenv("THREAT_PLUGINS", "")


@pytest.fixture(autouse=True)
def allow_the_test_host(monkeypatch):
    """TestClient sends Host: testserver by default, and the host check of
    task 35 refuses any name the server does not serve. The suite adds the
    test host to the allowed names here, so every existing test still runs
    against the real stack; the shipped default in the code is untouched.
    The host check's own tests use explicit Host headers and the production
    constant they capture at import."""
    from cveque_api import web

    monkeypatch.setattr(
        web,
        "DEFAULT_ALLOWED_HOSTS",
        frozenset(web.DEFAULT_ALLOWED_HOSTS | {"testserver"}),
    )