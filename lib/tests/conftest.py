"""Shared fixtures for the library suite. No network, no real data."""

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