"""Tests for the API settings: bad environment values exit 2 with one line.

The HTTP-only values (host, port, site, CORS, body size) live here; the
library's own values are tested in the library suite's test_config.py. The
server command reads both halves through one ``load_settings``, so a bad
value of either ends the start with one line.
"""

import pytest

from cveque_api import __main__ as cli_module
from cveque_api.settings import ConfigError, load_settings

BAD_VALUES = [
    ("THREAT_PORT", "abc"),
    ("THREAT_PORT", "0"),
    ("THREAT_PORT", "70000"),
    ("THREAT_CORS_ORIGINS", "*"),
    ("THREAT_PLUGINS", "foo/bar"),
    # a value the library config owns: the server passes it through and the
    # library's ConfigError ends the start the same way
    ("THREAT_CVSS_THRESHOLD", "nan"),
]


@pytest.mark.parametrize("name,value", BAD_VALUES)
def test_server_command_exits_2_with_one_line(monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    code = cli_module.main([])
    assert code == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert name in lines[0]
    assert "allowed" in lines[0]  # the message names the allowed values


def test_empty_env_uses_defaults():
    settings = load_settings({})
    assert settings.port == 8765


def test_cors_origins_valid_forms(monkeypatch):
    monkeypatch.setenv(
        "THREAT_CORS_ORIGINS", "https://a.example, http://localhost:8765"
    )
    assert load_settings().cors_origins == (
        "https://a.example",
        "http://localhost:8765",
    )
    monkeypatch.setenv("THREAT_CORS_ORIGINS", "")
    assert load_settings().cors_origins == ()


def test_cors_wildcard_rejected(monkeypatch):
    monkeypatch.setenv("THREAT_CORS_ORIGINS", "*")
    with pytest.raises(ConfigError) as exc_info:
        load_settings()
    assert "THREAT_CORS_ORIGINS" in str(exc_info.value)


@pytest.mark.parametrize(
    "value",
    [
        "https://*",
        "a.example",
        "ftp://a.example",
        "https://a.example/path",
        "https://a.example:abc",
        "https://a.example extra",
    ],
)
def test_cors_bad_origins_rejected(monkeypatch, value):
    monkeypatch.setenv("THREAT_CORS_ORIGINS", value)
    with pytest.raises(ConfigError):
        load_settings()


def test_allowed_hosts_default_empty():
    settings = load_settings({})
    assert settings.allowed_hosts == ()


def test_allowed_hosts_parsed(monkeypatch):
    monkeypatch.setenv("THREAT_ALLOWED_HOSTS", " App.Example , lab-1 ,, [::1] ")
    assert load_settings().allowed_hosts == ("app.example", "lab-1", "[::1]")


def test_allowed_hosts_empty_string(monkeypatch):
    monkeypatch.setenv("THREAT_ALLOWED_HOSTS", "  ,  ")
    assert load_settings().allowed_hosts == ()