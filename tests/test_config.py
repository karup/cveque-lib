"""Tests for config.py: bad environment values exit 2 with one line."""

import pytest

from cve_prioritizer_serve import __main__ as cli_module
from cve_prioritizer_serve import refresh as refresh_module
from cve_prioritizer_serve.config import ConfigError, load_settings

BAD_VALUES = [
    ("THREAT_PORT", "abc"),
    ("THREAT_PORT", "0"),
    ("THREAT_PORT", "70000"),
    ("THREAT_CVSS_THRESHOLD", "nan"),
    ("THREAT_CVSS_THRESHOLD", "inf"),
    ("THREAT_CVSS_THRESHOLD", "11"),
    ("THREAT_CVSS_THRESHOLD", "-1"),
    ("THREAT_EPSS_THRESHOLD", "2"),
    ("THREAT_CVSS_VERSION", "2"),
    ("THREAT_CVSS_VERSION", "abc"),
    ("THREAT_MAX_CVES", "0"),
    ("THREAT_MAX_CVES", "-5"),
    ("THREAT_MAX_CVES", "abc"),
    ("THREAT_CORS_ORIGINS", "*"),
]


@pytest.mark.parametrize("name,value", BAD_VALUES)
def test_load_settings_names_the_variable_and_allowed_values(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError) as exc_info:
        load_settings()
    message = str(exc_info.value)
    assert name in message
    assert "allowed" in message  # the message names the allowed values


@pytest.mark.parametrize("name,value", BAD_VALUES)
def test_refresh_command_exits_2_with_one_line(monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    code = refresh_module.main([])
    assert code == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert name in lines[0]


@pytest.mark.parametrize("name,value", BAD_VALUES[:4])
def test_server_command_exits_2_with_one_line(monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    code = cli_module.main([])
    assert code == 2
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert name in lines[0]


def test_empty_env_uses_defaults():
    settings = load_settings({})
    assert settings.port == 8765
    assert settings.max_cves == 10000
    assert settings.cvss_version == 3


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
