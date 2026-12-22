"""Tests for the library config: bad environment values exit 2 with one line."""

import pytest

from cve_prioritizer_lib import refresh as refresh_module
from cve_prioritizer_lib.config import ConfigError, load_settings

# The values the library config owns: the scoring defaults and the request
# limits. The HTTP-only values (host, port, site, CORS, body size) are tested
# in the API suite's test_settings.py.
BAD_VALUES = [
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


def test_empty_env_uses_defaults():
    settings = load_settings({})
    assert settings.max_cves == 10000
    assert settings.cvss_version == 3