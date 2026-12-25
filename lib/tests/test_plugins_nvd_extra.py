"""Tests for the shipped nvd_extra plugin: every metric, two SSVC entries,
unknown words, ssvcV2xx keys. No network: the plugin downloads nothing.

The SSVC assessment lives inside the metrics object of the NVD CVE
(metrics.ssvcV203[].ssvcData.options[]), as in the real feeds.
"""

from cveque_lib.plugins.nvd_extra import NvdExtraPlugin


def ssvc_entry(timestamp, **options):
    return {
        "source": "134c8d8f-0000-0000-0000-000000000000",
        "ssvcData": {
            "timestamp": timestamp,
            "options": [options] if options else [],
            "role": "CISA Coordinator",
            "version": "2.0.3",
        },
    }


def ssvc_cve(*entries, key="ssvcV203"):
    """A CVE object whose metrics carry the given SSVC entries."""
    return {"id": "CVE-2024-00001", "metrics": {key: list(entries)}}


def cvss_entry(version, vector_field, value, source="nvd@nist.gov", type_="Primary"):
    return {
        "source": source,
        "type": type_,
        "cvssData": {"version": version, vector_field: value},
    }


def weakness_entry(description, type_="Primary", source="nvd@nist.gov"):
    return {
        "source": source,
        "type": type_,
        "description": [{"lang": "en", "value": description}],
    }


# ---------------------------------------------------------------- exploitation


def test_exploitation_from_ssvc():
    plugin = NvdExtraPlugin()
    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41.015984Z",
                              exploitation="active"))
    assert plugin.nvd_values(cve)["exploitation"] == "active"

    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41.015984Z",
                              exploitation="poc"))
    assert plugin.nvd_values(cve)["exploitation"] == "poc"

    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41.015984Z",
                              exploitation="none"))
    assert plugin.nvd_values(cve)["exploitation"] == "none"


def test_two_ssvc_entries_the_newest_timestamp_wins():
    plugin = NvdExtraPlugin()
    older = ssvc_entry("2024-01-01T00:00:00Z", exploitation="poc")
    newer = ssvc_entry("2025-02-04T20:16:41.015984Z", exploitation="active")
    cve = ssvc_cve(newer, older)  # order in the list does not matter
    assert plugin.nvd_values(cve)["exploitation"] == "active"

    cve = ssvc_cve(older, newer)
    assert plugin.nvd_values(cve)["exploitation"] == "active"


def test_ssvc_keys_may_be_ssvcV2xx():
    plugin = NvdExtraPlugin()
    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41Z", exploitation="active"),
                   key="ssvcV204")
    assert plugin.nvd_values(cve)["exploitation"] == "active"

    # every key that starts with ssvcV inside metrics, newest timestamp wins
    cve = {
        "id": "CVE-2024-00001",
        "metrics": {
            "ssvcV203": [ssvc_entry("2024-01-01T00:00:00Z", exploitation="poc")],
            "ssvcV204": [ssvc_entry("2025-02-04T20:16:41Z", exploitation="active")],
            "ssvcV999": [ssvc_entry("2023-01-01T00:00:00Z", exploitation="none")],
        },
    }
    assert plugin.nvd_values(cve)["exploitation"] == "active"


def test_unknown_ssvc_words_give_no_value():
    plugin = NvdExtraPlugin()
    cve = ssvc_cve(ssvc_entry(
        "2025-02-04T20:16:41Z",
        exploitation="maybe-someday",
        automatable="sort-of",
        technicalImpact="complete",
    ))
    values = plugin.nvd_values(cve)
    assert "exploitation" not in values
    assert "automatable" not in values
    assert "impact" not in values


def test_no_ssvc_gives_no_values():
    plugin = NvdExtraPlugin()
    assert plugin.nvd_values({"id": "CVE-2024-00001"}) == {}
    # a malformed entry inside metrics is ignored
    assert plugin.nvd_values({"metrics": {"ssvcV203": "not-a-list"}}) == {}
    assert plugin.nvd_values({"metrics": {"ssvcV203": [None, 5]}}) == {}
    # the assessment is read from metrics only; a top-level key is no
    assert plugin.nvd_values(
        {"ssvcV203": [ssvc_entry("2025-01-01T00:00:00Z", exploitation="active")]}
    ) == {}


# ---------------------------------------------------------------- automatable, impact


def test_automatable_and_impact():
    plugin = NvdExtraPlugin()
    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41Z",
                              automatable="yes", technicalImpact="partial"))
    values = plugin.nvd_values(cve)
    assert values["automatable"] is True
    assert values["impact"] == "partial"

    cve = ssvc_cve(ssvc_entry("2025-02-04T20:16:41Z",
                              automatable="no", technicalImpact="total"))
    values = plugin.nvd_values(cve)
    assert values["automatable"] is False
    assert values["impact"] == "total"


# ---------------------------------------------------------------- reference links


def test_exploit_and_patch_link_flags():
    plugin = NvdExtraPlugin()
    cve = {"references": [
        {"source": "vendor", "tags": ["Exploit", "Vendor Advisory"],
         "url": "https://example.com/e"},
        {"source": "vendor", "tags": ["Patch"], "url": "https://example.com/p"},
    ]}
    values = plugin.nvd_values(cve)
    assert values["exploit_link"] is True
    assert values["patch_link"] is True

    # tags are matched case-insensitively
    cve = {"references": [{"tags": ["exploit"]}]}
    assert plugin.nvd_values(cve)["exploit_link"] is True

    # no matching tag: the flag is not stored at all
    cve = {"references": [{"tags": ["Mitigation", "Third Party Advisory"]}]}
    values = plugin.nvd_values(cve)
    assert "exploit_link" not in values
    assert "patch_link" not in values

    # malformed references are ignored
    assert plugin.nvd_values({"references": "nope"}) == {}
    assert plugin.nvd_values({"references": [None, 5, {"tags": "no"}]}) == {}


# ---------------------------------------------------------------- exploit public


def test_exploit_public_the_four_combinations():
    plugin = NvdExtraPlugin()
    # CISA says poc, no exploit link: public
    cve = ssvc_cve(ssvc_entry("2025-01-01T00:00:00Z", exploitation="poc"))
    assert plugin.nvd_values(cve)["exploit_public"] is True
    # CISA says active, no exploit link: public
    cve = ssvc_cve(ssvc_entry("2025-01-01T00:00:00Z", exploitation="active"))
    assert plugin.nvd_values(cve)["exploit_public"] is True
    # CISA says none, but a reference is tagged Exploit: public
    cve = {
        "metrics": {"ssvcV203": [ssvc_entry("2025-01-01T00:00:00Z",
                                            exploitation="none")]},
        "references": [{"tags": ["Exploit"]}],
    }
    assert plugin.nvd_values(cve)["exploit_public"] is True
    # CISA says none and no exploit link: no value, never false
    cve = ssvc_cve(ssvc_entry("2025-01-01T00:00:00Z", exploitation="none"))
    assert "exploit_public" not in plugin.nvd_values(cve)


def test_exploit_public_both_sources_and_no_value_otherwise():
    plugin = NvdExtraPlugin()
    # both CISA active and an exploit link: still one true
    cve = {
        "metrics": {"ssvcV203": [ssvc_entry("2025-01-01T00:00:00Z",
                                            exploitation="active")]},
        "references": [{"tags": ["Exploit"]}],
    }
    assert plugin.nvd_values(cve)["exploit_public"] is True
    # an exploit link alone (no SSVC at all): public
    cve = {"references": [{"tags": ["exploit"]}]}
    assert plugin.nvd_values(cve)["exploit_public"] is True
    # no SSVC, no link: no value
    assert "exploit_public" not in plugin.nvd_values({"id": "CVE-2024-00001"})
    # an unknown exploitation word and no link: no value
    cve = ssvc_cve(ssvc_entry("2025-01-01T00:00:00Z", exploitation="maybe"))
    assert "exploit_public" not in plugin.nvd_values(cve)


# ---------------------------------------------------------------- network vector


def test_network_prefers_31_then_30_then_40_then_20():
    plugin = NvdExtraPlugin()

    cve = {"metrics": {
        "cvssMetricV31": [cvss_entry("3.1", "attackVector", "ADJACENT")],
        "cvssMetricV30": [cvss_entry("3.0", "attackVector", "NETWORK")],
    }}
    # 3.1 exists and decides, even though it says ADJACENT
    assert plugin.nvd_values(cve)["network"] is False

    cve = {"metrics": {
        "cvssMetricV30": [cvss_entry("3.0", "attackVector", "NETWORK")],
        "cvssMetricV40": [cvss_entry("4.0", "attackVector", "PHYSICAL")],
    }}
    assert plugin.nvd_values(cve)["network"] is True

    cve = {"metrics": {
        "cvssMetricV40": [cvss_entry("4.0", "attackVector", "NETWORK")],
        "cvssMetricV2": [cvss_entry("2.0", "accessVector", "LOCAL")],
    }}
    assert plugin.nvd_values(cve)["network"] is True

    # 2.0 uses accessVector, and comes last
    cve = {"metrics": {
        "cvssMetricV2": [cvss_entry("2.0", "accessVector", "NETWORK")],
    }}
    assert plugin.nvd_values(cve)["network"] is True

    # no usable CVSS entry: no value
    assert "network" not in plugin.nvd_values({"metrics": {}})
    assert "network" not in plugin.nvd_values({})
    assert "network" not in plugin.nvd_values(
        {"metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov"}]}}
    )


def test_network_entry_choice_nvd_then_primary_then_first():
    plugin = NvdExtraPlugin()

    # nvd@nist.gov wins over another source
    cve = {"metrics": {"cvssMetricV31": [
        cvss_entry("3.1", "attackVector", "NETWORK", source="other@x", type_="Secondary"),
        cvss_entry("3.1", "attackVector", "LOCAL", source="nvd@nist.gov"),
    ]}}
    assert plugin.nvd_values(cve)["network"] is False

    # without an nvd entry: Primary wins
    cve = {"metrics": {"cvssMetricV31": [
        cvss_entry("3.1", "attackVector", "NETWORK", source="other@x", type_="Secondary"),
        cvss_entry("3.1", "attackVector", "LOCAL", source="other@y", type_="Primary"),
    ]}}
    assert plugin.nvd_values(cve)["network"] is False

    # without nvd and Primary: the first entry
    cve = {"metrics": {"cvssMetricV31": [
        cvss_entry("3.1", "attackVector", "NETWORK", source="other@x", type_="Secondary"),
        cvss_entry("3.1", "attackVector", "LOCAL", source="other@y", type_="Secondary"),
    ]}}
    assert plugin.nvd_values(cve)["network"] is True

    # a 3.1 entry without a vector falls through to 3.0
    cve = {"metrics": {
        "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
                           "cvssData": {"version": "3.1"}}],
        "cvssMetricV30": [cvss_entry("3.0", "attackVector", "NETWORK")],
    }}
    assert plugin.nvd_values(cve)["network"] is True


# ---------------------------------------------------------------- weakness


def test_weakness_first_cwe_primary_first():
    plugin = NvdExtraPlugin()
    cve = {"weaknesses": [
        weakness_entry("CWE-79", type_="Secondary", source="other@x"),
        weakness_entry("CWE-89", type_="Primary"),
    ]}
    # Primary first: CWE-89 wins even though CWE-79 comes first in the list
    assert plugin.nvd_values(cve)["weakness"] == "CWE-89"

    cve = {"weaknesses": [
        weakness_entry("SQL injection (CWE-89) and more (CWE-79)"),
    ]}
    assert plugin.nvd_values(cve)["weakness"] == "CWE-89"

    # NVD-CWE-... placeholders are not weaknesses
    cve = {"weaknesses": [weakness_entry("NVD-CWE-Other"),
                        weakness_entry("CWE-200")]}
    assert plugin.nvd_values(cve)["weakness"] == "CWE-200"

    # nothing usable: no value
    assert "weakness" not in plugin.nvd_values({"weaknesses": []})
    assert "weakness" not in plugin.nvd_values({})
    assert "weakness" not in plugin.nvd_values(
        {"weaknesses": [weakness_entry("NVD-CWE-Other")]}
    )


# ---------------------------------------------------------------- shape


def test_nvd_values_never_raises_on_junk():
    plugin = NvdExtraPlugin()
    for junk in (None, 5, "text", [], {"ssvcV203": [None, 5]},
                 {"metrics": {"cvssMetricV31": "no"}},
                 {"weaknesses": {"no": "list"}}):
        values = plugin.nvd_values(junk)
        assert isinstance(values, dict)
        assert values == {} or all(isinstance(v, (str, bool)) for v in values.values())
