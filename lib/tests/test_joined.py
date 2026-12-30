"""The joined products and the answers_web trait.

The joined.json file is kept honest here: every group loads, no id is used
twice, a product stands in at most one `same` group, and no `same` group
joins products of different product names except the few the task writes
out. The firewall test checks that a web answerer (Jenkins) stays reachable
past a firewall that lets only web traffic through. No network, no snapshot.
"""
import re

import pytest

from cveque_lib import environment

# The groups with a member whose product name really differs from the id's
# (a sold company, a short name, a vendor's own spelling): each one was read
# by hand. Spelling alone ("nx-os", "nx_os") is no difference. A new group of
# this kind fails the test until somebody has looked at it and added it here.
_PRODUCT_NAME_EXCEPTIONS = {
    "haxx:curl",
    "synacor:zimbra_collaboration_suite",
    "adobe:commerce",
    "adobe:flash_player",
    "f5:nginx",
    "varnish_cache_project:varnish_cache",
    "adobe:creative_cloud",
    "accellion:file_transfer_appliance",
    "advantech:webaccess",
    "alienvault:open_source_security_information_management",
    "amttgroup:hibos",
    "anti-virus:vba32",
    "apache:openoffice",
    "apache:virtual_computing_lab",
    "atisoluciones:ciges",
    "atlassian:bamboo",
    "audiocoding:freeware_advanced_audio_decoder_2",
    "aveva:aveva_edge",
    "backdropcms:backdrop_cms",
    "bestpractical:request_tracker",
    "broadcom:fabric_operating_system",
    "broadcom:rabbitmq_server",
    "centreon:centreon_web",
    "cisco:adaptive_security_appliance",
    "cisco:firepower_extensible_operating_system",
    "connectwise:screenconnect",
    "cyberpower:powerpanel",
    "cyrus:imap",
    "debian:advanced_package_tool",
    "dell:data_domain_operating_system",
    "dolibarr:dolibarr_erp/crm",
    "e107:e107",
    "eskooly:eskooly",
    "filezilla-project:filezilla_client",
    "google:mcp_toolbox_for_databases",
    "huawei:usg9500_firmware",
    "ibm:concert",
    "ibm:contextforge",
    "ibm:devops_deploy",
    "ibm:engineering_lifecycle_optimization_-_engineering_insights",
    "ibm:infosphere_biginsights",
    "ibm:iss_blackice_pc_protection",
    "ibm:qradar_security_information_and_event_manager",
    "ibm:sterling_secure_proxy",
    "ibm:websphere_commerce",
    "jdcloud:ax6600_firmware",
    "jiangmin:jiangmin_antivirus",
    "jinher:jinher_oa",
    "liferay:digital_experience_platform",
    "lws:affiliation",
    "matomo:matomo",
    "mattermost:mattermost_server",
    "microsoft:internet_explorer",
    "monstra:monstra",
    "mozilla:network_security_services",
    "motorola:mr2600_firmware",
    "nagios:nagios",
    "nasa:core_flight_system",
    "netentsec:ns-asg_firmware",
    "netgate:pfsense",
    "nextcloud:nextcloud_server",
    "nvidia:gpu_driver",
    "openeclass:openeclass",
    "openzeppelin:contracts",
    "opera:opera_browser",
    "oracle:customer_relationship_management_technical_foundation",
    "oracle:database_server",
    "oracle:mysql",
    "oracle:peoplesoft_enterprise_peopletools",
    "oracle:vm_virtualbox",
    "orthanc-server:orthanc",
    "paloaltonetworks:globalprotect",
    "perforce:akana_api",
    "pexip:pexip_infinity",
    "powerdns:recursor",
    "python:python",
    "revive-adserver:revive_adserver",
    "roundcube:webmail",
    "sonatype:nexus_repository_manager",
    "sonicwall:global_management_system",
    "statamic:statamic",
    "synology:diskstation_manager",
    "synology:photo_station",
    "terra-master:terramaster_operating_system",
    "totolink:a3100r_firmware",
    "totolink:cp450_firmware",
    "totolink:ex1200l_firmware",
    "totolink:ex200_firmware",
    "totolink:t8_firmware",
    "veeam:veeam_service_provider_console",
    "videolan:vlc_media_player",
    "viloliving:vilo_5_firmware",
    "webtechnologies:changedetection",
    "wpdevart:gallery",
    "xwiki:pdf_viewer_macro",
    "yungifez:skuul",
    "zeromq:libzmq",
    "zohocorp:manageengine_adaudit_plus",
    "zohocorp:manageengine_desktop_central",
    "adobe:acrobat_dc",
    "adobe:acrobat_reader_dc",
    "amauri:tarteaucitronjs",
    "apache:activemq",
    "arista:eos",
    "suse:linux_enterprise_micro",
    "redhat:ansible",
    "bmc:control-m/agent",
    "cisco:expressway",
    "f5:big-ip_access_policy_manager",
    "fedoraproject:fedora",
    "filemanagerpro:file_manager",
    "fortinet:forticlientems",
    "ivanti:policy_secure",
    "ivanti:standalone_sentry",
    "kong_inc.:kong_gateway_enterprise",
    "mdaemon:mdaemon",
    "microsoft:outlook",
    "nuxt:nuxt",
    "octobercms:october",
    "onlyoffice:document_server",
    "owncloud:owncloud",
    "php:archive_tar",
    "progress:telerik_report_server",
    "progress:telerik_ui_for_asp.net_ajax",
    "pulsesecure:pulse_connect_secure",
    "quantum:catdv_server",
    "rubyonrails:rails",
    "ryan_demmer:joomla_content_editor",
    "sap:netweaver_application_server_abap",
    "sitecore:experience_platform",
    "sophos:firewall_firmware",
    "sophos:unified_threat_management_software",
    "symantec:messaging_gateway",
    "sysaid:sysaid",
    "vatesfr:xen_orchestra",
    "vmware:workspace_one_uem_console",
    "webpros:plesk",
}


def _product_name(product_id):
    return re.sub("[^a-z0-9]", "", product_id.partition(":")[2])


@pytest.fixture(scope="module")
def joined():
    """The shipped joined.json, known to load and check fine."""
    data = environment.load_environment()
    return data["joined"]


@pytest.fixture(scope="module")
def entities():
    """The shipped entities and products by id, for the stops test."""
    data = environment.load_environment()
    return (
        {e["id"]: e for e in data["entities"]},
        {p["id"]: p for p in data["products"]},
        data.get("weakness_groups"),
    )


def test_joined_version_and_shape(joined):
    assert joined["version"] == 1
    assert isinstance(joined["joined"], list)
    assert joined["joined"], "the joined list is empty"
    for group in joined["joined"]:
        assert isinstance(group.get("id"), str) and group["id"]
        assert ("same" in group) != ("see" in group), group


def test_joined_no_id_is_used_twice(joined):
    ids = [group["id"] for group in joined["joined"]]
    assert len(ids) == len(set(ids))


def test_joined_a_product_stands_in_one_same_group(joined):
    seen = set()
    for group in joined["joined"]:
        if "same" not in group:
            continue
        for name in [group["id"]] + group["same"]:
            assert name not in seen, f"{name} stands in two same groups"
            seen.add(name)


def test_joined_same_groups_keep_one_product_name(joined):
    """Every `same` group joins products of the same product name, except
    the groups written out above."""
    differing = {
        group["id"]
        for group in joined["joined"]
        for name in group.get("same", [])
        if _product_name(name) != _product_name(group["id"])
    }
    assert differing == _PRODUCT_NAME_EXCEPTIONS


@pytest.mark.parametrize("typed, main", [
    ("videolan:vlc", "videolan:vlc_media_player"),
    ("oracle:virtualbox", "oracle:vm_virtualbox"),
    ("nextcloud:nextcloud", "nextcloud:nextcloud_server"),
    ("roundcube:roundcube", "roundcube:webmail"),
    ("dolibarr:dolibarr", "dolibarr:dolibarr_erp/crm"),
    ("oracle:database", "oracle:database_server"),
    ("adobe:reader", "adobe:acrobat_reader_dc"),
    ("rubyonrails:ruby_on_rails", "rubyonrails:rails"),
    ("arista:extensible_operating_system", "arista:eos"),
])
def test_a_second_name_leads_to_the_product(typed, main):
    """The names a person finds first once led to an empty answer."""
    maps = environment.joined_maps(environment.load_environment())
    assert maps["same_of"][typed] == main
    assert maps["same_of"][main] == main


# ---------------------------------------------------------------- part 2

def test_firewall_does_not_hold_jenkins(entities):
    """Jenkins (the build role) answers web requests itself, and a firewall
    lets only web traffic through, so it does not protect what answers on
    the web: a flaw on Jenkins is not held, Jenkins stays reachable."""
    entities_by_id, products_by_id, weakness_groups = entities
    firewall = entities_by_id["firewall"]
    assert firewall["stops"]["target_answers_web"] is False
    holds = environment._holds_stops(
        firewall["stops"], 89, "jenkins", entities_by_id, products_by_id,
        weakness_groups,
    )
    assert holds is False
    # the build role carries the trait that makes this so
    assert "answers_web" in entities_by_id["build"]["traits"]


def test_firewall_still_holds_a_database(entities):
    """The contrast: a database does not answer web, so the firewall's stops
    do hold a flaw for it."""
    entities_by_id, products_by_id, weakness_groups = entities
    firewall = entities_by_id["firewall"]
    holds = environment._holds_stops(
        firewall["stops"], 89, "database", entities_by_id, products_by_id,
        weakness_groups,
    )
    assert holds is True