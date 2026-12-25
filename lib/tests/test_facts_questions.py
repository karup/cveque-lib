"""Facts by question, not by plugin (task 25, 1a): fact_candidates asks the
stored manifests "which metrics answer this question?", a manifest written
before the fact field keeps its answers through the legacy table in
plugins/loader.py, and the THREAT_PLUGINS order decides between several
candidates. No network, no plugin code: the manifests are built here.
"""

import json
import sqlite3

from cveque_lib import facts, service, store
from cveque_lib.plugins import loader


# ---------------------------------------------------------------- helpers


def build_conn(tmp_path, name="t.db"):
    conn = sqlite3.connect(tmp_path / name)
    conn.row_factory = sqlite3.Row
    store.init_schema(conn)
    return conn


def manifest_json(source_id, facts_by_metric, *, with_fact=True, spec=None):
    """A stored manifest; facts_by_metric maps metric id -> fact (None for
    "no fact"). with_fact=False writes the manifests of before the fact
    field existed."""
    metrics = []
    for metric_id, fact in facts_by_metric.items():
        entry = {"id": metric_id, "label": metric_id, "type": "text",
                 "help": ""}
        if with_fact:
            entry["fact"] = fact
        metrics.append(entry)
    data = {"id": source_id, "name": source_id, "description": "",
            "url": None, "licence": "", "version": 1, "metrics": metrics,
            "records": []}
    if spec is not None:
        data["spec"] = spec
    return json.dumps(data)


ALL_FACTS = {"automatable": "automatable", "impact": "impact",
             "network": "network", "weakness": "weakness"}


def add_source(conn, source_id, manifest, *, version=1, status="ok"):
    store.set_source_row(conn, source_id, manifest, version, status,
                         "2026-12-22T00:00:00Z", 0, None)


def store_values(conn, source_id, cve_id, values):
    """{metric id: value} for one CVE, through the store's own tables."""
    metrics = {name: None for name in values}
    nums = store.register_source_metrics(conn, source_id, metrics)
    conn.executemany(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        [(cve_id, nums[name], value) for name, value in values.items()],
    )
    conn.commit()


# ---------------------------------------------------------------- candidates


def test_fact_candidates_from_new_manifests(tmp_path):
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json("extra", ALL_FACTS))
        add_source(conn, "other", manifest_json(
            "other", {"automatable": "automatable", "score": None},
        ))
        candidates = facts.fact_candidates(conn)
        assert candidates == {
            "automatable": ["extra.automatable", "other.automatable"],
            "impact": ["extra.impact"],
            "network": ["extra.network"],
            "weakness": ["extra.weakness"],
        }
    finally:
        conn.close()


def test_legacy_manifest_keeps_answering(tmp_path):
    # a manifest without the "fact" key: the answers come from the legacy
    # table in plugins/loader.py, so an old snapshot keeps its facts
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "nvd_extra", manifest_json(
            "nvd_extra",
            {"automatable": None, "impact": None, "network": None,
             "weakness": None, "exploit_link": None},
            with_fact=False,
        ))
        candidates = facts.fact_candidates(conn)
        assert candidates == {
            "automatable": ["nvd_extra.automatable"],
            "impact": ["nvd_extra.impact"],
            "network": ["nvd_extra.network"],
            "weakness": ["nvd_extra.weakness"],
        }
        # the legacy table itself: only the four old metrics, nothing else
        assert loader.legacy_fact("nvd_extra.automatable") == "automatable"
        assert loader.legacy_fact("nvd_extra.exploit_link") is None
        assert loader.legacy_fact("other.automatable") is None
    finally:
        conn.close()


def test_a_new_manifest_never_falls_back_to_the_legacy_table(tmp_path):
    # a manifest WITH the fact key uses it, even for a metric the legacy
    # table knows: fact=None means "answers nothing"
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "nvd_extra", manifest_json(
            "nvd_extra", {"automatable": None, "impact": "impact"},
        ))
        assert facts.fact_candidates(conn) == {"impact": ["nvd_extra.impact"]}
    finally:
        conn.close()


def test_unknown_fact_is_dropped(tmp_path):
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json(
            "extra", {"automatable": "automatable", "bogus": "exploited"},
        ))
        assert facts.fact_candidates(conn) == {
            "automatable": ["extra.automatable"],
        }
    finally:
        conn.close()


def test_no_plugin_tables_no_candidates(tmp_path):
    conn = build_conn(tmp_path)
    try:
        conn.execute("DROP TABLE sources")
        conn.commit()
        assert facts.fact_candidates(conn) == {}
        assert facts.fact_candidates(conn, ("nvd_extra",)) == {}
    finally:
        conn.close()


def test_damaged_manifest_is_skipped(tmp_path):
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "broken", "not json at all")
        add_source(conn, "list", json.dumps(["not", "a", "dict"]))
        add_source(conn, "extra", manifest_json("extra", ALL_FACTS))
        assert facts.fact_candidates(conn) == {
            "automatable": ["extra.automatable"],
            "impact": ["extra.impact"],
            "network": ["extra.network"],
            "weakness": ["extra.weakness"],
        }
    finally:
        conn.close()


# ---------------------------------------------------------------- order


def test_order_follows_threat_plugins(tmp_path):
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "aaa", manifest_json("aaa", {"impact": "impact"}))
        add_source(conn, "zzz", manifest_json("zzz", {"impact": "impact"}))
        # no plugins named: the sources follow by id
        assert facts.fact_candidates(conn)["impact"] == [
            "aaa.impact", "zzz.impact",
        ]
        # THREAT_PLUGINS order decides
        assert facts.fact_candidates(conn, ("zzz", "aaa"))["impact"] == [
            "zzz.impact", "aaa.impact",
        ]
        assert facts.fact_candidates(conn, ("aaa", "zzz"))["impact"] == [
            "aaa.impact", "zzz.impact",
        ]
    finally:
        conn.close()


def test_module_spec_is_found_through_the_stored_spec(tmp_path):
    conn = build_conn(tmp_path)
    try:
        # a package.module:Class plugin: its source id is "custom", its
        # manifest carries the spec; naming the spec puts it first
        add_source(conn, "custom", manifest_json(
            "custom", {"impact": "impact"}, spec="pkg.mod:Custom",
        ))
        add_source(conn, "plain", manifest_json("plain", {"impact": "impact"}))
        assert facts.fact_candidates(conn, ("pkg.mod:Custom",))["impact"] == [
            "custom.impact", "plain.impact",
        ]
        assert facts.fact_candidates(conn)["impact"] == [
            "custom.impact", "plain.impact",
        ]
    finally:
        conn.close()


def test_winners_first_candidate_with_a_value_wins():
    candidates = {"impact": ["a.impact", "b.impact"]}
    assert facts.winners(candidates, {"a.impact": "partial"}) == {
        "impact": "partial",
    }
    assert facts.winners(candidates, {"b.impact": "total"}) == {
        "impact": "total",
    }
    # both: the first in the candidate order wins
    both = {"a.impact": "partial", "b.impact": "total"}
    assert facts.winners(candidates, both) == {"impact": "partial"}
    # a fact no candidate answered is absent
    assert facts.winners(candidates, {}) == {}
    # a stored 0 is a value (a flag stored False), not "no value"
    assert facts.winners({"automatable": ["a.m", "b.m"]}, {"a.m": 0}) == {
        "automatable": 0,
    }


# ---------------------------------------------------------------- through the answers


LEGACY_VALUES = {"automatable": 0, "impact": "partial", "network": 1,
                 "weakness": "CWE-89"}

LEGACY_FACTS_ANSWER = {
    "kev": False, "automatable": False, "impact": "partial",
    "estimated": [], "network": True, "weakness": "CWE-89",
    "exploit": None,
}


def legacy_snapshot(tmp_path):
    """A snapshot the old way: an nvd_extra manifest without the fact key
    and its four values stored for one CVE."""
    conn = build_conn(tmp_path)
    add_source(conn, "nvd_extra", manifest_json(
        "nvd_extra",
        {"automatable": None, "impact": None, "network": None,
         "weakness": None},
        with_fact=False,
    ))
    store_values(conn, "nvd_extra", "CVE-2024-0001", LEGACY_VALUES)
    conn.commit()
    return conn


def test_facts_map_on_a_legacy_snapshot(tmp_path):
    conn = legacy_snapshot(tmp_path)
    try:
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        fmap = facts.facts_map(conn, ["CVE-2024-0001"], results)
        assert fmap["CVE-2024-0001"] == LEGACY_FACTS_ANSWER
        # the plugins parameter changes nothing here: one candidate only
        fmap2 = facts.facts_map(conn, ["CVE-2024-0001"], results,
                                plugins=("nvd_extra",))
        assert fmap2 == fmap
    finally:
        conn.close()


def test_facts_map_lets_threat_plugins_order_decide(tmp_path):
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "aaa", manifest_json("aaa", {"impact": "impact"}))
        add_source(conn, "zzz", manifest_json("zzz", {"impact": "impact"}))
        store_values(conn, "aaa", "CVE-2024-0001", {"impact": "partial"})
        store_values(conn, "zzz", "CVE-2024-0001", {"impact": "total"})
        conn.commit()
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        # aaa first: its "partial" wins
        assert facts.facts_map(
            conn, ["CVE-2024-0001"], results, plugins=("aaa", "zzz")
        )["CVE-2024-0001"]["impact"] == "partial"
        # zzz first: its "total" wins
        assert facts.facts_map(
            conn, ["CVE-2024-0001"], results, plugins=("zzz", "aaa")
        )["CVE-2024-0001"]["impact"] == "total"
        # a candidate without a value lets the next one answer
        conn.execute("DELETE FROM source_values WHERE cve = ? "
                     "AND metric = (SELECT num FROM source_metrics "
                     "WHERE source = 'aaa' AND metric = 'impact')",
                     ("CVE-2024-0001",))
        conn.commit()
        assert facts.facts_map(
            conn, ["CVE-2024-0001"], results, plugins=("aaa", "zzz")
        )["CVE-2024-0001"]["impact"] == "total"
    finally:
        conn.close()


def test_facts_map_estimates_when_nothing_is_stored(tmp_path):
    conn = build_conn(tmp_path)
    try:
        results = [{
            "cve": "CVE-2024-0001", "status": "ok", "kev": None,
            "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "version": "3.1"},
        }]
        fmap = facts.facts_map(conn, ["CVE-2024-0001"], results)
        assert fmap["CVE-2024-0001"] == {
            "kev": False, "automatable": True, "impact": "total",
            "estimated": ["automatable", "impact"], "network": True,
            "weakness": None, "exploit": None,
        }
    finally:
        conn.close()


# ---------------------------------------------------------------- the exploit fact


def test_exploit_fact_from_a_manifest_metric(tmp_path):
    # a metric that declares fact="exploit" answers the question: the
    # candidates are asked from the manifest, never by name
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json("extra", {"exploit": "exploit"}))
        assert facts.fact_candidates(conn) == {"exploit": ["extra.exploit"]}
        store_values(conn, "extra", "CVE-2024-0001", {"exploit": 1})
        conn.commit()
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        assert facts.facts_map(conn, ["CVE-2024-0001"], results)[
            "CVE-2024-0001"]["exploit"] is True
    finally:
        conn.close()


def test_exploit_is_never_false(tmp_path):
    # a stored 0 (a flag stored false) is not "true": the fact is null,
    # because nobody can say there is no exploit
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json("extra", {"exploit": "exploit"}))
        store_values(conn, "extra", "CVE-2024-0001", {"exploit": 0})
        conn.commit()
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        assert facts.facts_map(conn, ["CVE-2024-0001"], results)[
            "CVE-2024-0001"]["exploit"] is None
    finally:
        conn.close()


def test_exploit_is_not_estimated_and_rejected_gets_no_facts():
    # exploit is never in estimated, and a rejected CVE has no facts at all
    got = facts.build_facts("ok", {}, False, None)
    assert "exploit" not in got["estimated"]
    assert got["exploit"] is None
    assert facts.build_facts("rejected", {"exploit": 1}, True, None) is None


def test_exploit_changes_no_priority_no_order(tmp_path):
    # the exploit fact is not part of the decision table: storing it for
    # some CVEs changes no priority, no reason and no order, and the only
    # fact that differs is exploit
    conn = build_conn(tmp_path)
    try:
        def m(score):
            return json.dumps({
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov", "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                        "S:U/C:H/I:H/A:H",
                        "baseScore": score,
                    },
                }],
            })

        store.insert_cves(conn, [
            cve_row("CVE-2024-0001", m(9.8)),
            cve_row("CVE-2024-0002", m(5.0)),
            cve_row("CVE-2024-0003", m(7.0)),
        ])
        store.replace_epss(conn, [
            ("CVE-2024-0001", 0.5, 0.5),
            ("CVE-2024-0002", 0.5, 0.5),
            ("CVE-2024-0003", 0.1, 0.1),
        ])
        add_source(conn, "extra", manifest_json("extra", {"exploit": "exploit"}))
        conn.commit()
        ids = ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
        before = service.score_ids(
            conn, ids, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, facts=True,
        )
        # three different priorities to begin with
        assert [r["priority"] for r in before] == ["P1", "P3", "P2"]
        for cve_id in ("CVE-2024-0001", "CVE-2024-0003"):
            store_values(conn, "extra", cve_id, {"exploit": 1})
        conn.commit()
        after = service.score_ids(
            conn, ids, cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, facts=True,
        )
        # the order, the priorities and the reasons are identical
        assert [r["cve"] for r in before] == [r["cve"] for r in after]
        assert [r["priority"] for r in before] == [r["priority"] for r in after]
        assert [r["reason"] for r in before] == [r["reason"] for r in after]
        # and the only fact that changed is exploit
        for b, a in zip(before, after):
            assert {k: v for k, v in b["facts"].items() if k != "exploit"} \
                == {k: v for k, v in a["facts"].items() if k != "exploit"}
        assert after[0]["facts"]["exploit"] is True
        assert after[1]["facts"]["exploit"] is None
        assert after[2]["facts"]["exploit"] is True
    finally:
        conn.close()


def cve_row(cve_id, metrics=None):
    return {
        "id": cve_id, "feed_year": 2024, "status": "ok",
        "published": "2024-01-01T00:00:00Z",
        "modified": "2024-02-01T00:00:00Z", "vendor": None,
        "product": None, "description": f"about {cve_id}",
        "metrics": metrics, "kev_added": None,
    }


def test_cve_detail_uses_the_same_candidates(tmp_path):
    conn = legacy_snapshot(tmp_path)
    try:
        store.insert_cves(conn, [cve_row("CVE-2024-0001")])
        conn.commit()
        detail = service.cve_detail(
            conn, "CVE-2024-0001", cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, plugins=("nvd_extra",),
        )
        assert detail["facts"] == LEGACY_FACTS_ANSWER
        # and without the plugins parameter: one candidate, same answer
        detail2 = service.cve_detail(
            conn, "CVE-2024-0001", cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3,
        )
        assert detail2["facts"] == LEGACY_FACTS_ANSWER
    finally:
        conn.close()


def test_score_ids_facts_carry_the_plugins_order(tmp_path):
    conn = build_conn(tmp_path)
    try:
        store.insert_cves(conn, [cve_row("CVE-2024-0001")])
        add_source(conn, "aaa", manifest_json("aaa", {"impact": "impact"}))
        add_source(conn, "zzz", manifest_json("zzz", {"impact": "impact"}))
        store_values(conn, "aaa", "CVE-2024-0001", {"impact": "partial"})
        store_values(conn, "zzz", "CVE-2024-0001", {"impact": "total"})
        conn.commit()
        results = service.score_ids(
            conn, ["CVE-2024-0001"], cvss_threshold=6.0, epss_threshold=0.2,
            cvss_version=3, facts=True, plugins=("zzz", "aaa"),
        )
        assert results[0]["facts"]["impact"] == "total"
    finally:
        conn.close()


# ---------------------------------------------------------------- the vector


def test_parse_vector_is_the_one_reader():
    # The rule of reading a CVSS vector into its metrics lives once (task
    # 37): facts.parse_vector, the function overview.way_of reads through
    # (its test lives in test_overview.py). The private copy is gone.
    assert callable(facts.parse_vector)
    assert not hasattr(facts, "_parse_vector")
    assert facts.parse_vector("CVSS:3.1/AV:N/AC:L") == {"AV": "N", "AC": "L"}
    assert facts.parse_vector("AV:N/Au:N") == {"AV": "N", "AU": "N"}
    assert facts.parse_vector("  CVSS:3.1/AV:N  ") == {"AV": "N"}
    assert facts.parse_vector(None) is None
    assert facts.parse_vector(5) is None
    assert facts.parse_vector("garbage") is None
    assert facts.parse_vector("") is None
    assert facts.parse_vector("CVSS:3.1") is None  # the prefix alone


# ------------------------------------------------------------- the manifest spec


def test_manifest_spec_is_the_one_reader():
    # The rule of the spec stored in a manifest lives once (task 37):
    # store.manifest_spec. The copies in facts and in the plugin runner
    # are gone; both read through the store.
    from cveque_lib.plugins import runner

    assert callable(store.manifest_spec)
    assert not hasattr(facts, "_manifest_spec")
    assert not hasattr(runner, "_manifest_spec")
    assert store.manifest_spec('{"spec": "pkg.mod:Cls"}') == "pkg.mod:Cls"
    assert store.manifest_spec('{"spec": "plain"}') == "plain"
    assert store.manifest_spec('{"id": "x"}') is None
    assert store.manifest_spec('{"spec": 5}') is None
    assert store.manifest_spec("[1, 2]") is None
    assert store.manifest_spec("not json") is None
    assert store.manifest_spec(None) is None
    assert store.manifest_spec("") is None


# ------------------------------------------------- the order inside P2


def test_leads_every_combination_of_the_two_facts_and_estimated():
    # the rule: automatable true and impact total and CISA said both, so
    # neither name is in estimated; every combination agrees with it
    for automatable in (True, False):
        for impact in ("total", "partial"):
            for estimated in ([], ["automatable"], ["impact"],
                              ["automatable", "impact"]):
                got = facts.leads({
                    "automatable": automatable, "impact": impact,
                    "estimated": estimated,
                })
                want = automatable and impact == "total" and not estimated
                assert got is want, (automatable, impact, estimated, got)


def test_leads_none_and_odd_input_are_false():
    # None (a rejected or unknown CVE gets no facts) and anything odd
    assert facts.leads(None) is False
    for odd in (5, "total", [], (), True, 0.0, set()):
        assert facts.leads(odd) is False
    # a missing key is not a yes
    assert facts.leads({}) is False
    assert facts.leads({"automatable": True}) is False
    assert facts.leads({"impact": "total"}) is False
    assert facts.leads({"automatable": True, "impact": "total"}) is False
    # an estimated that is not a list is odd, and so is a truthy
    # automatable that is not true
    assert facts.leads({"automatable": True, "impact": "total",
                        "estimated": "automatable"}) is False
    assert facts.leads({"automatable": True, "impact": "total",
                        "estimated": {"automatable": True}}) is False
    assert facts.leads({"automatable": 1, "impact": "total",
                        "estimated": []}) is False
    # impact must be exactly "total"
    assert facts.leads({"automatable": True, "impact": "Total",
                        "estimated": []}) is False
    assert facts.leads({"automatable": True, "impact": None,
                        "estimated": []}) is False


def test_leads_only_the_two_names_count():
    # an estimate of any other name does not stop a lead: the rule names
    # only automatable and impact
    assert facts.leads({"automatable": True, "impact": "total",
                        "estimated": ["network"]}) is True
    assert facts.leads({"automatable": True, "impact": "total",
                        "estimated": ["weakness", "exploit"]}) is True


def test_lead_map_agrees_with_the_full_facts(tmp_path):
    # the batch read the lookup uses without facts answers exactly what
    # the full facts answer, for every shape of stored value
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json(
            "extra", {"automatable": "automatable", "impact": "impact"},
        ))
        store_values(conn, "extra", "CVE-2024-0001",
                     {"automatable": 1, "impact": "total"})
        store_values(conn, "extra", "CVE-2024-0002",
                     {"automatable": 0, "impact": "total"})
        store_values(conn, "extra", "CVE-2024-0003",
                     {"automatable": 1, "impact": "partial"})
        store_values(conn, "extra", "CVE-2024-0004", {"impact": "total"})
        store_values(conn, "extra", "CVE-2024-0005", {"automatable": 1})
        conn.commit()
        ids = [f"CVE-2024-000{i}" for i in range(1, 6)] + [
            "CVE-2024-0006", "CVE-2024-0007",
        ]
        results = [
            {"cve": cve_id, "status": "ok", "kev": None, "cvss": None}
            for cve_id in ids
        ]
        # CVE-2024-0006 has no stored values but a vector that would
        # estimate a lead
        results[5]["cvss"] = {
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "version": "3.1",
        }
        leads_by_cve = facts.lead_map(conn, ids, results)
        fmap = facts.facts_map(conn, ids, results)
        assert leads_by_cve == {
            cve_id: facts.leads(fmap[cve_id]) for cve_id in ids
        }
        # and the shapes: both stored true/total leads, a stored false,
        # a partial, one stored only and a stored nothing do not
        assert leads_by_cve["CVE-2024-0001"] is True
        assert leads_by_cve["CVE-2024-0002"] is False
        assert leads_by_cve["CVE-2024-0003"] is False
        assert leads_by_cve["CVE-2024-0004"] is False
        assert leads_by_cve["CVE-2024-0005"] is False
        # a CVE with no stored values at all does not lead, even when its
        # vector would estimate a lead
        assert leads_by_cve["CVE-2024-0006"] is False
        # a rejected CVE has no facts, so it cannot lead
        results.append({"cve": "CVE-2024-0008", "status": "rejected",
                        "kev": None, "cvss": None})
        leads_by_cve = facts.lead_map(
            conn, ids + ["CVE-2024-0008"], results,
        )
        assert leads_by_cve["CVE-2024-0008"] is False
    finally:
        conn.close()


def test_lead_map_without_the_plugin_tables(tmp_path):
    # a snapshot without the plugin tables has no candidates: nobody
    # leads, the old order stays
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json(
            "extra", {"automatable": "automatable", "impact": "impact"},
        ))
        store_values(conn, "extra", "CVE-2024-0001",
                     {"automatable": 1, "impact": "total"})
        conn.commit()
        conn.execute("DROP TABLE sources")
        conn.execute("DROP TABLE source_metrics")
        conn.execute("DROP TABLE source_values")
        conn.commit()
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        assert facts.lead_map(conn, ["CVE-2024-0001"], results) == {
            "CVE-2024-0001": False,
        }
        assert facts.lead_map(conn, [], []) == {}
    finally:
        conn.close()


def test_lead_map_follows_the_threat_plugins_order(tmp_path):
    # the batch read decides between several candidates the same way the
    # full facts do: the THREAT_PLUGINS order picks the winner, so the
    # order is the same with and without facts whatever the plugins say
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "aaa", manifest_json(
            "aaa", {"automatable": "automatable", "impact": "impact"},
        ))
        add_source(conn, "zzz", manifest_json(
            "zzz", {"automatable": "automatable", "impact": "impact"},
        ))
        store_values(conn, "aaa", "CVE-2024-0001",
                     {"automatable": 0, "impact": "partial"})
        store_values(conn, "zzz", "CVE-2024-0001",
                     {"automatable": 1, "impact": "total"})
        conn.commit()
        results = [{"cve": "CVE-2024-0001", "status": "ok", "kev": None,
                    "cvss": None}]
        # zzz first: its values win and the CVE leads
        assert facts.lead_map(conn, ["CVE-2024-0001"], results,
                              plugins=("zzz", "aaa")) == {
            "CVE-2024-0001": True,
        }
        # aaa first: its values win and the CVE does not lead
        assert facts.lead_map(conn, ["CVE-2024-0001"], results,
                              plugins=("aaa", "zzz")) == {
            "CVE-2024-0001": False,
        }
        # and the full facts read the same winners both ways
        fmap = facts.facts_map(conn, ["CVE-2024-0001"], results,
                               plugins=("zzz", "aaa"))
        assert facts.leads(fmap["CVE-2024-0001"]) is True
        fmap = facts.facts_map(conn, ["CVE-2024-0001"], results,
                               plugins=("aaa", "zzz"))
        assert facts.leads(fmap["CVE-2024-0001"]) is False
    finally:
        conn.close()


def test_lead_map_reads_one_batch_not_one_per_cve(tmp_path):
    # the whole read is chunked by the store and asked of the tables in a
    # few statements: no query per CVE
    conn = build_conn(tmp_path)
    try:
        add_source(conn, "extra", manifest_json(
            "extra", {"automatable": "automatable", "impact": "impact"},
        ))
        ids = [f"CVE-2024-{i:05d}" for i in range(1, 201)]
        store_values(conn, "extra", ids[0], {"automatable": 1,
                                             "impact": "total"})
        conn.commit()
        statements = []
        conn.set_trace_callback(
            lambda sql: statements.append(sql.split()[0].upper())
        )
        try:
            results = [{"cve": cve_id, "status": "ok", "kev": None,
                        "cvss": None} for cve_id in ids]
            got = facts.lead_map(conn, ids, results)
        finally:
            conn.set_trace_callback(None)
        assert got[ids[0]] is True
        assert all(not value for key, value in got.items() if key != ids[0])
        # the statements are the table checks, the manifest read, the
        # metric numbers and the one chunked value read: never one per CVE
        assert statements.count("SELECT") <= 8, statements
        # and the same few statements however many CVEs the list holds
        small = []
        conn.set_trace_callback(
            lambda sql: small.append(sql.split()[0].upper())
        )
        try:
            facts.lead_map(conn, ids[:10], results[:10])
        finally:
            conn.set_trace_callback(None)
        assert len(small) == len(statements), (small, statements)
    finally:
        conn.close()
