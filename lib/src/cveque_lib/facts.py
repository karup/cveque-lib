"""The facts a CVE gets for the CISA decision table.

The table of GET /environment asks four questions of every CVE: is it in the
KEV catalogue, can the attack be automated, how bad is the impact, and is the
attack on the network (plus the weakness). This module answers them. It also
answers ``exploit`` (is an exploit public), which is carried along but is not
part of the decision table and changes no priority, no order.

Three of the answers come from a stored plugin value: a metric declares the
fact it answers (``Metric.fact``) and this module asks "which metrics answer
this question?" from the stored manifests, so it never names a plugin. With
several candidates the order in ``THREAT_PLUGINS`` decides and the first
with a value wins; a manifest written before the ``fact`` field existed
keeps answering through the legacy table in ``plugins/loader.py``, so an old
snapshot gives the same facts until its next refresh. ``automatable`` and
``impact`` are worked out from the CVSS vector when no candidate has a
value, and that is named in ``estimated``. ``exploit`` is never estimated
and never false: true when a candidate answered it, else null. Rejected and
unknown CVEs get no facts at all (None). Nothing here raises for odd input.
"""

import json

from . import store
from .plugins import FACTS
from .plugins import loader

# What CISA assumes when there is no vector to work from: not automatable,
# total impact.
DEFAULT_AUTOMATABLE = False
DEFAULT_IMPACT = "total"

# The statuses that get no facts: a rejected CVE is out, an unknown one has
# nothing to answer with.
_NO_FACTS = ("rejected", "not found")

# The two facts that decide the order inside P2 (see `leads`): no other
# fact moves a CVE up or down inside a priority.
_LEAD_FACTS = ("automatable", "impact")


def parse_vector(vector):
    """The metrics of a CVSS vector as {KEY: value}, both upper case, or None
    when there is no vector to read. The "CVSS:3.1" prefix of versions 3 and
    4 is not a metric. The one reader of a vector: overview.way_of reads
    through it too."""
    if not isinstance(vector, str):
        return None
    metrics = {}
    for part in vector.strip().split("/"):
        key, sep, value = part.partition(":")
        if not sep:
            continue
        key = key.strip().upper()
        value = value.strip().upper()
        if key and value and key != "CVSS":
            metrics[key] = value
    return metrics or None


def _major(version):
    """2, 3 or 4 from a CVSS version text, else None."""
    if not isinstance(version, str):
        return None
    head = version.strip().partition(".")[0]
    if head in ("2", "3", "4"):
        return int(head)
    return None


def _estimate(metrics, major):
    """(automatable, impact) worked out from the vector, or the CISA default
    when there is no usable vector or version.

    CVSS 3 and 4: automatable is AV:N with AC:L, PR:N and UI:N (and not
    AT:P for version 4); total is C and I both H (VC and VI for version 4).
    CVSS 2: automatable is AV:N with AC:L and Au:N; total is C and I both C.
    """
    if metrics is None or major is None:
        return DEFAULT_AUTOMATABLE, DEFAULT_IMPACT
    if major == 2:
        automatable = (
            metrics.get("AV") == "N" and metrics.get("AC") == "L"
            and metrics.get("AU") == "N"
        )
        total = metrics.get("C") == "C" and metrics.get("I") == "C"
    else:
        automatable = (
            metrics.get("AV") == "N" and metrics.get("AC") == "L"
            and metrics.get("PR") == "N" and metrics.get("UI") == "N"
        )
        if major == 4:
            if metrics.get("AT") == "P":
                automatable = False
            total = metrics.get("VC") == "H" and metrics.get("VI") == "H"
        else:
            total = metrics.get("C") == "H" and metrics.get("I") == "H"
    return automatable, ("total" if total else "partial")


def _decision_order(manifests, plugins):
    """Source ids in decision order: the sources THREAT_PLUGINS names come
    first in that order (a plain name is its own source id; a
    package.module:Class spec is found through the spec stored in the
    manifest), every other source follows by id."""
    ordered = []
    seen = set()
    for spec in plugins or ():
        if not isinstance(spec, str):
            continue
        source_id = None
        if spec in manifests:
            source_id = spec
        else:
            for candidate, manifest in manifests.items():
                if (
                    candidate not in seen
                    and store.manifest_spec(manifest) == spec
                ):
                    source_id = candidate
                    break
        if source_id is not None and source_id not in seen:
            ordered.append(source_id)
            seen.add(source_id)
    for source_id in sorted(manifests):
        if source_id not in seen:
            ordered.append(source_id)
            seen.add(source_id)
    return ordered


def _source_facts(source_id, manifest_text):
    """[(full metric id, fact)] one stored manifest declares. A metric
    without the "fact" key was written before the field existed: its answer
    comes from the legacy table in plugins/loader.py."""
    if not manifest_text:
        return []
    try:
        data = json.loads(manifest_text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out = []
    for metric in data.get("metrics") or []:
        if not isinstance(metric, dict) or not isinstance(metric.get("id"), str):
            continue
        full = f"{source_id}.{metric['id']}"
        if "fact" in metric:
            fact = metric.get("fact")
        else:
            fact = loader.legacy_fact(full)
        if fact is not None:
            out.append((full, fact))
    return out


def fact_candidates(conn, plugins=None):
    """{fact: [full metric id, ...]} in decision order: which stored
    metrics answer each question, asked from the manifests.

    ``plugins`` is the THREAT_PLUGINS specs in order; see
    ``_decision_order``. A snapshot without the plugin tables has no
    candidates. Unknown facts (a hand-made database) are dropped.
    """
    if not store.plugin_tables_present(conn):
        return {}
    manifests = {
        row[0]: row[1]
        for row in conn.execute("SELECT id, manifest FROM sources").fetchall()
    }
    candidates = {}
    for source_id in _decision_order(manifests, plugins):
        for full, fact in _source_facts(source_id, manifests[source_id]):
            if fact in FACTS:
                candidates.setdefault(fact, []).append(full)
    return candidates


def winners(candidates, values):
    """{fact: value}: per fact, the first candidate with a value wins.
    ``values`` maps the full metric id to the stored value of one CVE."""
    stored = {}
    for fact in FACTS:
        for full in candidates.get(fact, ()):
            value = values.get(full)
            if value is not None:
                stored[fact] = value
                break
    return stored


def build_facts(status, stored, kev, cvss):
    """The facts of one CVE, or None for a rejected or unknown one.

    `stored` maps the fact to the winning raw stored value (a fact no
    candidate answered is absent); `kev` is whether the CVE is in the KEV
    catalogue; `cvss` is the Result's cvss (or None).
    """
    if status in _NO_FACTS:
        return None
    cvss = cvss if isinstance(cvss, dict) else None
    vector = cvss.get("vector") if cvss else None
    version = cvss.get("version") if cvss else None
    metrics = parse_vector(vector)
    major = _major(version)

    estimated = []
    raw_automatable = stored.get("automatable")
    raw_impact = stored.get("impact")
    if raw_automatable is None or raw_impact is None:
        est_automatable, est_impact = _estimate(metrics, major)
    if raw_automatable is None:
        automatable = est_automatable
        estimated.append("automatable")
    else:
        automatable = bool(raw_automatable)
    if raw_impact is None:
        impact = est_impact
        estimated.append("impact")
    else:
        impact = raw_impact

    # network and weakness are never estimated
    raw_network = stored.get("network")
    if raw_network is None:
        network = (metrics.get("AV") == "N") if metrics else None
    else:
        network = bool(raw_network)
    raw_weakness = stored.get("weakness")
    weakness = raw_weakness if isinstance(raw_weakness, str) and raw_weakness else None

    # exploit is never estimated and never false: true when a candidate
    # answered it, else null, because nobody can say there is none. It is
    # not part of the decision table and changes no priority, no order.
    exploit = True if stored.get("exploit") else None

    return {
        "kev": bool(kev),
        "automatable": automatable,
        "impact": impact,
        "estimated": estimated,
        "network": network,
        "weakness": weakness,
        "exploit": exploit,
    }


def leads(facts):
    """Whether this CVE leads inside P2 of a lookup answer, per the
    contract: CISA itself calls the attack automatable and the impact
    total, and said both itself, so neither name is in ``estimated``; an
    estimate from the CVSS vector never leads. False for None and for
    anything odd. A CVE that leads moves up inside P2 only, each half as
    before (EPSS high to low, missing EPSS last, then id); it changes no
    priority and no order of any other priority."""
    if not isinstance(facts, dict):
        return False
    estimated = facts.get("estimated")
    if not isinstance(estimated, list):
        return False
    if "automatable" in estimated or "impact" in estimated:
        return False
    return facts.get("automatable") is True and facts.get("impact") == "total"


def facts_map(conn, ids, results, plugins=None):
    """{cve: facts} for these results; one query for all of them, never one
    each. `plugins` is the THREAT_PLUGINS specs in order (see
    fact_candidates)."""
    ids = list(ids)
    candidates = fact_candidates(conn, plugins)
    full_ids = [full for fact in FACTS for full in candidates.get(fact, ())]
    numbers = store.resolve_metric_nums(conn, full_ids)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    num_to_full = {num: full for full, num in numbers.items()}
    out = {}
    for result in results:
        cve_id = result.get("cve")
        values = {
            num_to_full[num]: value
            for num, value in raw.get(cve_id, {}).items()
            if num in num_to_full
        }
        out[cve_id] = build_facts(
            result.get("status"), winners(candidates, values),
            result.get("kev") is not None, result.get("cvss"),
        )
    return out


def lead_map(conn, ids, results, plugins=None):
    """{cve: bool} `leads` for these results, without building the full
    facts: one chunked query for all of them, never one each, reading only
    the two facts the order needs (`_LEAD_FACTS`). A lookup uses it when
    the request did not ask for facts, so the order is the same whether it
    did or not and no answer gains a ``facts`` key. A CVE with no facts at
    all (rejected or unknown) does not lead."""
    ids = list(ids)
    out = {result.get("cve"): False for result in results}
    candidates = fact_candidates(conn, plugins)
    asked = {
        fact: candidates[fact]
        for fact in _LEAD_FACTS
        if fact in candidates
    }
    if not asked:
        return out
    full_ids = [full for fact in _LEAD_FACTS for full in asked[fact]]
    numbers = store.resolve_metric_nums(conn, full_ids)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    num_to_full = {num: full for full, num in numbers.items()}
    for result in results:
        cve_id = result.get("cve")
        if result.get("status") in _NO_FACTS:
            continue  # no facts at all, so it cannot lead
        values = {
            num_to_full[num]: value
            for num, value in raw.get(cve_id, {}).items()
            if num in num_to_full
        }
        stored = winners(asked, values)
        if "automatable" in stored and "impact" in stored:
            # CISA said both, so nothing is estimated; the order reads the
            # rule through `leads`, the same read the full facts get
            out[cve_id] = leads({
                "automatable": bool(stored["automatable"]),
                "impact": stored["impact"],
                "estimated": [],
            })
    return out
