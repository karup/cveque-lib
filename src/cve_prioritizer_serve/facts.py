"""The facts a CVE gets for the CISA decision table.

The table of GET /environment asks four questions of every CVE: is it in the
KEV catalogue, can the attack be automated, how bad is the impact, and is the
attack on the network (plus the weakness). This module answers them.

Three of the answers come from a stored plugin value (the four names in
`STORED`, one table at the top, so later sources can add rows); `automatable`
and `impact` are worked out from the CVSS vector when CISA has not assessed
the CVE, and that is named in `estimated`. Rejected and unknown CVEs get no
facts at all (None). Nothing here raises for odd input.
"""

from . import store

# The facts that come from a stored plugin value: (fact, full metric id).
# Later sources can add rows here.
STORED = (
    ("automatable", "nvd_extra.automatable"),
    ("impact", "nvd_extra.impact"),
    ("network", "nvd_extra.network"),
    ("weakness", "nvd_extra.weakness"),
)
STORED_IDS = tuple(full for _fact, full in STORED)

# What CISA assumes when there is no vector to work from: not automatable,
# total impact.
DEFAULT_AUTOMATABLE = False
DEFAULT_IMPACT = "total"

# The statuses that get no facts: a rejected CVE is out, an unknown one has
# nothing to answer with.
_NO_FACTS = ("rejected", "not found")


def _parse_vector(vector):
    """The metrics of a CVSS vector as {KEY: value}, both upper case, or None
    when there is no vector to read. The "CVSS:3.1" prefix of versions 3 and
    4 is not a metric."""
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


def build_facts(status, stored, kev, cvss):
    """The facts of one CVE, or None for a rejected or unknown one.

    `stored` maps the full metric id to the raw stored value (empty when the
    snapshot has none); `kev` is whether the CVE is in the KEV catalogue;
    `cvss` is the Result's cvss (or None).
    """
    if status in _NO_FACTS:
        return None
    cvss = cvss if isinstance(cvss, dict) else None
    vector = cvss.get("vector") if cvss else None
    version = cvss.get("version") if cvss else None
    metrics = _parse_vector(vector)
    major = _major(version)

    estimated = []
    raw_automatable = stored.get("nvd_extra.automatable")
    raw_impact = stored.get("nvd_extra.impact")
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
    raw_network = stored.get("nvd_extra.network")
    if raw_network is None:
        network = (metrics.get("AV") == "N") if metrics else None
    else:
        network = bool(raw_network)
    raw_weakness = stored.get("nvd_extra.weakness")
    weakness = raw_weakness if isinstance(raw_weakness, str) and raw_weakness else None

    return {
        "kev": bool(kev),
        "automatable": automatable,
        "impact": impact,
        "estimated": estimated,
        "network": network,
        "weakness": weakness,
    }


def facts_map(conn, ids, results):
    """{cve: facts} for these results; one query for all of them, never one
    each."""
    ids = list(ids)
    numbers = store.resolve_metric_nums(conn, STORED_IDS)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    num_to_full = {num: full for full, num in numbers.items()}
    out = {}
    for result in results:
        cve_id = result.get("cve")
        stored = {}
        for num, value in raw.get(cve_id, {}).items():
            full = num_to_full.get(num)
            if full is not None:
                stored[full] = value
        out[cve_id] = build_facts(
            result.get("status"), stored,
            result.get("kev") is not None, result.get("cvss"),
        )
    return out