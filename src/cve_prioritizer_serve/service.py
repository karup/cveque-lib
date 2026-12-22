"""Map snapshot rows to contract Results.

All priority rules come from the installed core library (scripts.scoring);
nothing is reimplemented here.
"""

import json
import re

from scripts.scoring import is_attacked, prioritize, select_cvss

from . import store

# ID format per the contract: ^CVE-\d{4}-\d{4,19}$ with re.ASCII and fullmatch.
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.ASCII)
INVALID_MAX_LEN = 64


# The only characters UTF-8 cannot encode are lone surrogates; replace them
# with U+FFFD so the answer stays encodable.
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _utf8_safe(text: str) -> str:
    """Replace characters UTF-8 cannot encode (lone surrogates)."""
    return _SURROGATE_RE.sub("\ufffd", text)


def normalize_ids(values):
    """Trim, uppercase, dedupe (keeping order) and validate submitted IDs.

    Returns (valid_ids, invalid_strings). Invalid strings are cut to
    INVALID_MAX_LEN characters; elements that are not strings are reported
    as "(not text)" without calling str() on them. Both lists keep request
    order.
    """
    valid = []
    invalid = []
    seen_valid = set()
    seen_invalid = set()
    for value in values:
        if not isinstance(value, str):
            # Never call str() on lists or dicts: report them as not text.
            candidate = "(not text)"
            if candidate not in seen_invalid:
                seen_invalid.add(candidate)
                invalid.append(candidate)
            continue
        candidate = value.strip().upper()
        if CVE_ID_RE.fullmatch(candidate):
            if candidate not in seen_valid:
                seen_valid.add(candidate)
                valid.append(candidate)
        else:
            # replace characters UTF-8 cannot encode so the answer stays
            # encodable; the row still comes back under "invalid"
            cut = _utf8_safe(candidate)[:INVALID_MAX_LEN]
            if cut not in seen_invalid:
                seen_invalid.add(cut)
                invalid.append(cut)
    return valid, invalid


def build_result(cve_id, cve_row, epss_row, kev_row, *,
                 cvss_threshold, epss_threshold, cvss_version):
    """Build one contract Result. cve_row may be None (status "not found")."""
    status = "not found"
    metrics_json = None
    vendor = None
    product = None
    if cve_row is not None:
        status = cve_row.get("status") or "ok"
        metrics_json = cve_row.get("metrics")
        vendor = cve_row.get("vendor")
        product = cve_row.get("product")
    if kev_row is not None:
        # KEV's vendorProject/product win over the CPE-derived values;
        # fall back to them when the KEV entry lacks either field.
        vendor = kev_row.get("vendor_project") or vendor
        product = kev_row.get("product") or product

    cvss = None
    if metrics_json:
        try:
            cvss = select_cvss(json.loads(metrics_json), cvss_version)
        except (ValueError, TypeError, AttributeError, KeyError):
            cvss = None

    attacked = bool(cvss) and bool(is_attacked(cvss, cvss_version))
    cvss_score = cvss.get("score") if cvss else None
    epss_score = epss_row[0] if epss_row is not None else None

    priority, reason = prioritize(
        kev_row is not None,
        attacked,
        cvss_score,
        epss_score,
        cvss_threshold=cvss_threshold,
        epss_threshold=epss_threshold,
    )

    return {
        "cve": cve_id,
        "priority": priority,
        "reason": reason,
        "status": status,
        "cvss": None
        if cvss is None
        else {
            "score": cvss.get("score"),
            "version": cvss.get("version"),
            "severity": cvss.get("severity"),
            "vector": cvss.get("vector"),
            "source": cvss.get("source"),
        },
        "epss": None
        if epss_row is None
        else {"score": epss_row[0], "percentile": epss_row[1]},
        "kev": None
        if kev_row is None
        else {
            "added": kev_row["added"],
            "due": kev_row["due"],
            "ransomware": bool(kev_row["ransomware"]),
            "name": kev_row["name"],
        },
        "vendor": vendor,
        "product": product,
    }


def score_ids(conn, ids, *, cvss_threshold, epss_threshold, cvss_version):
    """One Result per id, in order. Lookups are chunked by the store."""
    ids = list(ids)
    cves = store.lookup_cves(conn, ids)
    epss = store.lookup_epss(conn, ids)
    kev = store.lookup_kev(conn, ids)
    return [
        build_result(
            cve_id,
            cves.get(cve_id),
            epss.get(cve_id),
            kev.get(cve_id),
            cvss_threshold=cvss_threshold,
            epss_threshold=epss_threshold,
            cvss_version=cvss_version,
        )
        for cve_id in ids
    ]


def summarize(results):
    summary = {
        "submitted": len(results),
        "P1+": 0,
        "P1": 0,
        "P2": 0,
        "P3": 0,
        "P4": 0,
        "Unscored": 0,
    }
    for result in results:
        summary[result["priority"]] += 1
    return summary


def cve_detail(conn, cve_id, *, cvss_threshold, epss_threshold, cvss_version):
    """Result plus description/published/modified, or None when unknown."""
    cve_row = store.fetch_cve(conn, cve_id)
    if cve_row is None:
        return None
    epss_row = store.lookup_epss(conn, [cve_id]).get(cve_id)
    kev_row = store.lookup_kev(conn, [cve_id]).get(cve_id)
    result = build_result(
        cve_id,
        cve_row,
        epss_row,
        kev_row,
        cvss_threshold=cvss_threshold,
        epss_threshold=epss_threshold,
        cvss_version=cvss_version,
    )
    result["description"] = cve_row.get("description")
    result["published"] = cve_row.get("published")
    result["modified"] = cve_row.get("modified")
    return result
