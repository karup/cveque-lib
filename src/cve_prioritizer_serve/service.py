"""Map snapshot rows to contract Results.

All priority rules come from the installed core library (scripts.scoring);
nothing is reimplemented here. Plugin values are read from the snapshot
only; this module never loads or runs plugin code.
"""

import json
import re

from scripts.scoring import is_attacked, prioritize, select_cvss

from . import store

# ID format per the contract: ^CVE-\d{4}-\d{4,19}$ with re.ASCII and fullmatch.
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.ASCII)
INVALID_MAX_LEN = 64

# The built-in sources and their metrics, per the contract. A built-in
# metric id equals its field. Plugin sources come from the snapshot.
BUILTIN_SOURCES = (
    {
        "id": "nvd",
        "name": "NVD",
        "description": "National Vulnerability Database CVE records",
        "url": "https://nvd.nist.gov",
        "licence": "Public domain",
        "metrics": (
            {"id": "cvss.score", "label": "Severity (CVSS)", "type": "number",
             "help": "The CVSS base score, 0 to 10", "scale": "linear"},
            {"id": "published", "label": "Published", "type": "date",
             "help": "When NVD published the record", "scale": None},
        ),
    },
    {
        "id": "epss",
        "name": "EPSS",
        "description": "Exploit Prediction Scoring System",
        "url": "https://epss.empiricalsecurity.com/",
        "licence": "",
        "metrics": (
            {"id": "epss.score", "label": "Likelihood (EPSS)", "type": "percent",
             "help": "The probability of exploitation within 30 days",
             "scale": None},
        ),
    },
    {
        "id": "kev",
        "name": "CISA KEV",
        "description": "CISA Known Exploited Vulnerabilities catalogue",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "licence": "Public domain",
        "metrics": (
            {"id": "kev.added", "label": "Added to KEV", "type": "date",
             "help": "The date CISA added the CVE", "scale": None},
            {"id": "kev.due", "label": "CISA due date", "type": "date",
             "help": "The federal due date to address it", "scale": None},
            {"id": "kev.ransomware", "label": "Used by ransomware",
             "type": "flag",
             "help": "CISA reports known ransomware campaign use",
             "scale": None},
        ),
    },
)
_BUILTIN_CVES_KEY = {"nvd": 0, "epss": 1, "kev": 2}  # into the counts tuple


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
        "published": None if cve_row is None else cve_row.get("published"),
    }


def _extra_value(value, metric_type):
    """A stored plugin value the way the contract shows it. null means
    unknown, never "no"."""
    if value is None:
        return None
    if metric_type == "flag":
        return bool(value)
    return value


def extra_for_metrics(conn, ids, metrics):
    """{cve: {full metric id: value or None}} for requested plugin metrics.

    Lookups are chunked by the store; unknown values are null.
    """
    types = store.source_metric_types(conn)
    numbers = store.resolve_metric_nums(conn, metrics)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    return {
        cve_id: {
            full: _extra_value(
                raw.get(cve_id, {}).get(numbers.get(full)), types.get(full)
            )
            for full in metrics
        }
        for cve_id in ids
    }


def score_ids(conn, ids, *, cvss_threshold, epss_threshold, cvss_version,
              metrics=None):
    """One Result per id, in order. Lookups are chunked by the store.

    metrics names plugin metrics ("<source>.<metric>") to add as "extra";
    None means the answers carry no "extra" at all. Plugin values never
    change a priority.
    """
    ids = list(ids)
    cves = store.lookup_cves(conn, ids)
    epss = store.lookup_epss(conn, ids)
    kev = store.lookup_kev(conn, ids)
    extra = None if not metrics else extra_for_metrics(conn, ids, metrics)
    results = []
    for cve_id in ids:
        result = build_result(
            cve_id,
            cves.get(cve_id),
            epss.get(cve_id),
            kev.get(cve_id),
            cvss_threshold=cvss_threshold,
            epss_threshold=epss_threshold,
            cvss_version=cvss_version,
        )
        if extra is not None:
            result["extra"] = extra[cve_id]
        results.append(result)
    return results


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
    """Result plus description/modified and every plugin metric known for
    this CVE, or None when unknown."""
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
    result["modified"] = cve_row.get("modified")
    types = store.source_metric_types(conn)
    result["extra"] = {
        full: _extra_value(value, types.get(full))
        for full, value in store.lookup_all_extra_values(conn, cve_id).items()
    }
    return result


def _skipped_from_meta(meta, source_id):
    """The skipped counts of one source as GET /sources shows them, or
    None: built-in sources, plugins that read the NVD feeds and a source
    before its first good update have no count."""
    raw = meta.get(f"plugin_{source_id}_skipped")
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    values = data.get("values")
    ids = data.get("ids")
    if not isinstance(values, int) or isinstance(values, bool):
        return None
    if not isinstance(ids, int) or isinstance(ids, bool):
        return None
    return {"values": values, "ids": ids}


def _not_loaded_from_meta(meta):
    """How many configured plugins could not be loaded at the last refresh;
    a snapshot without the key gives 0."""
    try:
        return int(meta.get("plugins_not_loaded"))
    except (TypeError, ValueError):
        return 0


def _plugin_source_entry(row, skipped=None):
    """One plugin source from its stored manifest; the API reads only the
    database, never plugin code."""
    manifest = {}
    if row["manifest"]:
        try:
            loaded = json.loads(row["manifest"])
            if isinstance(loaded, dict):
                manifest = loaded
        except (ValueError, TypeError):
            manifest = {}
    metrics = []
    for metric in manifest.get("metrics") or []:
        if not isinstance(metric, dict) or not metric.get("id"):
            continue
        entry = {
            "id": f"{row['id']}.{metric['id']}",
            "label": metric.get("label") or metric["id"],
            "help": metric.get("help") or "",
            "type": metric.get("type") or "text",
            "scale": metric.get("scale"),
            "field": "extra",
        }
        if metric.get("type") == "category":
            entry["values"] = [
                {"value": pair[0], "label": pair[1]}
                for pair in (metric.get("values") or [])
                if isinstance(pair, (list, tuple)) and len(pair) == 2
            ]
        metrics.append(entry)
    return {
        "id": row["id"],
        "name": manifest.get("name") or row["id"],
        "description": manifest.get("description") or "",
        "url": manifest.get("url"),
        "licence": manifest.get("licence") or "",
        "builtin": False,
        "status": row["status"] or "no_data",
        "updated_at": row["updated_at"],
        "cves": row["cves"] if row["cves"] is not None else 0,
        "error": row["error"],
        "skipped": skipped,
        "metrics": metrics,
    }


def sources_response(conn, *, built_at, counts):
    """The GET /sources body: built-in sources first, then plugins by id."""
    meta = store.get_meta(conn)
    sources = []
    for entry in BUILTIN_SOURCES:
        sources.append({
            "id": entry["id"],
            "name": entry["name"],
            "description": entry["description"],
            "url": entry["url"],
            "licence": entry["licence"],
            "builtin": True,
            "status": "ok",
            "updated_at": built_at,
            "cves": counts[_BUILTIN_CVES_KEY[entry["id"]]],
            "error": None,
            "skipped": None,
            "metrics": [
                {
                    "id": metric["id"],
                    "label": metric["label"],
                    "help": metric["help"],
                    "type": metric["type"],
                    "scale": metric["scale"],
                    "field": metric["id"],
                }
                for metric in entry["metrics"]
            ],
        })
    for row in store.load_sources(conn):
        sources.append(
            _plugin_source_entry(row, _skipped_from_meta(meta, row["id"]))
        )
    return {"sources": sources, "not_loaded": _not_loaded_from_meta(meta)}
