"""Map snapshot rows to contract Results.

All priority rules come from the installed core library (scripts.scoring);
nothing is reimplemented here. Plugin values are read from the snapshot
only; this module never loads or runs plugin code.

The lookup answers ("which CVEs affect the products I run") live here too:
they reuse `score_ids` for the Results and `versions.judge` for the verdict
per CVE, so no rule exists in two places.
"""

import json
import re

from .rules import is_attacked, prioritize, select_cvss

from . import facts as facts_module
from . import store, versions

# ID format per the contract: ^CVE-\d{4}-\d{4,19}$ with re.ASCII and fullmatch.
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.ASCII)
INVALID_MAX_LEN = 64

# More different CVEs than this in one lookup answer is refused, never cut.
# Only the CVEs that are affected or may be count: a CVE that does not apply
# to the version is not named by the answer. A normal company (a desktop, a
# server, the kernel, a browser and Office) is about 20,000 and answers in
# about a second, so the bound sits above that, at 30,000.
MAX_LOOKUP_CVES = 30000

# More product rows than this in one request is refused before any of them
# is judged: the work of a request is bounded, whatever it names.
MAX_LOOKUP_ROWS = 2_000_000

# The notice the contract requires with the data, also in the export's
# index.json.
NVD_NOTICE = (
    "This product uses data from the NVD API but is not endorsed or certified "
    "by the NVD."
)

# The priorities from best to worst, for the order of an answer.
PRIORITY_ORDER = ("P1+", "P1", "P2", "P3", "P4", "Unscored")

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


def utf8_safe(text: str) -> str:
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
            cut = utf8_safe(candidate)[:INVALID_MAX_LEN]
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


def extra_all(conn, ids):
    """{cve: {full metric id: value or null}} for these CVEs: every plugin
    value known for them, in one chunked read. The export reads it for
    every CVE of the snapshot; `GET /cves/{id}` reads one CVE's the same
    way through `lookup_all_extra_values`."""
    ids = list(ids)
    if not ids:
        return {}
    types = store.source_metric_types(conn)
    numbers = store.resolve_metric_nums(conn, types)
    if not numbers:
        return {cve_id: {} for cve_id in ids}
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    out = {}
    for cve_id in ids:
        values = raw.get(cve_id, {})
        out[cve_id] = {
            full: _extra_value(values.get(num), types.get(full))
            for full, num in numbers.items()
            if num in values
        }
    return out


def score_ids(conn, ids, *, cvss_threshold, epss_threshold, cvss_version,
              metrics=None, facts=False, plugins=None):
    """One Result per id, in order. Lookups are chunked by the store.

    metrics names plugin metrics ("<source>.<metric>") to add as "extra";
    None means the answers carry no "extra" at all. Plugin values never
    change a priority. facts adds the CISA table facts to each Result, from
    one query for all of them; `plugins` is the THREAT_PLUGINS specs in
    order (the facts' decision order).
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
    if facts:
        fmap = facts_module.facts_map(conn, ids, results, plugins)
        for result in results:
            result["facts"] = fmap[result["cve"]]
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


# ------------------------------------------------------------- product lookup


class TooManyResults(Exception):
    """One answer would name more CVEs than the contract allows.

    `.total` is how many CVEs the answer would name and `.systems` is the
    (ref, count) of every system it would name, worst first, so the error
    can name the systems with the most CVEs and the page can say which one
    to remove. The refs are the user's own labels for their own systems,
    given back to the same user.
    """

    def __init__(self, total, systems):
        super().__init__(f"{total} CVEs")
        self.total = total
        self.systems = systems


class TooManyRows(Exception):
    """One request would judge more product rows than is reasonable."""


def _result_key(result):
    """P1+ first, then the highest EPSS, then the id."""
    epss = result.get("epss")
    score = epss.get("score") if isinstance(epss, dict) else None
    try:
        priority = PRIORITY_ORDER.index(result.get("priority"))
    except ValueError:
        priority = len(PRIORITY_ORDER)
    return (
        priority,
        score is None,
        -(score if isinstance(score, (int, float)) else 0.0),
        result.get("cve") or "",
    )


def _without_products(conn):
    """CVEs a lookup cannot find: no product data, not rejected."""
    meta = store.get_meta(conn)
    try:
        return int(meta.get("without_products"))
    except (TypeError, ValueError):
        # a snapshot built before the count was stored
        return store.count_without_products(conn)


def _judge_system(conn, nums, version):
    """cve -> its best Judgement for one set of products and one version.

    The rows are read as a stream and merged CVE by CVE, so a product with
    many rows costs one answer per CVE and one row of memory, never a list
    of the rows.
    """
    best = {}
    for row in store.iter_affects(conn, nums):
        judgement = versions.judge(row, version)
        cve_id = row["cve"]
        current = best.get(cve_id)
        best[cve_id] = (
            judgement if current is None else versions.better(current, judgement)
        )
    return best


def _bound_counters(affected):
    """The count of each fixed_in and of each last_affected of the
    affected entries. An entry carries at most one kind in the data, but
    both are counted, so nothing assumes it."""
    fixed = {}
    last = {}
    for entry in affected:
        bound = entry.get("fixed_in")
        if bound:
            fixed[bound] = fixed.get(bound, 0) + 1
        bound = entry.get("last_affected")
        if bound:
            last[bound] = last.get(bound, 0) + 1
    return fixed, last


def _repairs_of(fixed, last, version, later_than):
    """How many affected entries `version` repairs.

    An entry is repaired when its fixed_in is at or below the version (an
    excluding end fits at equality), or its last_affected is below it, or
    equal and `later_than` is true. A bound that cannot be compared with
    the version counts neither way.
    """
    repairs = 0
    for bound, count in fixed.items():
        found = versions._compare(bound, version)
        if found is not None and found <= 0:
            repairs += count
    for bound, count in last.items():
        found = versions._compare(bound, version)
        if found is None:
            continue
        if found < 0 or (found == 0 and later_than):
            repairs += count
    return repairs


def _pick_answer(candidates, fixed, last, of):
    """The candidate that repairs the most affected CVEs; with equal
    repairs the lowest version, and at the same version fixed_in
    (later_than false) before last_affected. `candidates` is a list of
    (version, later_than); None when there is no candidate."""
    best = None  # (repairs, version, later_than)
    for version, later_than in candidates:
        repairs = _repairs_of(fixed, last, version, later_than)
        if best is None:
            best = (repairs, version, later_than)
            continue
        best_rep, best_ver, best_later = best
        if repairs > best_rep:
            best = (repairs, version, later_than)
        elif repairs == best_rep:
            found = versions._compare(version, best_ver)
            if found is not None and found < 0:
                best = (repairs, version, later_than)
            elif found == 0 and not later_than and best_later:
                best = (repairs, version, later_than)
    if best is None:
        return None
    repairs, version, later_than = best
    return {
        "version": version,
        "later_than": later_than,
        "repairs": repairs,
        "of": of,
    }


def _update_answers(affected, version):
    """The "update" and the "near" of one system, each
    {"version", "later_than", "repairs", "of"} or None.

    The update is the bound that repairs the most affected CVEs. The near
    is the same, but only bounds in the version line of `version`, the
    system's own line, so a person on 8.0 is told about the 8.0 line and
    not about a jump to 8.4; the line is three numbers for a four number
    build (a Windows 10.0.26100.x), two otherwise, one for a lone major.
    The near is None without a version, without a bound in the line, when
    it would repair nothing, or when it is the same version as the update.

    Both say "repairs these", never "is safe": a newer version can have
    CVEs of its own. A row with neither bound is not repaired and counts
    in `of` only. Comparisons go through the cache, so the same two texts
    are not compared twice.
    """
    of = len(affected)
    fixed, last = _bound_counters(affected)
    if not fixed and not last:
        return None, None
    candidates = [(bound, False) for bound in fixed]
    candidates += [(bound, True) for bound in last]
    update = _pick_answer(candidates, fixed, last, of)
    if version is None:
        return update, None
    in_line = [
        pair for pair in candidates
        if versions.same_version_line(pair[0], version)
    ]
    near = _pick_answer(in_line, fixed, last, of)
    if near is None or near["repairs"] == 0:
        return update, None
    if update is not None and versions._compare(
        near["version"], update["version"]
    ) == 0:
        return update, None
    return update, near


def lookup(conn, systems, *, cvss_threshold, epss_threshold, cvss_version,
           metrics=None, facts=False, plugins=None):
    """The whole POST /lookup answer; `systems` is validated already.

    Each system is a dict with ref, products and a version (None when the
    user gave none). A system names a CVE when it is affected or may be for
    it; only those CVEs get a Result, built by `score_ids` exactly as
    POST /score builds it, so nothing is scored that is not returned.
    Rejected CVEs are left out everywhere; a CVE the data cannot decide is
    a maybe, never dropped. facts adds the CISA table facts to each Result;
    `plugins` is the THREAT_PLUGINS specs in order (the facts' decision
    order).
    """
    wanted = []
    seen = set()
    for system in systems:
        for product_id in system["products"]:
            if product_id not in seen:
                seen.add(product_id)
                wanted.append(product_id)
    numbers = store.lookup_product_numbers(conn, wanted)
    row_counts = store.product_row_counts(conn, numbers.values())

    # Every system reduced to the product numbers it knows and its version.
    # The same products with the same version are judged once, whatever
    # many systems name them.
    keys = []
    for system in systems:
        nums = []
        for product_id in system["products"]:
            number = numbers.get(product_id)
            if number is not None:
                nums.append(number)
        keys.append((tuple(sorted(nums)), system["version"]))

    # The work of the whole request is bounded before a row is judged:
    # the rows of every distinct plan, counted from the number of rows
    # kept per product.
    rows_total = 0
    counted = set()
    for key in keys:
        if key in counted:
            continue
        counted.add(key)
        rows_total += sum(row_counts.get(number, 0) for number in key[0])
    if rows_total > MAX_LOOKUP_ROWS:
        raise TooManyRows(f"{rows_total} rows")

    judged = {}
    per_system = []
    named = set()
    for key in keys:
        best = judged.get(key)
        if best is None:
            best = _judge_system(conn, key[0], key[1])
            judged[key] = best
        per_system.append(best)
        for cve_id, judgement in best.items():
            if judgement.verdict != versions.NO:
                named.add(cve_id)

    # Rejected CVEs are left out everywhere, so they are out of the results
    # and out of the counts before any of them is built. Every judged CVE
    # needs its status, because not_affected counts the ones that do not
    # apply and must not count a rejected one.
    every = set()
    for best in per_system:
        every.update(best)
    statuses = store.lookup_statuses(conn, every)
    named = {
        cve_id for cve_id in named if statuses.get(cve_id) != "rejected"
    }
    # the limit counts exactly what an answer would name: affected and
    # maybe, with the rejected ones already out
    if len(named) > MAX_LOOKUP_CVES:
        # name the systems with the most CVEs, so the page can say which
        # one to remove; the refs are the user's own labels for their own
        # systems, given back to the same user
        counts = []
        for system, best in zip(systems, per_system):
            n = sum(
                1 for cve_id, judgement in best.items()
                if judgement.verdict != versions.NO
                and statuses.get(cve_id) != "rejected"
            )
            counts.append((system["ref"], n))
        counts.sort(key=lambda pair: (-pair[1], pair[0]))
        raise TooManyResults(len(named), counts)

    results = score_ids(
        conn, sorted(named),
        cvss_threshold=cvss_threshold,
        epss_threshold=epss_threshold,
        cvss_version=cvss_version,
        metrics=metrics,
        facts=facts,
        plugins=plugins,
    )
    results.sort(key=_result_key)
    by_cve = {result["cve"]: result for result in results}

    answers = []
    for system, best in zip(systems, per_system):
        affected = []
        maybe = []
        not_affected = 0
        for cve_id, judgement in best.items():
            if statuses.get(cve_id) == "rejected":
                continue  # rejected, so left out everywhere
            if judgement.verdict == versions.AFFECTED:
                affected.append({
                    "cve": cve_id,
                    "fixed_in": judgement.fixed_in,
                    "last_affected": judgement.last_affected,
                })
            elif judgement.verdict == versions.MAYBE:
                maybe.append(
                    {"cve": cve_id, "why": judgement.why,
                     "fixed_in": judgement.fixed_in}
                )
            else:
                not_affected += 1
        affected.sort(key=lambda entry: _result_key(by_cve[entry["cve"]]))
        maybe.sort(key=lambda entry: _result_key(by_cve[entry["cve"]]))
        update, near = _update_answers(affected, system["version"])
        answers.append(
            {
                "ref": system["ref"],
                "unknown_products": [
                    product_id
                    for product_id in system["products"]
                    if product_id not in numbers
                ],
                "not_affected": not_affected,
                "update": update,
                "near": near,
                "affected": affected,
                "maybe": maybe,
            }
        )

    snapshot = store.get_meta(conn)
    return {
        "meta": {
            "built_at": snapshot.get("built_at"),
            "epss_date": snapshot.get("epss_date") or None,
            "cvss_threshold": cvss_threshold,
            "epss_threshold": epss_threshold,
            "cvss_version": cvss_version,
            "without_products": _without_products(conn),
        },
        "systems": answers,
        "results": results,
    }


def cve_detail(conn, cve_id, *, cvss_threshold, epss_threshold, cvss_version,
               plugins=None):
    """Result plus description/modified and every plugin metric known for
    this CVE, or None when unknown. `plugins` is the THREAT_PLUGINS specs
    in order (the facts' decision order)."""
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
    all_extra = store.lookup_all_extra_values(conn, cve_id)
    types = store.source_metric_types(conn)
    result["extra"] = {
        full: _extra_value(value, types.get(full))
        for full, value in all_extra.items()
    }
    # the facts are always here, from the same stored values as extra
    candidates = facts_module.fact_candidates(conn, plugins)
    result["facts"] = facts_module.build_facts(
        result["status"],
        facts_module.winners(candidates, all_extra),
        result["kev"] is not None, result["cvss"],
    )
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
    records = []
    for record in manifest.get("records") or []:
        if isinstance(record, dict) and record.get("id"):
            records.append({
                "id": record["id"],
                "label": record.get("label") or record["id"],
            })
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
        "records": records,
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
