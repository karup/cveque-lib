"""Map snapshot rows to contract Results.

All priority rules come from the installed core library (scripts.scoring);
nothing is reimplemented here. Plugin values are read from the snapshot
only; this module never loads or runs plugin code.

The lookup answers ("which CVEs affect the products I run") live here too:
they reuse `score_ids` for the Results and `versions.judge` for the verdict
per CVE, so no rule exists in two places.
"""

import functools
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


def selected_cvss(metrics_json, version):
    """The CVSS of one CVE at `version`, from its stored metrics column, or
    None: the one rule every reader of that column follows (a scored
    Result, the overview, the export and its cases). Absent or unreadable
    metrics give None."""
    if not metrics_json:
        return None
    try:
        return select_cvss(json.loads(metrics_json), version)
    except (ValueError, TypeError, AttributeError, KeyError):
        return None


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

    cvss = selected_cvss(metrics_json, cvss_version)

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


def without_products(conn):
    """CVEs a lookup cannot find: no product data, not rejected."""
    meta = store.get_meta(conn)
    try:
        return int(meta.get("without_products"))
    except (TypeError, ValueError):
        # a snapshot built before the count was stored
        return store.count_without_products(conn)


def _exact_versions(rows):
    """The set of exact versions a CVE's rows name: the `version` text of
    every row that carries no range (no start and no end), which is what
    `versions._named_more_precisely` reads the more-precise exception from."""
    out = set()
    for row in rows:
        if versions._text(row.get("start")) is not None:
            continue
        if versions._text(row.get("end")) is not None:
            continue
        field = versions._text(row.get("version"))
        if field is not None:
            out.add(field)
    return out


def _judge_system(conn, nums, version, forms_by_number=None):
    """cve -> its best Judgement for one set of products and one version.

    The rows are read as a stream and merged CVE by CVE, so a product with
    many rows costs one answer per CVE and one row of memory, never a list
    of the rows.

    `forms_by_number` is {product number: the product's `versions` field}
    for the products that declare a version form. A version that fits none
    of a product's forms puts every one of that product's rows at a maybe
    (reason version), never a "no"; `versions.version_form_fits` is the one
    shared rule, no product is named here. A version a form completes (an
    `add` text put in front of it) is judged as the completed text, row by
    row under the form of its own product, so "22631.3000" is judged as
    "10.0.22631.3000" where the form completes it that way; `lookup` reports
    the completed text as the system's `version_used`. The exact versions
    each CVE names are collected in a first light pass so `versions.judge`
    can apply its more-precise-exact exception (`precise_exact`) on the
    second.
    """
    forms_by_number = forms_by_number or {}
    # whether the version fits each product's declared form, and the text
    # it is judged as under that form, decided once per product and not
    # once per row
    fits_by_num = {}
    used_by_num = {}
    for num, field in forms_by_number.items():
        fits, used = versions.version_form_fits(
            version, field.get("starts"), field.get("add")
        )
        fits_by_num[num] = fits
        used_by_num[num] = used
    # a first light pass gathers the exact versions each CVE names, so the
    # more-precise-exact exception can be applied on the second
    exact_by_cve = {}
    for row in store.iter_affects(conn, nums):
        if (
            versions._text(row.get("start")) is None
            and versions._text(row.get("end")) is None
        ):
            field = versions._text(row.get("version"))
            if field is not None:
                bucket = exact_by_cve.get(row["cve"])
                if bucket is None:
                    exact_by_cve[row["cve"]] = {field}
                else:
                    bucket.add(field)
    best = {}
    for row in store.iter_affects(conn, nums):
        cve_id = row["cve"]
        if fits_by_num.get(row["product"]) is False:
            # the version is in a form this product does not use: a maybe,
            # never a "no"
            judgement = versions.Judgement(
                versions.MAYBE, versions.WHY_VERSION, None, None
            )
        else:
            judgement = versions.judge(
                row, used_by_num.get(row["product"], version),
                exact_by_cve.get(cve_id),
            )
        current = best.get(cve_id)
        best[cve_id] = (
            judgement if current is None else versions.better(current, judgement)
        )
    return best


def _version_order(a, b):
    """-1, 0 or 1 ordering two candidate versions semantically, so the
    sorted candidate list and the binary searches that read it agree. Two
    versions that cannot be compared fall back to a plain text order, so the
    sort stays a total order and never raises."""
    found = versions._compare(a, b)
    if found is not None:
        return found
    return (a > b) - (a < b)


_VERSION_SORT = functools.cmp_to_key(_version_order)


def _repair_candidates(rows_by_cve, version):
    """The candidate versions of one system, from the ends of the rows of
    its affected CVEs that lie above the system's version. An exclusive end
    is a candidate at that version (later_than False); an inclusive end is a
    candidate just past it (later_than True). Both lists are sorted and
    deduplicated; a None version admits every end."""
    exclusive = set()
    inclusive = set()
    for rows in rows_by_cve.values():
        for row in rows:
            end = versions._text(row.get("end"))
            if end is None:
                continue
            if version is not None:
                if versions._compare(end, version) != 1:
                    continue
                # a candidate in another numbering than the system's version
                # is no candidate: a build number (10509) is not an update to
                # a version (11.3); without a version nothing is skipped
                if versions.other_numbering(end, version):
                    continue
            if row.get("end_incl"):
                inclusive.add(end)
            else:
                exclusive.add(end)
    return sorted(exclusive, key=_VERSION_SORT), sorted(
        inclusive, key=_VERSION_SORT
    )


def _exact_not_no_spans(cand, field, cache, precise=False):
    """The candidate index ranges where an exact-version row (no range, the
    version in the `version` field) is not "no".

    The row is "no" at a candidate only when the candidate is comparable
    with the field and is neither equal to it, a whole-number beginning or
    beginning of it, nor in another numbering with it; everywhere else -
    equal, a beginning, a beginning of, in another numbering, or not
    comparable - the data cannot put the version outside, so the row is not
    "no" (that is what `judge` answers). `precise` True is the exception of
    `judge`: the CVE also names a more precise version in this line, so a mere
    beginning is outside, a "no". The runs are cached per field, because one
    product names the same exact version over and over and the candidate list
    is fixed for one difference array."""
    spans = cache.get((field, precise))
    if spans is not None:
        return spans
    runs = []
    lo = None
    hi = None
    for i, cv in enumerate(cand):
        found = versions._compare(cv, field)
        not_no = (
            found is None
            or found == 0
            or versions.other_numbering(cv, field)
            or (not precise and (
                versions.begins_whole(cv, field)
                or versions.begins_whole(field, cv)
            ))
        )
        if not_no:
            if lo is None:
                lo = hi = i
            else:
                hi = i
        elif lo is not None:
            runs.append((lo, hi))
            lo = hi = None
    if lo is not None:
        runs.append((lo, hi))
    cache[(field, precise)] = runs
    return runs


def _not_no_spans(row, cand, later_than, exact_cache, exacts=None):
    """The candidate index ranges where this row is not "no", as a list of
    (lo, hi), empty when it is "no" at every candidate. `later_than` False
    judges the candidate version itself; True judges a version just past it,
    so an inclusive end at the candidate no longer holds the version."""
    n = len(cand)
    if n == 0:
        return []
    has_range = (
        versions._text(row.get("start")) is not None
        or versions._text(row.get("end")) is not None
    )
    if not has_range:
        field = row.get("version")
        field = field.strip() if isinstance(field, str) else ""
        if field in versions._ANY_VERSIONS or field == versions._NO_VERSION:
            return [(0, n - 1)]  # every version, or no version information
        if later_than:
            # one exact version is never landed on by "just past" a candidate
            return []
        spans = _exact_not_no_spans(cand, field, exact_cache)
        strict = _exact_not_no_spans(cand, field, exact_cache, True)
        if spans != strict and versions._named_more_precisely(field, exacts):
            return strict  # the exception `judge` makes for this CVE
        return spans
    # a range: where the version sits inside the range is where the row is
    # not "no", found by two binary searches on the sorted candidates, never
    # by judging every candidate (that was far too slow). A version just
    # past a candidate (later_than) is blocked only while the range reaches
    # beyond it, so the end is read exclusively there.
    start = versions._text(row.get("start"))
    end = versions._text(row.get("end"))
    lo = 0
    if start is not None:
        lo = _lower_bound(cand, start, bool(row.get("start_incl")))
    hi = n - 1
    if end is not None:
        if later_than:
            hi = _lower_bound(cand, end, True) - 1
        else:
            hi = _lower_bound(cand, end, not bool(row.get("end_incl"))) - 1
    if lo > hi:
        return []
    return [(lo, hi)]


def _lower_bound(cand, value, inclusive):
    """The first candidate index at or above `value` (inclusive) or above it
    (exclusive), or len(cand) when every candidate is below. An incomparable
    candidate counts as below, so the search stays total."""
    lo, hi = 0, len(cand)
    while lo < hi:
        mid = (lo + hi) // 2
        found = versions._compare(cand[mid], value)
        at_or_above = found is not None and (found >= 0 if inclusive
                                             else found > 0)
        if at_or_above:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _merge_ranges(ranges):
    """A list of (lo, hi) index ranges, merged where they overlap or touch,
    sorted by lo."""
    if not ranges:
        return []
    ranges = sorted(ranges)
    out = [list(ranges[0])]
    for lo, hi in ranges[1:]:
        if lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return [tuple(pair) for pair in out]


def _group_repairs(rows_by_cve, cand, later_than, of):
    """repairs[j] for the candidates `cand` (all at the same `later_than`):
    how many of the `of` affected CVEs are "no" at candidate j. Every row
    covers a contiguous stretch of the candidates in which it is not "no";
    the stretches of one CVE are joined and added up with a difference
    array, so the whole group costs one pass over the rows, never one judge
    per CVE per candidate."""
    n = len(cand)
    repairs = [0] * n
    if n == 0 or of == 0:
        return repairs
    diff = [0] * (n + 1)
    exact_cache = {}
    for rows in rows_by_cve.values():
        ranges = []
        exacts = _exact_versions(rows)
        for row in rows:
            ranges.extend(
                _not_no_spans(row, cand, later_than, exact_cache, exacts)
            )
        for lo, hi in _merge_ranges(ranges):
            diff[lo] += 1
            diff[hi + 1] -= 1
    blocked = 0
    for j in range(n):
        blocked += diff[j]
        repairs[j] = of - blocked
    return repairs


def _rejudge(rows_by_cve, cand_version, later_than):
    """(repairs, maybe, repaired_ids) of the affected CVEs at the chosen
    candidate, judged row by row. `later_than` True judges a version just
    past the candidate, so an inclusive end at it does not hold the version
    and an excluding start at it does.
    This is the exact count the difference array only estimates, so the
    answer never rests on the estimate. The exact versions each CVE names go
    to `versions.judge` as `precise_exact`, so the more-precise-exact
    exception answers here exactly as it does in the lookup."""
    repairs = 0
    maybe = 0
    repaired_ids = set()
    for cve, rows in rows_by_cve.items():
        precise = _exact_versions(rows)
        best = None
        for row in rows:
            judged = versions.judge(
                row, cand_version, precise, past=later_than
            )
            best = judged if best is None else versions.better(best, judged)
        verdict = versions.NO if best is None else best.verdict
        if verdict == versions.NO:
            repairs += 1
            repaired_ids.add(cve)
        elif verdict == versions.MAYBE:
            maybe += 1
    return repairs, maybe, repaired_ids


def _answer_from(version, later_than, repairs, maybe, of):
    return {
        "version": version,
        "later_than": later_than,
        "repairs": repairs,
        "maybe": maybe,
        "of": of,
    }


def _advice_for_answer(advice):
    """The update or near answer as the answer shows it: a copy with its
    version cleaned of the CPE writing (`versions.answer_version`), so the
    stored rows and the repair counts are not touched. None stays None."""
    if advice is None:
        return None
    cleaned = dict(advice)
    cleaned["version"] = versions.answer_version(advice.get("version"))
    return cleaned


def _better_candidate(rep, may, version, later_than, best):
    """True when (rep, may, version, later_than) beats the best already found
    `(rep_b, may_b, ver_b, lt_b)`: the most repairs, then the fewest maybes,
    then the lowest version; of one version, the candidate at it beats the
    one just past it."""
    rep_b, may_b, ver_b, lt_b = best
    if rep != rep_b:
        return rep > rep_b
    if may != may_b:
        return may < may_b
    found = versions._compare(version, ver_b)
    if found is not None and found != 0:
        return found < 0
    if found == 0:
        return (not later_than) and bool(lt_b)
    return False  # cannot be compared: keep the one already found


def _pick_best(cand_info, rows_by_cve, of, line_version):
    """The best candidate: the most repairs, with equal repairs the fewest
    maybes, then the lowest version. `cand_info` is [(version, later_than,
    repairs_estimate)]; `line_version` restricts to the candidates in the
    system's version line (None for all). None when nothing is repaired.

    The difference-array estimate reads a row as repaired wherever the
    version cannot be compared with its bounds, so it is an upper bound on
    the true repairs and never a lower one. The candidates are therefore
    judged again, row by row, in order of the estimate, from the highest:
    once the estimate falls below the best true count found so far, no later
    candidate can beat it and the search stops. The answer carries the
    re-judged counts, so they are exact whatever the estimate said."""
    if not cand_info or of == 0:
        return None
    counted = []
    for version, later_than, rep in cand_info:
        if line_version is not None and not versions.same_version_line(
            version, line_version
        ):
            continue
        counted.append((version, later_than, rep))
    if not counted:
        return None
    counted.sort(key=lambda item: -item[2])
    best = None  # (repairs, maybe, version, later_than)
    floor = 0  # best true repairs found; an estimate below this cannot win
    for version, later_than, est in counted:
        if est < floor:
            break
        rep, may, _ids = _rejudge(rows_by_cve, version, later_than)
        if rep == 0:
            continue
        if best is None or _better_candidate(rep, may, version, later_than,
                                              best):
            best = (rep, may, version, later_than)
        if rep > floor:
            floor = rep
    if best is None:
        return None
    rep, may, version, later_than = best
    return _answer_from(version, later_than, rep, may, of)


def _repair_analysis(conn, nums, affected_ids, version):
    """The "update" and the "near" of one system, and which affected CVE
    each repairs.

    A CVE is repaired by a version when judging that version against every
    row of the CVE for these products gives "no"; a "maybe" there is not a
    repair and is counted in its own field. The candidates are the ends of
    the affected CVEs' rows above the system's version. The update is the
    candidate that repairs the most; the near, the same but only in the
    system's version line. Returns (update, near, repaired_by), repaired_by
    mapping each affected CVE to {"update": bool, "near": bool}.
    """
    of = len(affected_ids)
    if of == 0:
        return None, None, {}
    rows_by_cve = store.affects_by_cve(conn, nums, affected_ids)
    return _repair_from_rows(rows_by_cve, of, version)


def _repair_from_rows(rows_by_cve, of, version):
    """The update, the near and the repaired_by of one system from the rows
    of its affected CVEs, already grouped by CVE. `_repair_analysis` reads
    the rows from the snapshot; the export's test cases hand them over."""
    repaired_by = {cve: {"update": False, "near": False}
                   for cve in rows_by_cve}
    if of == 0 or not rows_by_cve:
        return None, None, repaired_by
    exclusive, inclusive = _repair_candidates(rows_by_cve, version)
    if not exclusive and not inclusive:
        return None, None, repaired_by

    exp_repairs = _group_repairs(rows_by_cve, exclusive, False, of)
    inc_repairs = _group_repairs(rows_by_cve, inclusive, True, of)
    cand_info = [(v, False, r) for v, r in zip(exclusive, exp_repairs)]
    cand_info += [(v, True, r) for v, r in zip(inclusive, inc_repairs)]

    update = _pick_best(cand_info, rows_by_cve, of, None)
    near = None if version is None else _pick_best(
        cand_info, rows_by_cve, of, version
    )
    if (
        near is not None
        and update is not None
        and versions._compare(near["version"], update["version"]) == 0
        and near["later_than"] == update["later_than"]
    ):
        near = None

    if update is not None:
        _rep, _may, ids = _rejudge(rows_by_cve, update["version"],
                                   update["later_than"])
        for cve in ids:
            repaired_by[cve]["update"] = True
    if near is not None:
        _rep, _may, ids = _rejudge(rows_by_cve, near["version"],
                                   near["later_than"])
        for cve in ids:
            repaired_by[cve]["near"] = True
    return update, near, repaired_by


def lookup(conn, systems, *, cvss_threshold, epss_threshold, cvss_version,
           metrics=None, facts=False, plugins=None, version_forms=None):
    """The whole POST /lookup answer; `systems` is validated already.

    Each system is a dict with ref, products and a version (None when the
    user gave none). A system names a CVE when it is affected or may be for
    it; only those CVEs get a Result, built by `score_ids` exactly as
    POST /score builds it, so nothing is scored that is not returned.
    Rejected CVEs are left out everywhere; a CVE the data cannot decide is
    a maybe, never dropped. facts adds the CISA table facts to each Result;
    `plugins` is the THREAT_PLUGINS specs in order (the facts' decision
    order). `version_forms` is {product id: the product's `versions` field}
    for the products that declare a version form; a version that fits none
    of a named product's forms makes that product's CVEs a maybe, never a
    "no", and the system reports `version_form` "unknown". A version a
    form completes (an `add` text put in front of it) is judged, and the
    update advised, as the completed text, which the system reports as
    `version_used` (null when it is the same as given)."""
    wanted = []
    seen = set()
    for system in systems:
        for product_id in system["products"]:
            if product_id not in seen:
                seen.add(product_id)
                wanted.append(product_id)
    numbers = store.lookup_product_numbers(conn, wanted)
    row_counts = store.product_row_counts(conn, numbers.values())

    # The version forms of the products this request names, by product
    # number, so `_judge_system` can tell a version in a form the data does
    # not use (a maybe, never a "no") from one it can judge.
    version_forms = version_forms or {}
    forms_by_number = {}
    for product_id, number in numbers.items():
        field = version_forms.get(product_id)
        if isinstance(field, dict) and field:
            forms_by_number[number] = field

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
            best = _judge_system(conn, key[0], key[1], forms_by_number)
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
    repair_cache = {}
    for system, best in zip(systems, per_system):
        sys_nums = []
        for product_id in system["products"]:
            number = numbers.get(product_id)
            if number is not None:
                sys_nums.append(number)
        affected = []
        maybe = []
        not_affected = 0
        affected_ids = []
        for cve_id, judgement in best.items():
            if statuses.get(cve_id) == "rejected":
                continue  # rejected, so left out everywhere
            if judgement.verdict == versions.AFFECTED:
                # only one bound is set, the fix when the data names one,
                # else the last affected version; never both, so nothing
                # counts an entry in both a fix and a last reach
                if judgement.fixed_in:
                    fixed_in, last_affected = judgement.fixed_in, None
                else:
                    fixed_in, last_affected = None, judgement.last_affected
                affected.append({
                    "cve": cve_id,
                    "fixed_in": versions.answer_version(fixed_in),
                    "last_affected": versions.answer_version(last_affected),
                })
                affected_ids.append(cve_id)
            elif judgement.verdict == versions.MAYBE:
                maybe.append(
                    {"cve": cve_id, "why": judgement.why,
                     "fixed_in": versions.answer_version(judgement.fixed_in)}
                )
            else:
                not_affected += 1
        affected.sort(key=lambda entry: _result_key(by_cve[entry["cve"]]))
        maybe.sort(key=lambda entry: _result_key(by_cve[entry["cve"]]))
        # the version form of this system: a named product that declares a
        # version form the system's version fits none of makes the answer
        # "unknown", with that product's example and where to look; a
        # product whose form completes the version (an `add` text put in
        # front of it) makes the completed text the version judged, and the
        # system's `version_used` when every completing product completes
        # it to the same text
        version_form = "ok"
        version_example = None
        version_where = None
        completions = set()
        for product_id in system["products"]:
            if product_id not in numbers:
                continue
            field = version_forms.get(product_id)
            if not isinstance(field, dict) or not field:
                continue
            fits, used = versions.version_form_fits(
                system["version"], field.get("starts"), field.get("add")
            )
            if not fits:
                # the first product that declares a form the version does
                # not fit names the answer; its example and where are shown
                if version_form == "ok":
                    version_form = "unknown"
                    version_example = field.get("example")
                    version_where = field.get("where")
            elif system["version"] is not None and used != system["version"]:
                # a product's form completes the version (an `add` text put
                # in front of it); the completed text is what is judged
                completions.add(used)
        version_used = (
            next(iter(completions)) if len(completions) == 1 else None
        )
        judge_version = (
            version_used if version_used is not None else system["version"]
        )
        # the same products and version are repaired the same way, whatever
        # many systems name them; the update and the near are judged at the
        # version the forms complete to, so the advice is never older than
        # the version the answer judges
        cache_key = (tuple(sorted(sys_nums)), system["version"],
                     frozenset(affected_ids))
        if cache_key in repair_cache:
            update, near, repaired_by = repair_cache[cache_key]
        else:
            update, near, repaired_by = _repair_analysis(
                conn, sys_nums, affected_ids, judge_version
            )
            repair_cache[cache_key] = (update, near, repaired_by)
        for entry in affected:
            entry["repaired_by"] = dict(
                repaired_by.get(
                    entry["cve"], {"update": False, "near": False}
                )
            )
        answers.append(
            {
                "ref": system["ref"],
                "unknown_products": [
                    product_id
                    for product_id in system["products"]
                    if product_id not in numbers
                ],
                "not_affected": not_affected,
                "version_form": version_form,
                "version_example": versions.answer_version(version_example),
                "version_where": version_where,
                "version_used": version_used,
                "update": _advice_for_answer(update),
                "near": _advice_for_answer(near),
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
            "without_products": without_products(conn),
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


def _counts_from_meta(meta, key):
    """The {"values", "ids"} counts stored under one meta key, or None
    when the key is missing, cannot be read or holds no whole numbers."""
    raw = meta.get(key)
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


def _skipped_from_meta(meta, source_id):
    """The skipped counts of one source as GET /sources shows them, or
    None: built-in sources, plugins that read the NVD feeds and a source
    before its first good update have no count."""
    return _counts_from_meta(meta, f"plugin_{source_id}_skipped")


def _builtin_skipped_from_meta(meta, source_id):
    """The skipped counts of one built-in source as GET /sources shows
    them, or None: the refresh stores what its import left out under
    "<source>_skipped" (task 36); a source without the key, a key that
    cannot be read and a count with nothing left out have none."""
    counts = _counts_from_meta(meta, f"{source_id}_skipped")
    if counts is not None and not counts["values"] and not counts["ids"]:
        return None  # nothing was left out: null, as before
    return counts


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


def sources_response(conn, *, built_at, counts, public_only=False):
    """The GET /sources body: built-in sources first, then plugins by id.
    `public_only` (the export, task 34) takes only the sources whose
    manifest is public; the API shows every source, the operator's own
    included."""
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
            "skipped": _builtin_skipped_from_meta(meta, entry["id"]),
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
        if public_only and not store.manifest_is_public(row["manifest"]):
            continue
        sources.append(
            _plugin_source_entry(row, _skipped_from_meta(meta, row["id"]))
        )
    return {"sources": sources, "not_loaded": _not_loaded_from_meta(meta)}
