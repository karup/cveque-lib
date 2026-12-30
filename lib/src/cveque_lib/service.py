"""Map snapshot rows to contract Results.

All priority rules come from the `rules` module of this library;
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


def _result_key(result, leads_by_cve=None):
    """P1+ first, then the highest EPSS, then the id. Inside P2 the CVEs
    that lead (`facts_module.leads`) come first, each half as before.
    `leads_by_cve` is {cve: bool}, from the facts of the answer or from
    `facts_module.lead_map`; it moves a CVE up inside P2 only."""
    epss = result.get("epss")
    score = epss.get("score") if isinstance(epss, dict) else None
    try:
        priority = PRIORITY_ORDER.index(result.get("priority"))
    except ValueError:
        priority = len(PRIORITY_ORDER)
    cve = result.get("cve") or ""
    lead = bool(
        result.get("priority") == "P2"
        and leads_by_cve
        and leads_by_cve.get(cve)
    )
    return (
        priority,
        0 if lead else 1,
        score is None,
        -(score if isinstance(score, (int, float)) else 0.0),
        cve,
    )


def without_products(conn):
    """CVEs a lookup cannot find: no product data, not rejected."""
    meta = store.get_meta(conn)
    try:
        return int(meta.get("without_products"))
    except (TypeError, ValueError):
        # a snapshot built before the count was stored
        return store.count_without_products(conn)


def _exact_key_by_number(numbers, same_of):
    """{product number: the key of its exact-version set}: the `same` group
    id where the product name stands in a group, the name itself where it
    stands in none (`numbers` is {product id: its number}, `same_of` the
    joined map of `environment.joined_maps`). The key is worked out once
    per product number here, so no row pays for the joined lookup again."""
    return {
        number: same_of.get(product_id, product_id)
        for product_id, number in numbers.items()
    }


def _row_exact_key(row, key_by_num):
    """The key of the exact-version set this row reads: its product
    number's key in `key_by_num` ({product number: key}, from
    `_exact_key_by_number`), or None when there is no map or the number is
    not in it. The rows without a key share the one set of the key None."""
    if key_by_num is None:
        return None
    return key_by_num.get(row.get("product"))


def _exact_versions(rows, key_by_num=None):
    """The exact versions a CVE's rows name, kept per product name:
    {key: the set of `version` texts of the rows of that name}, the key of
    a row from `_row_exact_key` - the `same` group id or the product name
    itself, so the names of one `same` group share one set. These are what
    `versions._named_more_precisely` reads the more-precise exception
    from, and the exception reads only the exact versions of the row's own
    product name: the precise version of another name says nothing about
    this one. Without `key_by_num` every row falls into the one set of the
    key None, as when no product names are known."""
    out = {}
    for row in rows:
        if versions._text(row.get("start")) is not None:
            continue
        if versions._text(row.get("end")) is not None:
            continue
        field = versions._text(row.get("version"))
        if field is not None:
            key = _row_exact_key(row, key_by_num)
            bucket = out.get(key)
            if bucket is None:
                out[key] = {field}
            else:
                bucket.add(field)
    return out


def _named_patch_bases(rows):
    """The set of version texts a CVE names a patch for: the `version` of
    every row that carries no range and an update of the form p<n> or
    patch<n>. `versions.judge` reads this for its base-and-patch rule: an
    exact row whose version is the base and has no update is outside when
    this set holds the base. One place, so every caller of `judge` that has
    the rows of a CVE can hand it over."""
    out = set()
    for row in rows:
        if versions._text(row.get("start")) is not None:
            continue
        if versions._text(row.get("end")) is not None:
            continue
        field = versions._text(row.get("version"))
        if field is None:
            continue
        up = versions._update_patch(versions._text(row.get("version_update")))
        if up is not None and up[0] == "p":
            out.add(field)
    return out


def _judge_system(conn, nums, version, forms_by_number=None, key_by_num=None,
                  model=None):
    """cve -> its best Judgement for one set of products and one version,
    and whether the version is a model number; the answer is
    `(best, model)`.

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
    each CVE names are collected in a first light pass, kept per product
    name (`key_by_num`, {product number: the `same` group id or the name
    itself}, from `_exact_key_by_number`), so `versions.judge` can apply
    its more-precise-exact exception (`precise_exact`) on the second, over
    the exact versions of the row's own product name only; the patch bases
    stay per CVE.

    `model` is whether the version is a model number
    (`versions.is_model_number`), so every row of these products is a
    maybe (reason version), exactly as a version that fits no declared
    form. None works the rule out here: the first light pass gathers
    `known`, the biggest first number the `version`, `start` and `end`
    texts of these rows name, with the helpers that are there, and the
    rule reads it; it rides the pass that is there, for one extra read of
    all rows would be too slow for a big product. The caller that judges a
    system's `see` products hands over the rule the normal products worked
    out, so both halves answer under one rule.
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
    # a first light pass gathers the exact versions and the patch bases each
    # CVE names, so the more-precise-exact exception and the base-and-patch
    # rule can be applied on the second; the exact versions are kept per
    # (CVE, product name), the patch bases per CVE. It gathers `known` too
    # when the model rule is to be worked out here.
    exact_by_key = {}
    patched_by_cve = {}
    known = None
    for row in store.iter_affects(conn, nums):
        if (
            versions._text(row.get("start")) is None
            and versions._text(row.get("end")) is None
        ):
            field = versions._text(row.get("version"))
            if field is not None:
                bucket_key = (row["cve"], _row_exact_key(row, key_by_num))
                bucket = exact_by_key.get(bucket_key)
                if bucket is None:
                    exact_by_key[bucket_key] = {field}
                else:
                    bucket.add(field)
                up = versions._update_patch(
                    versions._text(row.get("version_update"))
                )
                if up is not None and up[0] == "p":
                    patched_by_cve.setdefault(row["cve"], set()).add(field)
        if model is None:
            for field in ("version", "start", "end"):
                text = versions._text(row.get(field))
                if text is None:
                    continue
                first, _count = versions._numbering(
                    versions._version_tokens(text)
                )
                if first is not None and (known is None or first > known):
                    known = first
    if model is None:
        model = versions.is_model_number(version, known)
    best = {}
    for row in store.iter_affects(conn, nums):
        cve_id = row["cve"]
        if model or fits_by_num.get(row["product"]) is False:
            # the version is a model number, or it is in a form this
            # product does not use: a maybe, never a "no"
            judgement = versions.Judgement(
                versions.MAYBE, versions.WHY_VERSION, None, None
            )
        else:
            judgement = versions.judge(
                row, used_by_num.get(row["product"], version),
                exact_by_key.get(
                    (cve_id, _row_exact_key(row, key_by_num))
                ),
                patched_bases=patched_by_cve.get(cve_id),
            )
        current = best.get(cve_id)
        best[cve_id] = (
            judgement if current is None else versions.better(current, judgement)
        )
    return best, model


def _declared_form_fits(version, forms_by_number, nums_lists):
    """True when one of the products of a system declares a version form
    the version fits. A product declares a form when its `versions` field
    holds `starts` texts; the fit is `versions.version_form_fits`, the one
    shared rule, no product is named here. `nums_lists` are the product
    numbers of the system, the normal ones and the `see` ones together."""
    for nums in nums_lists:
        for num in nums:
            field = forms_by_number.get(num)
            if not isinstance(field, dict):
                continue
            starts = field.get("starts")
            if not isinstance(starts, list) or not any(
                isinstance(text, str) and text for text in starts
            ):
                continue  # no form declared: there is nothing to fit
            fits, _used = versions.version_form_fits(
                version, starts, field.get("add")
            )
            if fits:
                return True
    return False


def _widen_products(product_ids, same_of, members_of, see_of):
    """(normal ids, see ids) for one system's asked products, widened by
    their joined group.

    `normal` is judged as it is: an asked product that stands in a `same`
    group brings in every name of that group (both ways). `see` is the
    targets of the asked products that are a `see` id (one way, from the id
    only); a target that is also judged normally is not capped. The order
    of the asked products is kept, so the first plan of two systems that
    name the same products is the same."""
    normal = []
    see = []
    seen_normal = set()
    seen_see = set()
    for product_id in product_ids:
        group = same_of.get(product_id)
        names = members_of.get(group, [product_id]) if group else [product_id]
        for name in names:
            if name not in seen_normal:
                seen_normal.add(name)
                normal.append(name)
        for name in see_of.get(product_id, []):
            if name not in seen_see and name not in seen_normal:
                seen_see.add(name)
                see.append(name)
    return normal, see


def _judge_widened(conn, normal_nums, see_nums, version, forms_by_number,
                   key_by_num=None):
    """The judgements of one system's widened products, and whether the
    version is a model number; the answer is `(best, model)`.

    The normal products are judged as they are. The `see` products are
    judged apart and then capped: a "no" counts nothing, anything else is a
    maybe with reason version, never an affected. A capped see judgement
    fills in only a CVE the normal products do not name; where the normal
    products say something, that wins, a "no" included. A CVE that names its
    repair in the version's own line, at or below the version, counts
    nothing either (`versions.fixed_in_line`). The `see` products gather
    their own exact-version sets, under the same rule as the normal ones:
    per product name (`key_by_num`), the names of one `same` group sharing
    one set.

    The model-number rule is one rule for the whole system. It is off when
    one of the system's products - the `see` ones included - declares a
    version form the version fits; it is off also when the version is no
    model form (`versions.is_model_number` against 0, which no bigger
    `known` can turn into a model, so the rows are not read for it);
    otherwise `versions.is_model_number` reads it over `known`, the
    biggest first number the rows of the normal products name, gathered in
    the first light pass of their judging (the `see` rows do not count).
    The `see` products judge under the rule the normal products worked
    out, so every CVE of the system answers under one rule."""
    if _declared_form_fits(version, forms_by_number, (normal_nums, see_nums)):
        model = False  # the version is in a form the data uses
    elif versions.is_model_number(version, 0):
        model = None  # worked out over the rows of the normal products
    else:
        # no model form, or a bare year: no `known` - the biggest first
        # number, never below 0 - makes it a model, so the rows are not
        # read for it at all
        model = False
    best, model = _judge_system(
        conn, normal_nums, version, forms_by_number, key_by_num, model=model
    )
    if not see_nums:
        return best, model
    see_best, _model = _judge_system(
        conn, see_nums, version, forms_by_number, key_by_num, model=model
    )
    repaired = {
        row["cve"] for row in store.iter_affects(conn, see_nums)
        if versions.fixed_in_line(version, row)
    }
    for cve_id, judgement in see_best.items():
        if judgement.verdict == versions.NO or cve_id in repaired:
            continue  # a see "no" counts nothing
        if cve_id in best:
            continue  # the normal verdict wins, a "no" included
        best[cve_id] = versions.Judgement(
            versions.MAYBE, versions.WHY_VERSION,
            judgement.fixed_in, judgement.last_affected,
        )
    return best, model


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
    # in plain text order first: a set has no order of its own, and two
    # spellings of one version are equal to the version order
    return sorted(sorted(exclusive), key=_VERSION_SORT), sorted(
        sorted(inclusive), key=_VERSION_SORT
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


def _group_repairs(rows_by_cve, cand, later_than, of, key_by_num=None):
    """repairs[j] for the candidates `cand` (all at the same `later_than`):
    how many of the `of` affected CVEs are "no" at candidate j. Every row
    covers a contiguous stretch of the candidates in which it is not "no";
    the stretches of one CVE are joined and added up with a difference
    array, so the whole group costs one pass over the rows, never one judge
    per CVE per candidate. The more-precise-exact exception of a row reads
    the exact versions of the row's own product name (`key_by_num`)."""
    n = len(cand)
    repairs = [0] * n
    if n == 0 or of == 0:
        return repairs
    diff = [0] * (n + 1)
    exact_cache = {}
    for rows in rows_by_cve.values():
        ranges = []
        exacts = _exact_versions(rows, key_by_num)
        for row in rows:
            ranges.extend(
                _not_no_spans(
                    row, cand, later_than, exact_cache,
                    exacts.get(_row_exact_key(row, key_by_num)),
                )
            )
        for lo, hi in _merge_ranges(ranges):
            diff[lo] += 1
            diff[hi + 1] -= 1
    blocked = 0
    for j in range(n):
        blocked += diff[j]
        repairs[j] = of - blocked
    return repairs


def _rejudge(rows_by_cve, cand_version, later_than, key_by_num=None):
    """(repairs, maybe, repaired_ids) of the affected CVEs at the chosen
    candidate, judged row by row. `later_than` True judges a version just
    past the candidate, so an inclusive end at it does not hold the version
    and an excluding start at it does.
    This is the exact count the difference array only estimates, so the
    answer never rests on the estimate. The exact versions each CVE names go
    to `versions.judge` as `precise_exact`, per product name (`key_by_num`,
    the names of one `same` group sharing one set), and the patch bases it
    names as `patched_bases`, so the more-precise-exact exception and the
    base-and-patch rule answer here exactly as they do in the lookup."""
    repairs = 0
    maybe = 0
    repaired_ids = set()
    for cve, rows in rows_by_cve.items():
        exacts = _exact_versions(rows, key_by_num)
        patched = _named_patch_bases(rows)
        best = None
        for row in rows:
            judged = versions.judge(
                row, cand_version,
                exacts.get(_row_exact_key(row, key_by_num)),
                past=later_than,
                patched_bases=patched,
            )
            best = judged if best is None else versions.better(best, judged)
        verdict = versions.NO if best is None else best.verdict
        if verdict == versions.NO:
            repairs += 1
            repaired_ids.add(cve)
        elif verdict == versions.MAYBE:
            maybe += 1
    return repairs, maybe, repaired_ids


def _answer_from(version, later_than, repairs, maybe, of, own, own_urgent):
    return {
        "version": version,
        "later_than": later_than,
        "repairs": repairs,
        "maybe": maybe,
        "of": of,
        "own": own,
        "own_urgent": own_urgent,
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


def named_version_texts(rows):
    """The version texts these affects rows name anywhere (the `version`,
    `start` and `end` fields), without the texts that name no version ("*"
    and "", "-"). The lookup and the update check read the next real version
    of a "later than" candidate through it. The list is in plain text order:
    of two spellings of one version ("4.24.11M", "4.24.11m"), and of two
    versions that cannot be compared, the reader then takes the same one in
    every run, which a set does not promise."""
    texts = set()
    for row in rows:
        for field in ("version", "start", "end"):
            text = versions._text(row.get(field))
            if (
                text is not None
                and text not in versions._ANY_VERSIONS
                and text != versions._NO_VERSION
            ):
                texts.add(text)
    return sorted(texts)


def _next_real_version(texts, above, version):
    """The lowest version text above `above` that the rows of these products
    name anywhere, in the same numbering as `version` (the system's version,
    `versions.other_numbering`), or None when there is none. "Later than X"
    is judged at this real version too: the last of its line has no real
    version after it in the data, so "just past" it promises what no version
    keeps."""
    best = None
    for text in texts:
        if versions._compare(text, above) != 1:
            continue
        if versions.other_numbering(text, version):
            continue
        if best is None or versions._compare(text, best) == -1:
            best = text
    return best


def _next_real_version_in_line(texts, above, version):
    """The lowest version text above `above` that the rows of these products
    name anywhere and that is in the version line of `version` (the system's
    version, `versions.same_version_line`), or None when there is none. The
    near stays in its line, so its next real version does too: it never
    promises a version the near would not advise. Without one the count is
    the "just past X" judgement alone and `own` stays null."""
    best = None
    for text in texts:
        if versions._compare(text, above) != 1:
            continue
        if not versions.same_version_line(text, version):
            continue
        if best is None or versions._compare(text, best) == -1:
            best = text
    return best


def _eff_at(version, later_than, nxt):
    """The version the answer stands for and whether it is judged just past
    it: a "later than" candidate with a next real version stands for that
    version, one without it for a version just past it, an ordinary
    candidate for itself. The own counts and the walk read it through here,
    so the rule lives in one place."""
    if later_than:
        return (nxt, False) if nxt else (version, True)
    return version, False


def _worse_pair(a, b):
    """The worse of two (repairs, maybe) judgements: the fewer repairs, with
    its maybes; of two with the same repairs, the more maybes."""
    if b[0] < a[0] or (b[0] == a[0] and b[1] > a[1]):
        return b
    return a


def _judge_candidate(rows_by_cve, version, later_than, next_version=None,
                     key_by_num=None):
    """(repairs, maybe, repaired_ids) of the affected CVEs at one candidate
    version, the rule of the repair walk.

    A candidate at an exclusive end is the version itself (later_than False)
    and is judged there. A candidate at an inclusive end is a version just
    past it (later_than True): it is judged there, and when the rows of
    these products name a real version above it in the same numbering
    (`next_version`), it is judged there too. The answer is then the worse
    of the two judgements (the fewer repairs, with its maybes), and a CVE is
    repaired only when both say so. Without a next_version the candidate
    stays the "just past" judgement alone."""
    if not later_than:
        return _rejudge(rows_by_cve, version, False, key_by_num)
    repairs, maybe, ids = _rejudge(rows_by_cve, version, True, key_by_num)
    if next_version is None:
        return repairs, maybe, ids
    rep_n, may_n, ids_n = _rejudge(
        rows_by_cve, next_version, False, key_by_num
    )
    repairs, maybe = _worse_pair((repairs, maybe), (rep_n, may_n))
    return repairs, maybe, ids & ids_n


def _row_may_be_affected(row, text, past=False):
    """True when this row can be judged affected at `text`: a quick
    necessary condition, so a pass over a product's rows skips the rows that
    cannot be affected - outside their range, a platform row, an update row
    the text does not end with, an exact row the text is not equal to - and
    judges the survivors in full. A row it keeps may still answer maybe or
    no; a row it skips is never affected. `past` judges a version just past
    `text`, where an inclusive end at the text no longer holds it."""
    if row.get("platform"):
        return False
    update = versions._text(row.get("version_update"))
    if update in versions._ANY_VERSIONS or update == versions._NO_VERSION:
        update = None
    if update is not None and (
        not isinstance(text, str) or not text.endswith(update)
    ):
        return False
    start = versions._text(row.get("start"))
    end = versions._text(row.get("end"))
    if start is None and end is None:
        field = row.get("version")
        field = field.strip() if isinstance(field, str) else ""
        if field in versions._ANY_VERSIONS:
            return True
        if field == versions._NO_VERSION:
            return False
        if versions._compare(text, field) == 0:
            return True
        return update is not None and text == update
    if end is not None:
        found = versions._compare(text, end)
        if past:
            if found != -1:
                return False
        elif found not in ({-1, 0} if row.get("end_incl") else {-1}):
            return False
    if start is not None:
        found = versions._compare(text, start)
        if past:
            if found not in (0, 1):
                return False
        elif found not in ({0, 1} if row.get("start_incl") else {1}):
            return False
    return True


def _affected_rows(rows_by_cve, version, past=False, cache=None):
    """{cve: rows} for the CVEs these rows judge affected at `version`, the
    certain ones: a CVE is affected when any of its rows is, so the set is
    exact. The rows that cannot be affected are skipped by
    `_row_may_be_affected`; the survivors are judged in full.

    `cache`, when given, is a dict keyed by (version, past) the caller fills
    and reads (for speed): the walk and the own counts ask for
    the same version more than once, and the answer depends only on these
    rows, so a repeat is the same dict, never a recomputation."""
    if cache is not None:
        key = (version, past)
        found = cache.get(key)
        if found is not None:
            return found
    out = {}
    for cve, rows in rows_by_cve.items():
        for row in rows:
            if not _row_may_be_affected(row, version, past):
                continue
            if versions.judge(row, version, past=past).verdict \
                    == versions.AFFECTED:
                out[cve] = rows
                break
    if cache is not None:
        cache[key] = out
    return out


def _lower_version_wins(version, later_than, other_version, other_later):
    """True when (version, later_than) is the lower of the two candidates by
    the order the answer uses: the lowest version, and of one version the
    candidate at it beats the one just past it. Texts that cannot be
    compared keep the one already found."""
    found = versions._compare(version, other_version)
    if found is not None and found != 0:
        return found < 0
    if found == 0:
        return (not later_than) and bool(other_later)
    return False


def _search_best(cands, rows_by_cve, key_by_num=None):
    """The best of one set of candidates: the most repairs, with equal
    repairs the fewest maybes, then the lowest version; of one version, the
    candidate at it beats the one just past it. The walk then takes care of
    the own CVEs of the versions a tie leaves open.

    The difference-array estimate reads a row as repaired wherever the
    version cannot be compared with its bounds, so it is an upper bound on
    the true repairs and never a lower one. The candidates are therefore
    judged again, row by row, in order of the estimate, from the highest:
    once the estimate falls below the best true count found so far, no later
    candidate can beat it and the search stops. The answer carries the
    re-judged counts, so they are exact whatever the estimate said."""
    if not cands:
        return None
    counted = sorted(cands, key=lambda item: -item[2])
    survivors = []  # (rep, may, version, later_than, nxt), rep at least 1
    floor = 0  # best true repairs found; an estimate below this cannot win
    for version, later_than, est, nxt in counted:
        if est < floor:
            break
        rep, may, _ids = _judge_candidate(
            rows_by_cve, version, later_than, nxt, key_by_num
        )
        if rep == 0:
            continue
        survivors.append((rep, may, version, later_than, nxt))
        if rep > floor:
            floor = rep
    if not survivors:
        return None
    top_rep = max(item[0] for item in survivors)
    tied = [item for item in survivors if item[0] == top_rep]
    top_may = min(item[1] for item in tied)
    tied = [item for item in tied if item[1] == top_may]
    best = tied[0]
    for item in tied[1:]:
        if _lower_version_wins(item[2], item[3], best[2], best[3]):
            best = item
    return best


def _pick_best(cand_info, rows_by_cve, of, line_version, sys_version,
               key_by_num=None):
    """The best candidate: the most repairs, with equal repairs the fewest
    maybes, then the lowest version. `cand_info` is
    [(version, later_than, repairs_estimate, next_version)]; `line_version`
    restricts to the candidates in the system's version line (None for
    all); `sys_version` is the version the advice is judged at, for the
    another-product's-numbering rule. A candidate in another product's
    numbering (`versions.foreign_numbering` against `sys_version`: a number
    of 1000 or more at a place where the system's version has a number
    below 100) is taken only when no other candidate repairs at least one
    CVE. None when nothing is repaired."""
    if not cand_info or of == 0:
        return None
    normal = []
    foreign = []
    for version, later_than, est, nxt in cand_info:
        if line_version is not None and not versions.same_version_line(
            version, line_version
        ):
            continue
        if versions.foreign_numbering(version, sys_version):
            foreign.append((version, later_than, est, nxt))
        else:
            normal.append((version, later_than, est, nxt))
    best = _search_best(normal, rows_by_cve, key_by_num)
    if best is not None:
        return best
    return _search_best(foreign, rows_by_cve, key_by_num)


def _walk_answer(rows_by_cve, own_rows, texts, chosen, line_version,
                 sys_version, follow_version=False, wide_line=False,
                 next_in_line=False, cache=None, key_by_num=None):
    """Walk the chosen answer up its line while the data allows.

    `chosen` is (repairs, maybe, version, later_than, next_version). At each
    step the CVEs of these products that affect the advised version are
    found - judged at the version the answer stands for, the next real
    version when it is a candidate just past one. If there are any, their
    own candidates in the version line are taken and the one that repairs
    the most of them moves the answer there, when it still repairs at least
    `repairs` of the first CVEs with no more maybes. At most 8 steps; a
    candidate seen before stops the walk, so a line that cannot end ends
    it. `follow_version` reads the line of the current version at every
    step (the update's walk); otherwise the line is fixed (the near's walk,
    inside the system's line). `wide_line` reads a version with exactly two
    numbers one number wide (the update's walk);
    `next_in_line` reads the next real version of a "later than" candidate
    inside the system's line (the near's walk)."""
    rep, may, version, later_than, nxt = chosen
    line = line_version
    line_check = versions.same_walk_line if wide_line \
        else versions.same_version_line
    seen = {(version, later_than)}
    for _ in range(8):
        eff, past = _eff_at(version, later_than, nxt)
        affected = _affected_rows(own_rows, eff, past, cache)
        if not affected:
            break
        excl, incl = _repair_candidates(affected, eff)
        cands = [(v, False) for v in excl] + [(v, True) for v in incl]
        cands = [
            (v, l) for v, l in cands
            if line_check(v, line)
            and not versions.foreign_numbering(v, sys_version)
        ]
        if not cands:
            break
        scored = []
        for v, l in cands:
            if l:
                if next_in_line:
                    nxt_v = _next_real_version_in_line(texts, v, sys_version)
                else:
                    nxt_v = _next_real_version(texts, v, sys_version)
            else:
                nxt_v = None
            r2, m2, _ids = _judge_candidate(affected, v, l, nxt_v, key_by_num)
            scored.append((r2, m2, v, l, nxt_v))
        top_rep = max(item[0] for item in scored)
        top_may = min(item[1] for item in scored if item[0] == top_rep)
        top = [
            item for item in scored
            if item[0] == top_rep and item[1] == top_may
        ]
        step = top[0]
        for item in top[1:]:
            if _lower_version_wins(item[2], item[3], step[2], step[3]):
                step = item
        # the guard: the step must still repair at least `rep` of the first
        # CVEs, with no more maybes
        g_rep, g_may, _ids = _judge_candidate(
            rows_by_cve, step[2], step[3], step[4], key_by_num
        )
        if g_rep < rep or g_may > may:
            break
        if (step[2], step[3]) in seen:
            break
        seen.add((step[2], step[3]))
        rep, may = g_rep, g_may
        version, later_than, nxt = step[2], step[3], step[4]
        if follow_version:
            line = version
    return (rep, may, version, later_than, nxt)


def _repair_analysis(conn, nums, affected_ids, version, *,
                     cvss_threshold, epss_threshold, cvss_version,
                     key_by_num=None):
    """The "update" and the "near" of one system, and which affected CVE
    each repairs.

    A CVE is repaired by a version when judging that version against every
    row of the CVE for these products gives "no"; a "maybe" there is not a
    repair and is counted in its own field. The candidates are the ends of
    the affected CVEs' rows above the system's version. The update is the
    candidate that repairs the most; the near, the same but only in the
    system's version line. Returns (update, near, repaired_by), repaired_by
    mapping each affected CVE to {"update": bool, "near": bool}.

    Every row of the products is read once here: the walk, the own counts
    and the next real version of a "later than" candidate need the CVEs of
    the products, not only the affected ones. Rejected CVEs are left out,
    as everywhere in the answer."""
    of = len(affected_ids)
    if of == 0:
        return None, None, {}
    all_rows = {}
    for row in store.iter_affects(conn, nums):
        bucket = all_rows.get(row["cve"])
        if bucket is None:
            all_rows[row["cve"]] = [row]
        else:
            bucket.append(row)
    # the version texts the rows name anywhere, the rejected rows included,
    # read through the one function that gathers them
    all_texts = named_version_texts(
        row for rows in all_rows.values() for row in rows
    )
    statuses = store.lookup_statuses(conn, list(all_rows))
    all_rows = {
        cve: rows for cve, rows in all_rows.items()
        if statuses.get(cve) != "rejected"
    }
    rows_by_cve = {
        cve: all_rows[cve] for cve in affected_ids if cve in all_rows
    }

    def own_scorer(ids):
        """The P1+ or P1 CVEs of these ids, at the request's options; the
        count of them is the own_urgent, and the ids give the leave-the-line
        step the urgent CVEs to take candidates from."""
        if not ids:
            return []
        cves = store.lookup_cves(conn, ids)
        epss = store.lookup_epss(conn, ids)
        kev = store.lookup_kev(conn, ids)
        urgent = []
        for cve in ids:
            result = build_result(
                cve, cves.get(cve), epss.get(cve), kev.get(cve),
                cvss_threshold=cvss_threshold,
                epss_threshold=epss_threshold,
                cvss_version=cvss_version,
            )
            if result["priority"] in ("P1+", "P1"):
                urgent.append(cve)
        return urgent

    return _repair_from_rows(
        rows_by_cve, of, version,
        all_rows=all_rows, all_texts=all_texts, own_scorer=own_scorer,
        key_by_num=key_by_num,
    )


def _repair_from_rows(rows_by_cve, of, version, all_rows=None,
                      all_texts=None, own_scorer=None, key_by_num=None):
    """The update, the near and the repaired_by of one system from the rows
    of its affected CVEs, already grouped by CVE. `_repair_analysis` reads
    the rows from the snapshot; the export's test cases hand them over.

    `all_rows` are the rows of every CVE of these products (the walk, the
    own counts and the next real version read them); None, as in the export
    cases, works those over the affected rows alone. `all_texts` are the
    version texts those rows name anywhere; None reads them from
    `rows_by_cve`. `own_scorer` gives back the urgent own CVEs (P1+ or P1 at
    the request's options); None leaves `own_urgent` null and skips the
    leave-the-line step, as in the export cases, which carry no CVE metadata
    to score. `key_by_num` is {product number: the key of its
    exact-version set} (from `_exact_key_by_number`), so the
    more-precise-exact exception reads the exact versions of the row's own
    product name, as in the lookup; None keeps every row in one set."""
    repaired_by = {cve: {"update": False, "near": False}
                   for cve in rows_by_cve}
    if of == 0 or not rows_by_cve:
        return None, None, repaired_by
    exclusive, inclusive = _repair_candidates(rows_by_cve, version)
    if not exclusive and not inclusive:
        return None, None, repaired_by
    own_rows = all_rows if all_rows is not None else rows_by_cve
    if all_texts is None:
        all_texts = named_version_texts(
            row for rows in rows_by_cve.values() for row in rows
        )
    # the affected rows of one version are asked for more than once (the
    # walk, the leave-the-line step, the own counts), always over these same
    # own_rows, so they are computed once and kept here (for speed). The
    # key is (version, past); own_rows never changes in a call
    affected_cache = {}

    def _leave_line(chosen):
        """After the walk, when the advice is attacked there (own_urgent
        above 0), leave the line for a version that still repairs the same
        with fewer urgent CVEs of its own. The urgent
        CVEs' own candidates, above the version the answer stands for, in
        any line and not foreign, are kept when they still repair at least
        `repairs` of the first CVEs with no more maybes; they are ordered by
        most urgent ones repaired, then the lowest version; the first 5 are
        walked in their line and the first with the fewest own_urgent is
        taken, only when that is fewer than before. At most 3 rounds.
        Skipped without a scorer, as in the export cases."""
        if own_scorer is None:
            return chosen
        rep, may, ver, later_than, nxt = chosen
        for _ in range(3):
            eff, past = _eff_at(ver, later_than, nxt)
            urgent = own_scorer(
                list(_affected_rows(own_rows, eff, past, affected_cache))
            )
            if not urgent:
                break  # not attacked: nothing to leave the line for
            urgent_rows = {
                cve: own_rows[cve] for cve in urgent if cve in own_rows
            }
            excl, incl = _repair_candidates(urgent_rows, eff)
            cands = [(v, False) for v in excl] + [(v, True) for v in incl]
            cands = [
                (v, l) for v, l in cands
                if not versions.foreign_numbering(v, version)
            ]
            if not cands:
                break
            # (rep, may, version, later_than, nxt, urgent ones repaired)
            kept = []
            for v, l in cands:
                nxt_v = _next_real_version(all_texts, v, version) if l \
                    else None
                r2, m2, _ids = _judge_candidate(
                    rows_by_cve, v, l, nxt_v, key_by_num
                )
                if r2 < rep or m2 > may:
                    continue  # the step must not lose a repair or add a maybe
                _ur, _um, uids = _judge_candidate(
                    urgent_rows, v, l, nxt_v, key_by_num
                )
                kept.append((r2, m2, v, l, nxt_v, len(uids)))
            if not kept:
                break
            kept.sort(key=functools.cmp_to_key(lambda a, b: (
                b[5] - a[5] or _version_order(a[2], b[2])
            )))
            best = None  # (own_urgent, chosen)
            for item in kept[:5]:
                walked = _walk_answer(
                    rows_by_cve, own_rows, all_texts,
                    (item[0], item[1], item[2], item[3], item[4]),
                    item[2], version, follow_version=True, wide_line=True,
                    cache=affected_cache, key_by_num=key_by_num,
                )
                w_eff, w_past = _eff_at(walked[2], walked[3], walked[4])
                w_urgent = len(own_scorer(
                    list(_affected_rows(own_rows, w_eff, w_past,
                                        affected_cache))
                ))
                if best is None or w_urgent < best[0]:
                    best = (w_urgent, walked)
            if best is None or best[0] >= len(urgent):
                break  # nothing with fewer urgent CVEs of its own
            rep, may, ver, later_than, nxt = best[1]
        return (rep, may, ver, later_than, nxt)

    # the "later than" answer's next real version: the lowest text the rows
    # name above the candidate. The two filters - the update's other_numbering
    # and the near's same_version_line - depend only on the text and the
    # system's version, so every text is filtered once per product here, not
    # once per candidate (for speed). The scan keeps the order
    # `_compare` gives, so texts that cannot be compared stay out
    if version is None:
        anywhere_texts = list(all_texts)
    else:
        anywhere_texts = [
            t for t in all_texts
            if not versions.other_numbering(t, version)
        ]
    line_texts = None if version is None else [
        t for t in all_texts if versions.same_version_line(t, version)
    ]

    def lowest_above(texts, above):
        """The lowest text of `texts` above `above` by `_compare`, or None."""
        best = None
        for text in texts:
            if versions._compare(text, above) != 1:
                continue
            if best is None or versions._compare(text, best) == -1:
                best = text
        return best

    # an inclusive end is a real version, so it is a candidate at itself too:
    # OpenSSL 1.0.1u still has the CVEs that end there and repairs all that
    # end before it, more than "later than" any end of that line keeps when
    # the next real version is 1.0.2
    exclusive = sorted(
        sorted(set(exclusive) | set(inclusive)), key=_VERSION_SORT
    )
    exp_repairs = _group_repairs(
        rows_by_cve, exclusive, False, of, key_by_num
    )
    inc_repairs = _group_repairs(
        rows_by_cve, inclusive, True, of, key_by_num
    )

    update_cand = [(v, False, r, None)
                   for v, r in zip(exclusive, exp_repairs)]
    update_cand += [
        (v, True, r, lowest_above(anywhere_texts, v))
        for v, r in zip(inclusive, inc_repairs)
    ]
    near_cand = None
    if version is not None:
        near_cand = [(v, False, r, None)
                     for v, r in zip(exclusive, exp_repairs)]
        near_cand += [
            (v, True, r, lowest_above(line_texts, v))
            for v, r in zip(inclusive, inc_repairs)
        ]

    update = _pick_best(
        update_cand, rows_by_cve, of, None, version, key_by_num
    )
    near = None if near_cand is None else _pick_best(
        near_cand, rows_by_cve, of, version, version, key_by_num
    )
    if update is not None:
        # the walk on in the line of the version: the newest version the
        # data knows, as long as it still repairs what the answer counts; a
        # version with exactly two numbers reads its line one number wide,
        # and then the leave-the-line step moves it off the line when the
        # advice is attacked there
        update = _walk_answer(
            rows_by_cve, own_rows, all_texts, update,
            update[2], version, follow_version=True, wide_line=True,
            cache=affected_cache, key_by_num=key_by_num,
        )
        update = _leave_line(update)
    if near is not None:
        # the near walks inside the system's own line, and its next real
        # version stays in that line
        near = _walk_answer(
            rows_by_cve, own_rows, all_texts, near, version, version,
            next_in_line=True, cache=affected_cache, key_by_num=key_by_num,
        )
    if (
        near is not None
        and update is not None
        and versions._compare(near[2], update[2]) == 0
        and near[3] == update[3]
    ):
        near = None

    def _final(chosen):
        """The answer of one walked choice: the counts of the last judgment,
        own and own_urgent at the version the answer stands for, and the CVEs
        it repairs (a CVE repaired only when both judgments of a "later
        than" candidate say so)."""
        rep, may, ver, lt, nxt = chosen
        answer = _answer_from(ver, lt, rep, may, of, None, None)
        _r, _m, ids = _judge_candidate(rows_by_cve, ver, lt, nxt, key_by_num)
        if lt and nxt is None:
            return answer, ids  # no real version: own stays null
        eff, past = (nxt, False) if lt else (ver, False)
        affected = _affected_rows(own_rows, eff, past, affected_cache)
        answer["own"] = len(affected)
        if own_scorer is not None:
            answer["own_urgent"] = len(own_scorer(list(affected)))
        return answer, ids

    if update is not None:
        update, ids = _final(update)
        for cve in ids:
            repaired_by[cve]["update"] = True
    if near is not None:
        near, ids = _final(near)
        for cve in ids:
            repaired_by[cve]["near"] = True
    return update, near, repaired_by


def lookup(conn, systems, *, cvss_threshold, epss_threshold, cvss_version,
           metrics=None, facts=False, plugins=None, version_forms=None,
           joined=None):
    """The whole POST /lookup answer; `systems` is validated already.

    Each system is a dict with ref, products and a version (None when the
    user gave none). A system names a CVE when it is affected or may be for
    it; only those CVEs get a Result, built by `score_ids` exactly as
    POST /score builds it, so nothing is scored that is not returned.
    Rejected CVEs are left out everywhere; a CVE the data cannot decide is
    a maybe, never dropped. facts adds the CISA table facts to each Result;
    `plugins` is the THREAT_PLUGINS specs in order (the facts' decision
    order). The order of `results`, `affected` and `maybe` is the same
    whether or not `facts` was asked for: inside P2 the CVEs CISA itself
    calls automatable with total impact (`facts_module.leads`) come first,
    each half as before. `version_forms` is {product id: the product's
    `versions` field} for the products that declare a version form; a
    version that fits none of a named product's forms makes that
    product's CVEs a maybe, never a "no", and the system reports
    `version_form` "unknown". A version a
    form completes (an `add` text put in front of it) is judged, and the
    update advised, as the completed text, which the system reports as
    `version_used` (null when it is the same as given). A version that is
    a model number (`versions.is_model_number`, over `known`, the biggest
    first number the rows of the system's normal products name) is judged
    as a version that fits no declared form, whether or not the products
    declare one: every CVE of the system, the `see` ones as they are
    capped, is a maybe with reason `version`, `version_form` is "unknown"
    with the example and the where null unless a declared form gives them,
    and there is no update and no near. `joined` is the
    groups of `environment.joined_maps`: a `same` group widens a system's
    products to its other names (both ways, judged as they are), a `see`
    adds its targets one way from the id only, capped at a maybe (reason
    version), never a "no", and a "no" of one counts nothing. The exact
    versions a CVE names are kept per product name for the
    more-precise-exact exception: the names of one `same` group share one
    set, a precise version of another name says nothing."""
    # The products of a system are widened by their joined group before
    # anything is judged: a `same` group brings its other names in (both
    # ways, judged as they are), a `see` adds its targets one way from the
    # id, judged apart and capped. The limit of 40 products counts the ones
    # asked for, which operations.lookup_systems already checked.
    same_of = joined.get("same_of", {}) if joined else {}
    members_of = joined.get("members", {}) if joined else {}
    see_of = joined.get("see_of", {}) if joined else {}
    joined_names = joined.get("names", set()) if joined else set()
    widened = []
    all_ids = []
    seen_id = set()
    for system in systems:
        normal, see = _widen_products(
            system["products"], same_of, members_of, see_of
        )
        widened.append((normal, see))
        for name in normal:
            if name not in seen_id:
                seen_id.add(name)
                all_ids.append(name)
        for name in see:
            if name not in seen_id:
                seen_id.add(name)
                all_ids.append(name)
    numbers = store.lookup_product_numbers(conn, all_ids)
    row_counts = store.product_row_counts(conn, numbers.values())

    # The exact versions of the rows are kept per product name: the names of
    # one `same` group share one set, the key worked out once per product
    # number here, so the more-precise-exact exception reads the exact
    # versions of the row's own product name only
    key_by_num = _exact_key_by_number(numbers, same_of)

    # The version forms of the products this request names, by product
    # number, so `_judge_system` can tell a version in a form the data does
    # not use (a maybe, never a "no") from one it can judge.
    version_forms = version_forms or {}
    forms_by_number = {}
    for product_id, number in numbers.items():
        field = version_forms.get(product_id)
        if isinstance(field, dict) and field:
            forms_by_number[number] = field

    # Every system reduced to the product numbers it judges: the normal ones
    # and the `see` ones (capped), with its version. The same plans with the
    # same version are judged once, whatever many systems name them.
    keys = []
    for (normal, see), system in zip(widened, systems):
        normal_nums = tuple(sorted(
            numbers[name] for name in normal if name in numbers
        ))
        see_nums = tuple(sorted(
            numbers[name] for name in see if name in numbers
        ))
        keys.append((normal_nums, see_nums, system["version"]))

    # The work of the whole request is bounded before a row is judged:
    # the rows of every distinct plan, counted from the number of rows
    # kept per product.
    rows_total = 0
    counted = set()
    for key in keys:
        if key in counted:
            continue
        counted.add(key)
        nums = set(key[0]) | set(key[1])
        rows_total += sum(row_counts.get(number, 0) for number in nums)
    if rows_total > MAX_LOOKUP_ROWS:
        raise TooManyRows(f"{rows_total} rows")

    # Every system reduced to its judgements and its model-number rule:
    # the same plans with the same version are judged once, whatever many
    # systems name them, and the rule rides with the plan, for it is worked
    # out over the rows of the plan's normal products.
    judged = {}
    per_system = []
    named = set()
    for key in keys:
        entry = judged.get(key)
        if entry is None:
            entry = _judge_widened(
                conn, key[0], key[1], key[2], forms_by_number, key_by_num
            )
            judged[key] = entry
        per_system.append(entry)
        for cve_id, judgement in entry[0].items():
            if judgement.verdict != versions.NO:
                named.add(cve_id)

    # Rejected CVEs are left out everywhere, so they are out of the results
    # and out of the counts before any of them is built. Every judged CVE
    # needs its status, because not_affected counts the ones that do not
    # apply and must not count a rejected one.
    every = set()
    for best, _model in per_system:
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
        for system, (best, _model) in zip(systems, per_system):
            n = sum(
                1 for cve_id, judgement in best.items()
                if judgement.verdict != versions.NO
                and statuses.get(cve_id) != "rejected"
            )
            counts.append((system["ref"], n))
        counts.sort(key=lambda pair: (-pair[1], pair[0]))
        raise TooManyResults(len(named), counts)

    named_ids = sorted(named)
    results = score_ids(
        conn, named_ids,
        cvss_threshold=cvss_threshold,
        epss_threshold=epss_threshold,
        cvss_version=cvss_version,
        metrics=metrics,
        facts=facts,
        plugins=plugins,
    )
    # The order inside P2 needs the leads whether the answer carries facts
    # or not, so the order is the same either way: from the facts when it
    # does, from one batch read of the two facts the order needs when it
    # does not (never one query per CVE), and no answer gains a facts key.
    if facts:
        leads_by_cve = {
            result["cve"]: facts_module.leads(result.get("facts"))
            for result in results
        }
    else:
        leads_by_cve = facts_module.lead_map(
            conn, named_ids, results, plugins
        )

    def order_key(result):
        return _result_key(result, leads_by_cve)

    results.sort(key=order_key)
    by_cve = {result["cve"]: result for result in results}

    answers = []
    repair_cache = {}
    for (normal, _see), system, (best, model) in zip(
        widened, systems, per_system
    ):
        sys_nums = [numbers[name] for name in normal if name in numbers]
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
        affected.sort(key=lambda entry: order_key(by_cve[entry["cve"]]))
        maybe.sort(key=lambda entry: order_key(by_cve[entry["cve"]]))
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
        for product_id in normal:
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
        if model:
            # the version is a model number: every CVE of the system is a
            # maybe (reason version), as a version that fits no declared
            # form; the example and the where stay null unless a declared
            # form that does not fit gave them above
            version_form = "unknown"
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
                conn, sys_nums, affected_ids, judge_version,
                cvss_threshold=cvss_threshold,
                epss_threshold=epss_threshold,
                cvss_version=cvss_version,
                key_by_num=key_by_num,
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
                    and product_id not in joined_names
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
    "<source>_skipped"; a source without the key, a key that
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
    `public_only` (the export) takes only the sources whose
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
