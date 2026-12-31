"""The first page's data: GET /overview.

A CVE counts when it was published, or added to CISA's list, in the 7, 30
or 365 days before the newest date of the snapshot (the newest published
or KEV-added date, not today: an old snapshot still shows something). The
period "day" counts 24 hours back from the newest publication time; CISA
gives only a day, so its additions of the days those hours touch count. The
priorities come from the rules in `rules.py` with the default
thresholds, exactly as POST /score works them out. ``first`` holds
every P1+ and P1 (P1+ first, then EPSS from high to low, at most 1,000;
``first_total`` gives the full number); ``next`` holds the P2 CVEs that
lead, the ones CISA itself calls automatable with total impact (an
estimate from the CVSS vector never leads), highest EPSS first, then id,
at most 40 (``next_total`` gives the full number); their entries are as
in ``first`` and they stay counted in ``dots`` too. ``dots`` holds the
others as [index, CVSS*10, round(cube root of EPSS * 220), count].

The kind, the name, the way, the packages and the plain words come from
the environment data (places, does) and the snapshot itself: the packages
from the record kind "packages", whatever plugin delivered them, and the
weakness from the fact "weakness", whatever plugin answered it. Nothing
here names a plugin.

Each first entry also carries the ``product`` id: one product the
snapshot's affects rows name for that CVE (the tables the lookup reads),
or null when they name none. It is never invented from the name; see
``_product_of``. It also carries ``exploit``, the exploit fact (true when
an exploit is public, else null), from the facts loaded in one batch for
the first and next entries together, never one query per CVE. A stored
answer from before the product field existed (its first entries carry no
``product`` key), before the exploit field existed (no ``exploit`` key)
or without the ``next`` key is computed again, never served:
``usable_stored``.

Computed at the end of a refresh for all four periods and stored in the
snapshot (``store.store_overview``); ``Library.overview`` answers from the
stored data, and computes once for a snapshot that has none.
"""

import re
from datetime import datetime, timedelta, timezone

from . import facts, store
from .config import (
    DEFAULT_CVSS_THRESHOLD,
    DEFAULT_EPSS_THRESHOLD,
    DEFAULT_CVSS_VERSION,
)
from .places import Places
from .rules import is_attacked, prioritize
from .service import selected_cvss, utf8_safe

PERIODS = ("day", "week", "month", "year")
PERIOD_DAYS = {"day": 1, "week": 7, "month": 30, "year": 365}

# The priorities, most urgent first; "Unscored" is not one of them.
PRIORITIES = ("P1+", "P1", "P2", "P3", "P4")

FIRST_MAX = 1000  # the contract: at most 1,000 in "first"
NEXT_MAX = 40  # the contract: at most 40 in "next"
DESCRIPTION_MAX = 330  # the contract
PACKAGES_MAX = 4  # the contract: at most 4 packages

_CWE_NUMBER_RE = re.compile(r"\d+")


# ---------------------------------------------------------------- the pieces

def from_environment(env_data):
    """The (Places, does) of one environment data dict."""
    does = env_data.get("does") if isinstance(env_data, dict) else None
    places = Places(
        env_data.get("places") if isinstance(env_data, dict) else None,
        env_data.get("products") if isinstance(env_data, dict) else None,
    )
    return places, (does if isinstance(does, dict) else {})


def _anchor_date(day):
    """The anchor as a date, or None."""
    try:
        return datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _window_start(conn, period):
    """Where the period begins: a day, "YYYY-MM-DD", or for "day" the time
    24 hours before the newest publication; None for an empty snapshot."""
    back = timedelta(days=PERIOD_DAYS[period])
    if period == "day":
        try:
            newest = datetime.fromisoformat(store.newest_published(conn))
        except (ValueError, TypeError):
            pass  # no time to count from: whole days, as the others
        else:
            return (newest - back).isoformat(timespec="milliseconds")[:23]
    anchor = _anchor_date(store.snapshot_anchor(conn))
    return (anchor - back).date().isoformat() if anchor else None


def way_of(cvss):
    """The way in a CVSS vector describes: direct, account, click, open,
    near, in, or none when there is no usable vector. Local or physical:
    in, with a click open; adjacent: near; network: click when someone
    has to click, direct with no account, else account."""
    if not isinstance(cvss, dict):
        return "none"
    metrics = facts.parse_vector(cvss.get("vector"))
    if not metrics:
        return "none"
    if "UI" not in metrics or "PR" not in metrics:
        return "none"  # CVSS 2 says neither: no guess
    vector_av = metrics.get("AV")
    if vector_av in ("L", "P"):
        return "in" if metrics.get("UI") == "N" else "open"
    if vector_av == "A":
        return "near"
    if vector_av != "N":
        return "none"
    if metrics.get("UI") != "N":
        return "click"
    if metrics.get("PR") == "N":
        return "direct"
    return "account"


def can_of(weakness, does):
    """The plain words a weakness allows, from the does table; null when
    the weakness says nothing. Never invented."""
    if not isinstance(weakness, str):
        return None
    match = _CWE_NUMBER_RE.search(weakness)
    if match is None:
        return None
    try:
        number = str(int(match.group(0)))
    except ValueError:
        return None
    words = does.get(number)
    return words if isinstance(words, str) else None


_NAME_WORDS_RE = re.compile(r"[a-z0-9]+")


def _name_words(text):
    """The words of one name, for the product match: the lower case runs
    of letters and digits, so "pan-os", "next.js" and
    "windows_server_2019" all give their parts as separate words."""
    if not isinstance(text, str):
        return set()
    return set(_NAME_WORDS_RE.findall(text.lower()))


def _product_of(listed, cve_vendor, cve_product, name):
    """The one product id of a first entry, or null.

    `listed` is the list of (id, vendor, product) tuples the snapshot's
    affects rows name for this CVE (store.products_of_cves); a product
    the snapshot lists nowhere is never a guess from the name. The pair
    of the CVE's own vendor and product wins when the snapshot lists it;
    else the candidate whose name shares most words with the entry's
    display name, ties by id, so the answer is stable; else null when
    nothing is shared."""
    if not listed:
        return None
    if cve_vendor and cve_product:
        pair = f"{cve_vendor}:{cve_product}"
        for product_id, _vendor, _product in listed:
            if product_id == pair:
                return pair
    name_words = _name_words(name)
    best = None  # (-shared words, id), the smallest wins
    for product_id, vendor, product in listed:
        shared = len(name_words & (_name_words(vendor) | _name_words(product)))
        key = (-shared, product_id)
        if best is None or key < best:
            best = key
    if best is None or best[0] >= 0:
        return None  # nothing shared with any of them
    return best[1]


def _first_values(conn, ids, plugins, fact):
    """{cve: value} of one fact for these ids: the first candidate with a
    value wins, whatever plugin answered it, as in the facts module. One
    batch query for all the ids."""
    ids = list(ids)
    if not ids:
        return {}
    full_ids = list(facts.fact_candidates(conn, plugins).get(fact, ()))
    numbers = store.resolve_metric_nums(conn, full_ids)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    out = {}
    for cve_id, values in raw.items():
        for full in full_ids:  # the decision order
            value = values.get(numbers.get(full))
            if value is not None:
                out[cve_id] = value
                break
    return out


def _first_entry(row, index, score, epss, cvss, places, does,
                 weaknesses, exploits, packages, listed=None, same_of=None):
    """One entry of "first", from its row and the batch lookups."""
    cve_id = row["id"]
    kev_vendor = row["kev_vendor"]
    kev_product = row["kev_product"]
    cve_vendor = row["cve_vendor"]
    cve_product = row["cve_product"]
    description = row["description"] or ""

    pairs = sorted(packages.get(cve_id, ()))  # by (ecosystem, name)
    shown = [
        {"ecosystem": eco, "name": name} for eco, name in pairs[:PACKAGES_MAX]
    ]
    package_names = [name for _eco, name in pairs]

    if kev_vendor:
        prod = f"{kev_vendor} {kev_product or ''}".strip()
    else:
        prod = f"{cve_vendor or ''} {cve_product or ''}".replace("_", " ").strip()
    cpe = None
    if cve_vendor and cve_product:
        cpe = f"{cve_vendor}:{cve_product}"
    kind, hit = places.place(prod, package_names, description, cpe=cpe)

    name = places.product_name(
        kev_vendor, kev_product, cve_vendor, cve_product
    )
    if name.lower().startswith("no product") and hit:
        # the place hit names it: a Maven name without its group
        name = hit.split(":")[-1]
        name = name[:1].upper() + name[1:]

    product = _product_of(
        (listed or {}).get(cve_id, ()), cve_vendor, cve_product, name
    )
    if product and same_of:
        # a member of a `same` group gives the group's id, as the
        # products search does
        product = same_of.get(product, product)

    weakness = weaknesses.get(cve_id)
    return {
        "cve": cve_id,
        "priority": PRIORITIES[index],
        "name": utf8_safe(name),
        "product": utf8_safe(product) if product else None,
        "kind": kind,
        "way": way_of(cvss),
        "packages": shown,
        "packages_total": len(pairs),
        "can": can_of(weakness, does),
        "weakness": utf8_safe(weakness) if weakness else None,
        "cvss": score,
        "epss": round(epss, 4),
        "kev_added": row["kev_added"],
        "exploit": True if exploits.get(cve_id) else None,
        "description": utf8_safe(description)[:DESCRIPTION_MAX],
    }


# ---------------------------------------------------------------- the periods

def compute_period(conn, period, *, places, does, plugins=None,
                   same_of=None):
    """The overview answer of one period, computed from the snapshot.
    One pass over the window; the heavy per-CVE work (place, name,
    packages, way, product) only for the "first" and "next" entries.
    `same_of` is the joined map of the environment data: a product id
    that stands in a `same` group answers with the group's id."""
    if period not in PERIOD_DAYS:
        raise ValueError(f"unknown period {period!r}")
    start = _window_start(conn, period)
    since = start[:10] if start else None  # the answer names the day

    counts = {name: 0 for name in PRIORITIES}
    unscored = 0
    scored = []  # (priority index, -epss, row, score, epss, cvss)
    if start is not None:
        for row in store.window_rows(conn, start):
            cvss = selected_cvss(row["metrics"], DEFAULT_CVSS_VERSION)
            score = cvss.get("score") if cvss else None
            attacked = bool(cvss) and bool(
                is_attacked(cvss, DEFAULT_CVSS_VERSION)
            )
            raw_epss = row["epss"]
            numeric = isinstance(raw_epss, (int, float))
            epss = raw_epss if numeric else 0.0  # shown as 0.0 when absent
            # the raw value goes to the rules: a missing EPSS score is
            # Unscored, exactly as POST /score passes it
            priority, _reason = prioritize(
                row["kev_added"] is not None,
                attacked,
                score,
                raw_epss if numeric else None,
                cvss_threshold=DEFAULT_CVSS_THRESHOLD,
                epss_threshold=DEFAULT_EPSS_THRESHOLD,
            )
            if priority not in counts:
                unscored += 1  # "Unscored": no priority to show
                continue
            counts[priority] += 1
            scored.append(
                (PRIORITIES.index(priority), -epss, row, score, epss, cvss)
            )
    scored.sort(key=lambda item: (item[0], item[1], item[2]["id"]))

    # "first": every P1+ and P1, P1+ first, then EPSS high to low
    top = [item for item in scored if item[0] <= 1]
    first_total = len(top)
    shown_top = top[:FIRST_MAX]
    first_ids = [item[2]["id"] for item in shown_top]

    # "next": the P2 CVEs that lead, the ones CISA itself calls
    # automatable with total impact. "Leads" is decided only by
    # `facts.leads`, asked through `facts.lead_map` once for the P2 ids
    # (the window rows are never rejected, so every id is asked as
    # "ok"); an estimate from the CVSS vector never leads. The order is
    # EPSS high to low, then id, as in "first".
    p2 = [item for item in scored if item[0] == 2]
    p2_ids = [item[2]["id"] for item in p2]
    leads = facts.lead_map(
        conn, p2_ids,
        [{"cve": cve_id, "status": "ok"} for cve_id in p2_ids],
        plugins,
    ) if p2_ids else {}
    leading = [item for item in p2 if leads.get(item[2]["id"])]
    next_total = len(leading)
    shown_next = leading[:NEXT_MAX]
    next_ids = [item[2]["id"] for item in shown_next]

    # the batch lookups run once for the ids of "first" and "next"
    # together, never twice: one batch query for all the ids, never one
    # per CVE
    shown_ids = first_ids + next_ids
    weaknesses = _first_values(conn, shown_ids, plugins, "weakness")
    # the exploit fact for these CVEs: one batch query for all the ids,
    # never one per CVE (the facts are loaded once, as the weaknesses are)
    exploits = _first_values(conn, shown_ids, plugins, "exploit")
    packages = store.records(conn, "packages", shown_ids) if shown_ids else {}
    # the products the snapshot names for these CVEs: one batch query for
    # all the ids, never one per CVE
    listed = store.products_of_cves(conn, shown_ids) if shown_ids else {}
    first = [
        _first_entry(row, index, score, epss, cvss, places, does,
                     weaknesses, exploits, packages, listed, same_of)
        for index, _neg_epss, row, score, epss, cvss in shown_top
    ]
    # "next" entries: the same shape as the "first" entries, priority P2
    next_entries = [
        _first_entry(row, index, score, epss, cvss, places, does,
                     weaknesses, exploits, packages, listed, same_of)
        for index, _neg_epss, row, score, epss, cvss in shown_next
    ]

    # "dots": the others, bucketed by (priority, CVSS*10, cube root EPSS)
    buckets = {}
    for index, _neg_epss, _row, score, epss, _cvss in scored:
        if index > 1:
            key = (
                index,
                round((score or 0) * 10),
                round(epss ** (1 / 3) * 220),
            )
            buckets[key] = buckets.get(key, 0) + 1
    dots = [[*key, count] for key, count in buckets.items()]

    return {
        "period": period,
        "since": since,
        "total": len(scored) + unscored,
        "unscored": unscored,
        "counts": counts,
        "first_total": first_total,
        "first": first,
        "next_total": next_total,
        "next": next_entries,
        "dots": dots,
    }


def build_overviews(conn, *, places, does, plugins=None, same_of=None,
                    log=None):
    """Compute all four periods and store them in the snapshot; the
    refresh calls this once, at the end of the build, and the four
    answers are committed together here. Returns {period: answer}."""
    log = log if log is not None else (lambda message: None)
    answers = {}
    for period in PERIODS:
        answer = compute_period(
            conn, period, places=places, does=does, plugins=plugins,
            same_of=same_of,
        )
        store.store_overview(conn, period, answer)
        answers[period] = answer
        log(
            f"overview {period}: {answer['total']} cves, "
            f"{answer['first_total']} first"
        )
    conn.commit()
    return answers


def usable_stored(answer):
    """Whether a stored overview answer can be served as it is. None is
    not; nor is an answer stored before the "next" keys existed (an
    answer without the "next" key), even when it has no first entry; nor
    is an answer stored before the product field existed (its first
    entries carry no "product" key) or before the exploit field existed
    (no "exploit" key). Those are computed again rather than served. An
    answer with every key, and no first entry, names nothing old, so it
    is served."""
    if answer is None:
        return False
    if not isinstance(answer, dict):
        return False  # nothing carries the keys: an answer from before them
    if "next" not in answer:
        return False
    first = answer.get("first")
    if not isinstance(first, list) or not first:
        return True
    entry = first[0]
    return (
        isinstance(entry, dict)
        and "product" in entry
        and "exploit" in entry
    )
