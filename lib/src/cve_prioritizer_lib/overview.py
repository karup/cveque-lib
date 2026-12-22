"""The first page's data: GET /overview.

A CVE counts when it was published, or added to CISA's list, in the 7, 30
or 365 days before the newest date of the snapshot (the newest published
or KEV-added date, not today: an old snapshot still shows something). The
priorities come from the core rules with the default thresholds, exactly
as POST /score works them out. ``first`` holds every P1+ and P1 (P1+
first, then EPSS from high to low, at most 1,000; ``first_total`` gives
the full number); ``dots`` holds the others as
[index, CVSS*10, round(cube root of EPSS * 220), count].

The kind, the name, the way, the packages and the plain words come from
the environment data (places, does) and the snapshot itself: the packages
from the record kind "packages", whatever plugin delivered them, and the
weakness from the fact "weakness", whatever plugin answered it. Nothing
here names a plugin.

Computed at the end of a refresh for all three periods and stored in the
snapshot (``store.store_overview``); ``Library.overview`` answers from the
stored data, and computes once for a snapshot that has none.
"""

import json
import re
from datetime import datetime, timedelta, timezone

from . import facts, store
from .config import (
    DEFAULT_CVSS_THRESHOLD,
    DEFAULT_EPSS_THRESHOLD,
    DEFAULT_CVSS_VERSION,
)
from .places import Places
from .rules import is_attacked, prioritize, select_cvss
from .service import utf8_safe

PERIODS = ("week", "month", "year")
PERIOD_DAYS = {"week": 7, "month": 30, "year": 365}

# The priorities, most urgent first; "Unscored" is not one of them.
PRIORITIES = ("P1+", "P1", "P2", "P3", "P4")

FIRST_MAX = 1000  # the contract: at most 1,000 in "first"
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


def _select_cvss(metrics_json):
    """The CVSS of one CVE the way the library selects it, or None."""
    if not metrics_json:
        return None
    try:
        return select_cvss(json.loads(metrics_json), DEFAULT_CVSS_VERSION)
    except (ValueError, TypeError, AttributeError, KeyError):
        return None


def way_of(cvss):
    """The way in a CVSS vector describes: direct, account, click, open,
    near, in, or none when there is no usable vector. Local or physical:
    in, with a click open; adjacent: near; network: click when someone
    has to click, direct with no account, else account."""
    if not isinstance(cvss, dict):
        return "none"
    vector = cvss.get("vector")
    if not isinstance(vector, str):
        return "none"
    metrics = {}
    for part in vector.split("/"):
        key, sep, value = part.partition(":")
        if sep and key and value:
            metrics[key.strip().upper()] = value.strip().upper()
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


def _weakness_map(conn, ids, plugins):
    """{cve: weakness text} for these ids, from the fact "weakness": the
    first candidate with a value wins, whatever plugin answered it."""
    ids = list(ids)
    if not ids:
        return {}
    candidates = facts.fact_candidates(conn, plugins)
    full_ids = list(candidates.get("weakness", ()))
    numbers = store.resolve_metric_nums(conn, full_ids)
    raw = store.lookup_extra_values(conn, ids, numbers.values())
    out = {}
    for cve_id, values in raw.items():
        for full in full_ids:  # the decision order
            number = numbers.get(full)
            if number is not None and values.get(number) is not None:
                out[cve_id] = values[number]
                break
    return out


def _first_entry(row, index, score, epss, cvss, places, does,
                 weaknesses, packages):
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

    weakness = weaknesses.get(cve_id)
    return {
        "cve": cve_id,
        "priority": PRIORITIES[index],
        "name": utf8_safe(name),
        "kind": kind,
        "way": way_of(cvss),
        "packages": shown,
        "packages_total": len(pairs),
        "can": can_of(weakness, does),
        "weakness": utf8_safe(weakness) if weakness else None,
        "cvss": score,
        "epss": round(epss, 4),
        "kev_added": row["kev_added"],
        "description": utf8_safe(description)[:DESCRIPTION_MAX],
    }


# ---------------------------------------------------------------- the periods

def compute_period(conn, period, *, places, does, plugins=None):
    """The overview answer of one period, computed from the snapshot.
    One pass over the window; the heavy per-CVE work (place, name,
    packages, way) only for the "first" entries."""
    if period not in PERIOD_DAYS:
        raise ValueError(f"unknown period {period!r}")
    days = PERIOD_DAYS[period]

    anchor = store.snapshot_anchor(conn)
    anchor_date = _anchor_date(anchor) if anchor else None
    since = None
    if anchor_date is not None:
        since = (anchor_date - timedelta(days=days)).date().isoformat()

    counts = {name: 0 for name in PRIORITIES}
    unscored = 0
    scored = []  # (priority index, -epss, row, score, epss, cvss)
    if since is not None:
        for row in store.window_rows(conn, since):
            cvss = _select_cvss(row["metrics"])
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
    weaknesses = _weakness_map(conn, first_ids, plugins)
    packages = store.records(conn, "packages", first_ids) if first_ids else {}
    first = [
        _first_entry(row, index, score, epss, cvss, places, does,
                     weaknesses, packages)
        for index, _neg_epss, row, score, epss, cvss in shown_top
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
        "dots": dots,
    }


def build_overviews(conn, *, places, does, plugins=None, log=None):
    """Compute all three periods and store them in the snapshot; the
    refresh calls this once, at the end of the build, and the three
    answers are committed together here. Returns {period: answer}."""
    log = log if log is not None else (lambda message: None)
    answers = {}
    for period in PERIODS:
        answer = compute_period(
            conn, period, places=places, does=does, plugins=plugins,
        )
        store.store_overview(conn, period, answer)
        answers[period] = answer
        log(
            f"overview {period}: {answer['total']} cves, "
            f"{answer['first_total']} first"
        )
    conn.commit()
    return answers
