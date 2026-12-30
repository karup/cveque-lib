"""The test cases of the export: cases.json.

2,000 priorities, 2,000 version cases (comparisons and range decisions)
and 300 update cases (the update and the near of one system), each with
its input and its expected answer. Another developer implements the
priority, the version comparison and the update answer in JavaScript
from cases.json and docs/data-files.md alone; the expected answers come
from the library that works today (the priority rules in rules.py,
versions.judge and service._update_answers), so a correct implementation
agrees with every case.

The cases are chosen with a fixed seed (SEED) from real values of the
snapshot and from constructed edges; the same snapshot always gives the
same file. The odd ones come first: the structural edges of the rules,
then the real values.
"""

import json
import random
from pathlib import Path

from . import service, store, versions
from .config import DEFAULT_CVSS_THRESHOLD, DEFAULT_CVSS_VERSION, DEFAULT_EPSS_THRESHOLD
from .rules import prioritize

SEED = 27
PRIORITY_COUNT = 2000
COMPARISON_COUNT = 1000
JUDGEMENT_COUNT = 1000
UPDATE_COUNT = 300

# The search cases ship beside the code: each word with the
# first entry the library search must give, or null with a why.
_SEARCH_CASES = Path(__file__).resolve().parent / "search_cases.json"

# Every edge of the thresholds, missing scores and KEV, for the priority
# cases: the CVSS around 6.0, the EPSS around 0.2 and around the two
# percent edges of the reason text, with and without KEV, with and
# without an exploited vector.
_CVSS_VALUES = [None, 0.0, 0.1, 5.9, 6.0, 6.1, 9.9, 10.0]
_EPSS_VALUES = [
    None, 0.0, 0.00009, 0.0001, 0.00999, 0.01, 0.19, 0.19999,
    0.2, 0.20001, 0.21, 0.99999, 0.999999, 1.0,
]

# Comparison pairs that are odd on purpose: the ones that must not raise
# and must not answer 0 or 1 by accident.
_ODD_COMPARISONS = [
    ("", "1.0"), ("1.0", ""), ("", ""), ("*", "1.0"), ("1.0", "*"),
    ("*", "*"), ("-", "1.0"), ("1.0", "-"), ("-", "-"), ("0", ""),
    ("1.0", "1.0"), (" 1.0 ", "1.0"), ("1.0", "1.0 "),
    ("v1.0", "1.0"), ("1.0", "v1.0"), ("v", "1"), ("1", "v1"),
    ("9", "10"), ("10", "9"),          # a number, not a text
    ("01", "1"), ("1", "01"),          # leading zeros
    ("1.0", "1.0.0"), ("1.0.0.1", "1.0"), ("1", "1.0.0"),
    ("1a", "1b"), ("1b", "1a"), ("1", "1a"), ("1a", "1"),
    ("a1", "b1"), ("b1", "a1"), ("a1", "a2"), ("a2", "a1"),
    ("a", "1"), ("1", "a"),
    ("1!", "1.0"), ("1.0", "1!"),
    ("1..0", "1.0"), ("1_0", "1.0"), ("1-0", "1.0"), ("1+0", "1.0"),
    ("1~0", "1.0"), ("(1)", "1.0"), ("1\\0", "1.0"), ("1.0\\", "1.0"),
    ("9" * 4301, "1"), ("1", "9" * 4301),   # more digits than int() takes
    ("9" * 4300, "1"),                      # exactly the limit
    ("1.0", "1.٠"),                         # a digit that is not ASCII
    ("1.0", "1.0!"), ("1!0", "1.0"),
]

# Comparison pairs that walk every rule of the comparison, in order.
_RULE_COMPARISONS = [
    ("1.1", "1.2"), ("1.2", "1.1"),
    ("2.0", "10.0"), ("10.0", "2.0"),      # numbers, not texts
    ("1.0.0", "1.0.0.0.0"),                # padding with 0
    ("1.0.1", "1.0"), ("1.0", "1.0.1"),
    ("0.1", "0.2"), ("10.0", "9.9"),
    ("1b", "1a"), ("a2", "a1"), ("rc1", "rc2"), ("rc2", "rc1"),
    ("1.0-rc1", "1.0-rc2"),
    ("x86", "x64"),                        # same letters: the numbers decide
    ("1.0", "1.0.0.0.1"),
    ("0", "0"), ("0.0", "0"),
    ("1.2.3.4.5", "1.2.3"),
    ("1.0", "2"), ("2", "1.0"),
    ("1.0", "1.0-a"),                      # a letter token vs a number
]


def _search_cases():
    """The search cases, as they ship: the word and the first
    entry the library search must give (null with a why when the word has
    no honest answer)."""
    data = json.loads(_SEARCH_CASES.read_text(encoding="utf-8"))
    cases = data.get("cases")
    return cases if isinstance(cases, list) else []


# The search order cases: names of makers and of products, and queries of
# maker and product, answered by the product search on this snapshot
# (store.search_products says the order). A small snapshot without the
# rows of a query simply answers fewer hits; it never breaks the cases.
_SEARCH_ORDER_LIMIT = 10
_SEARCH_ORDER_QUERIES = [
    "mikrotik", "canonical", "juniper", "linksys", "checkpoint",
    "axis", "git", "curl", "vlc", "oracle", "microsoft",
    "oracle virtualbox", "fortinet fortios", "arista networks",
    "juniper networks", "red hat openshift", "linux kernel",
    "canonical ubuntu", "apache http server", "veeam backup and replication",
    "check point gateway", "d-link dir-815", "docker desktop", "php group php",
    "microsoft project",
]


def _search_order_cases(conn, joined):
    return [
        {
            "query": query,
            "hits": store.search_products(
                conn, query, limit=_SEARCH_ORDER_LIMIT, joined=joined
            ),
        }
        for query in _SEARCH_ORDER_QUERIES
    ]


def build(conn):
    """The cases dict; the same snapshot always gives the same file."""
    from . import environment as environment_module

    rng = random.Random(SEED)
    # The joined groups of the environment file and of the snapshot's
    # spelling table, merged and read once here: the search and the update
    # cases answer with them, the way the API does.
    joined = environment_module.joined_maps(
        environment_module.load_environment(), store.load_spelling(conn)
    )
    return {
        "format": 1,
        "seed": SEED,
        "priorities": {
            "cvss_threshold": DEFAULT_CVSS_THRESHOLD,
            "epss_threshold": DEFAULT_EPSS_THRESHOLD,
            "cases": _priority_cases(conn, rng),
        },
        "versions": {
            "comparisons": _comparison_cases(conn, rng),
            "judgements": _judgement_cases(conn, rng),
        },
        "updates": {
            "cases": _update_cases(conn, rng, joined["same_of"])
        },
        "search": {"cases": _search_cases()},
        "search_order": {"cases": _search_order_cases(conn, joined)},
        "joined": _joined_cases(conn, joined),
    }


# The joined products: the search groups the names of one `same`
# group into one hit, and a lookup widens a system's products by its group.
# These cases pin both, computed from the snapshot with the shipped joined
# groups, so another implementation agrees with the library.
_JOINED_SEARCH_QUERIES = ["sudo", "nginx", "todd_miller", "curl", "firefox"]
_JOINED_WIDEN_SYSTEMS = [
    ["todd_miller:sudo"],          # a `same` member widens to the group
    ["sudo_project:sudo"],         # the group id, both ways
    ["haxx:curl"],                 # a one-name group
    ["mozilla:firefox_esr"],       # a `see` id widens one way, capped
    ["mozilla:firefox"],           # a `see` target does not widen
    ["f5:nginx", "apache:log4j"],  # a joined and an unjoined product
]


def _joined_cases(conn, joined):
    """The joined cases: the grouped search of a few words and the widened
    products of a few systems. Both come from the merged joined groups,
    the file's and the snapshot's spelling table's."""
    search = []
    for query in _JOINED_SEARCH_QUERIES:
        search.append({
            "query": query,
            "hits": store.search_products(
                conn, query, limit=10, joined=joined
            ),
        })
    widen = []
    for products in _JOINED_WIDEN_SYSTEMS:
        normal, see = service._widen_products(
            products, joined["same_of"], joined["members"], joined["see_of"]
        )
        widen.append({"products": products, "normal": normal, "see": see})
    return {"search": search, "widen": widen}


# ---------------------------------------------------------------- priorities

def _priority_case(kev, attacked, cvss, epss):
    priority, reason = prioritize(
        kev, attacked, cvss, epss,
        cvss_threshold=DEFAULT_CVSS_THRESHOLD,
        epss_threshold=DEFAULT_EPSS_THRESHOLD,
    )
    return {
        "kev": kev, "attacked": attacked, "cvss": cvss, "epss": epss,
        "priority": priority, "reason": reason,
    }


def _real_priority_pool(conn, rng):
    """(in KEV, CVSS score, EPSS score) of real CVEs, chosen with the
    fixed seed; empty when the snapshot names no EPSS score."""
    rows = conn.execute("SELECT id, score FROM epss ORDER BY id").fetchall()
    if not rows:
        return []
    picked = rng.sample(rows, min(300, len(rows)))
    cves = store.lookup_cves(conn, [row[0] for row in picked])
    kev_ids = {row[0] for row in conn.execute("SELECT id FROM kev")}
    pool = []
    for cve_id, epss_score in picked:
        cve_row = cves.get(cve_id)
        cvss = None
        if cve_row is not None:
            cvss = service.selected_cvss(
                cve_row.get("metrics"), DEFAULT_CVSS_VERSION
            )
        pool.append((
            cve_id in kev_ids,
            cvss.get("score") if cvss else None,
            epss_score,
        ))
    return pool


def _priority_cases(conn, rng):
    cases = []
    # every edge of the thresholds, missing scores and KEV first
    for cvss in _CVSS_VALUES:
        for epss in _EPSS_VALUES:
            for kev in (False, True):
                for attacked in (False, True):
                    cases.append(_priority_case(kev, attacked, cvss, epss))
    # then real values and random ones, with the fixed seed
    real = _real_priority_pool(conn, rng)
    while len(cases) < PRIORITY_COUNT:
        if real and rng.random() < 0.5:
            kev, cvss, epss = rng.choice(real)
            cases.append(_priority_case(kev, False, cvss, epss))
        else:
            cvss = (
                None if rng.random() < 0.1
                else round(rng.uniform(0.0, 10.0), 1)
            )
            epss = (
                None if rng.random() < 0.1
                else round(rng.uniform(0.0, 1.0), 5)
            )
            cases.append(_priority_case(
                rng.random() < 0.15, rng.random() < 0.05, cvss, epss,
            ))
    return cases[:PRIORITY_COUNT]


# ---------------------------------------------------------------- versions

def _comparison_cases(conn, rng):
    cases = [
        {"a": a, "b": b, "result": versions.compare_versions(a, b)}
        for a, b in _ODD_COMPARISONS + _RULE_COMPARISONS
    ]
    pool = _real_version_pool(conn, rng)
    while len(cases) < COMPARISON_COUNT:
        if pool and rng.random() < 0.7:
            a, b = rng.choice(pool), rng.choice(pool)
        else:
            a, b = _random_version(rng), _random_version(rng)
        cases.append({"a": a, "b": b, "result": versions.compare_versions(a, b)})
    return cases[:COMPARISON_COUNT]


def _real_version_pool(conn, rng):
    """Real version texts of the snapshot, sorted, chosen with the fixed
    seed; empty when the snapshot has no product rows."""
    nums = [num for num, _pid, _cves in store.iter_products(conn)]
    if not nums:
        return []
    picked = rng.sample(nums, min(150, len(nums)))
    pool = set()
    for row in store.iter_affects(conn, picked):
        for field in ("version", "version_update", "start", "end"):
            value = row[field]
            if isinstance(value, str):
                text = value.strip()
                if text and text != "-":
                    pool.add(text)
    return sorted(pool)


_ROW_FIELDS = ("version", "version_update", "start", "end")


def _row(version="-", update="", start="", start_incl=0, end="", end_incl=0,
         platform=0):
    """One affects row as the p/ files hold it."""
    return {
        "version": version, "version_update": update, "start": start,
        "start_incl": start_incl, "end": end, "end_incl": end_incl,
        "platform": platform,
    }


# The structural cases of judge(): every rule and its order, the odd ones
# first. (row, the version text the user gave, or None for none).
_STRUCTURAL_JUDGEMENTS = [
    # no version information, every version, an exact version
    (_row(version="-"), "1.0"),
    (_row(version="-"), None),
    (_row(version=""), "9.9"),
    (_row(version=""), None),
    (_row(version=""), "abc"),           # every version wins over odd texts
    # task 109: the two kinds a "*" CPE match becomes - an old record
    # (a CVE id below 2018) names no versions, so its row is "-" (a
    # maybe); a new record means every version, its row is "" (an
    # affected), for the same version the user gave
    (_row(version="-"), "4.98"),
    (_row(version=""), "4.98"),
    # the release line: a "7.0" CPE on redhat:enterprise_linux (and a
    # "12.0" on debian:debian_linux) is the release line, so the stored
    # row is "7" and "12"; judged against the line's own versions it is
    # affected, against a version above the line a maybe, against the
    # next line not affected
    (_row(version="7"), "7"),
    (_row(version="7"), "7.0"),
    (_row(version="7"), "7.9"),
    (_row(version="7"), "8.1"),
    (_row(version="12"), "12"),
    (_row(version="12"), "12.0"),
    (_row(version="12"), "12.5"),
    (_row(version="1.2.3"), "1.2.3"),
    (_row(version="1.2.3"), None),
    (_row(version="1.2.3"), "abc"),      # not comparable: maybe-version
    (_row(version="1.2.3"), " v1.2.3 "),  # normalised to the exact text
    # platform, update, and the order between them
    (_row(version="1.2.3", platform=1), "1.2.3"),   # maybe-platform
    (_row(version="9.9", platform=1), "1.2.3"),     # outside wins: no
    (_row(version="1.2.3", update="u2"), "1.2.3"),  # maybe-update
    (_row(version="1.2.3", update="u2"), "1.2.3u2"),  # ends with: affected
    (_row(version="1.2.3", update="u2"), None),     # maybe-update
    (_row(version="1.2.3", update="u2", platform=1), "1.2.3"),  # platform first
    (_row(version="-", platform=1), "1.0"),         # platform before inside
    (_row(version="", platform=1), "1.0"),          # platform before affected
    # ranges: inside, on a limit, outside, and the limits that do not compare
    (_row(version="1.0", start="1.0", start_incl=1, end="2.0", end_incl=1),
     "1.5"),
    (_row(version="1.0", start="1.0", start_incl=1, end="2.0", end_incl=1),
     "1.0"),
    (_row(version="1.0", start="1.0", start_incl=1, end="2.0", end_incl=1),
     "2.0"),
    (_row(version="1.0", start="1.0", start_incl=1, end="2.0", end_incl=0),
     "2.0"),                                    # exclusive end: outside
    (_row(version="1.0", start="1.0", start_incl=1, end="2.0", end_incl=0),
     "1.5"),                                    # fixed_in 2.0
    (_row(version="1.0", start="1.0", start_incl=0, end=""), "1.0"),
    (_row(version="1.0", start="", end="2.0", end_incl=1), "1.0"),
    (_row(version="1.0", start="", end="2.0", end_incl=0), "1.0"),  # fixed_in
    (_row(version="1.0", start="", end="0.5", end_incl=0), "1.0"),  # outside
    (_row(version="1.0", start="2.0", start_incl=1), "1.0"),        # above
    (_row(version="1.0", start="abc", start_incl=1), "1.0"),        # maybe
    (_row(version="1.0", start="1.0", start_incl=1), "xyz"),        # maybe
    (_row(version="1.0", start="", end="2.0", end_incl=0), "xyz"),  # maybe, no fix
    (_row(version="1.0", start="", end="2.0", end_incl=0, platform=1),
     "1.0"),                                             # maybe, fixed_in
    # the range decides; the version field of the row names nothing here
    (_row(version="1.2.3", start="1.0", start_incl=1, end="2.0", end_incl=1),
     "1.5"),
    # no version and a range: the range decides, so maybe-version
    (_row(version="", start="1.0", start_incl=1, end="2.0", end_incl=1), None),
    (_row(version="-", start="1.0", start_incl=1), None),
    # task 126: a package version ("2.4.52-1ubuntu4"): the part from the
    # hyphen on is the number of the package, not of the program, so an
    # row that holds the version it packages cannot say "not affected"
    (_row(version="*", start="2.4.0", start_incl=1, end="2.4.52", end_incl=1),
     "2.4.52-1ubuntu4"),                              # maybe, reason update
    (_row(version="*", start="2.4.0", start_incl=1, end="2.4.52", end_incl=0),
     "2.4.52-1ubuntu4"),                              # exclusive end: no
    (_row(version="*", start="2.4.0", start_incl=1, end="2.4.52", end_incl=1,
          platform=1), "2.4.52-1ubuntu4"),            # platform first
    (_row(version="2.4.52"), "2.4.52-1ubuntu4"),      # exact row: maybe, reason update
    (_row(version="*", start="8.9", start_incl=1, end="8.9p1", end_incl=1),
     "8.9p1-3ubuntu0.6"),                             # base+patch, maybe
    (_row(version="*", start="2.4.0", start_incl=1, end="2.4.52", end_incl=1),
     "2.4.52"),                                       # affected as before
    (_row(version="*", start="13.1", start_incl=1, end="13.1-49.15",
          end_incl=0), "13.1-51.15"),                 # its maker's hyphen: no
    (_row(version="*", start="7.1", start_incl=1, end="7.1.1-42962",
          end_incl=0), "7.1-42661"),                  # another base: maybe
    (_row(version="*", start="2023", start_incl=1, end="2024", end_incl=1),
     "2024-10-05"),                                   # a date, no package
]


def _judgement_case(row, version):
    judgement = versions.judge(row, versions.normalize_version(version))
    return {
        "version": version,
        "row": {
            "version": row["version"],
            "version_update": row["version_update"],
            "start": row["start"],
            "start_incl": bool(row["start_incl"]),
            "end": row["end"],
            "end_incl": bool(row["end_incl"]),
            "platform": bool(row["platform"]),
        },
        "verdict": judgement.verdict,
        "why": judgement.why,
        "fixed_in": judgement.fixed_in,
        "last_affected": judgement.last_affected,
    }


def _random_version(rng):
    """A version-like text, built with the fixed seed."""
    parts = [str(rng.randint(0, 30)) for _ in range(rng.randint(1, 4))]
    text = ".".join(parts)
    roll = rng.random()
    if roll < 0.1:
        text += "rc" + str(rng.randint(1, 3))
    elif roll < 0.15:
        text = "v" + text
    elif roll < 0.2:
        text = rng.choice(["", "*", "-", " ", text + "!"])
    return text


def _random_row(rng):
    """An affects row of odd shapes, built with the fixed seed."""
    return _row(
        version=rng.choice(["", "-", "1.0", "2.3.4", "1.0.1",
                            _random_version(rng)]),
        update=rng.choice(["", "", "u1", "2"]),
        start=rng.choice(["", "", "1.0", "2.0", _random_version(rng)]),
        start_incl=rng.randint(0, 1),
        end=rng.choice(["", "", "2.0", "5.0", _random_version(rng)]),
        end_incl=rng.randint(0, 1),
        platform=rng.randint(0, 1),
    )


def _random_user_version(rng):
    roll = rng.random()
    if roll < 0.1:
        return None
    if roll < 0.15:
        return rng.choice(["abc", "", " ", "v", "1!"])
    return rng.choice(["1.0", "2.0", "1.5", "1.2.3", "0.9", "3.0",
                       _random_version(rng)])


def _real_rows(conn, rng):
    """Real affects rows (without the product), chosen with the fixed
    seed; empty when the snapshot has no product rows."""
    nums = [num for num, _pid, _cves in store.iter_products(conn)]
    if not nums:
        return []
    picked = rng.sample(nums, min(120, len(nums)))
    rows = []
    for row in store.iter_affects(conn, picked):
        rows.append({
            field: row[field] for field in _ROW_FIELDS
        } | {
            "start_incl": row["start_incl"],
            "end_incl": row["end_incl"],
            "platform": row["platform"],
        })
    return rows


def _judgement_cases(conn, rng):
    cases = [
        _judgement_case(row, version)
        for row, version in _STRUCTURAL_JUDGEMENTS
    ]
    real = _real_rows(conn, rng)
    pool = _real_version_pool(conn, rng)
    while len(cases) < JUDGEMENT_COUNT:
        if real and rng.random() < 0.7:
            row = rng.choice(real)
            roll = rng.random()
            if roll < 0.2:
                version = None
            elif roll < 0.6 and pool:
                version = rng.choice(pool)
            else:
                field = row["version"]
                version = field if isinstance(field, str) and field else None
            cases.append(_judgement_case(row, version))
        else:
            cases.append(
                _judgement_case(_random_row(rng), _random_user_version(rng))
            )
    return cases[:JUDGEMENT_COUNT]


# ---------------------------------------------------------------- updates

# The structural cases of the update answers, as the rows of the affected
# CVEs (the new rule judges the rows, never a bound alone). Each is
# ({cve: [row, ...]}, the version); the expected update and near come from
# the library's repair rule.
def _mkrow(cve, version="", update="", start="", start_incl=0, end="",
           end_incl=0, platform=0):
    """One affects row carrying its CVE, as the p/ files hold it."""
    return {
        "cve": cve, "version": version, "version_update": update,
        "start": start, "start_incl": start_incl, "end": end,
        "end_incl": end_incl, "platform": platform,
    }


_STRUCTURAL_ROW_CASES = [
    # no affected CVE at all: no update, no near
    ({}, "8.0.34"),
    # affected, but no bound (an exact version): no candidate at all
    ({"CVE-1": [_mkrow("CVE-1", version="8.0.34")]}, "8.0.34"),
    # one exclusive end: the fix is the candidate, later_than false
    ({"CVE-1": [_mkrow("CVE-1", start="8.0.0", start_incl=1,
                       end="8.0.45", end_incl=0)]}, "8.0.34"),
    # one inclusive end: the candidate is just past it, later_than true
    ({"CVE-1": [_mkrow("CVE-1", start="8.0.0", start_incl=1,
                       end="8.0.45", end_incl=1)]}, "8.0.34"),
    # two CVEs, one in the 8.0 line and one in 8.4: the update is the higher,
    # the near stays in the 8.0 line and repairs only the first
    ({"CVE-1": [_mkrow("CVE-1", start="8.0.0", start_incl=1,
                       end="8.0.45", end_incl=0)],
      "CVE-2": [_mkrow("CVE-2", start="8.0.0", start_incl=1,
                       end="8.4.0", end_incl=0)]}, "8.0.34"),
    # the near is null when it would equal the update
    ({"CVE-1": [_mkrow("CVE-1", start="9.0.0", start_incl=1,
                       end="9.0.1", end_incl=0)]}, "9.0.0"),
    # the near is null without a version
    ({"CVE-1": [_mkrow("CVE-1", start="8.0.0", start_incl=1,
                       end="8.0.45", end_incl=1)]}, None),
    # a CVE whose rows reach past every candidate is never repaired: the
    # update is null and the CVE counts in "of" only
    ({"CVE-1": [_mkrow("CVE-1", start="1.0", start_incl=1,
                       end="99.0", end_incl=0)],
      "CVE-2": [_mkrow("CVE-2", version="2.0")]}, "2.0"),
]


def _case_row(row):
    """One affects row as the p/ files hold it, with its CVE."""
    return {
        "cve": row["cve"],
        "version": row.get("version", ""),
        "version_update": row.get("version_update", ""),
        "start": row.get("start", ""),
        "start_incl": bool(row.get("start_incl")),
        "end": row.get("end", ""),
        "end_incl": bool(row.get("end_incl")),
        "platform": bool(row.get("platform")),
    }


def _update_case(rows_by_cve, version):
    """One update case: the rows of the affected CVEs and the version, with
    the expected update and near of the repair rule. `rows_by_cve` is
    {cve: [row, ...]} for the affected CVEs; the case stores the rows flat,
    each carrying its CVE, so another implementation can judge them. The
    expected answers are worked out over the rows alone (no product names:
    the stored rows carry none), so another implementation agrees with
    them from the stored rows."""
    text = versions.normalize_version(version)
    update, near, _repaired = service._repair_from_rows(
        rows_by_cve, len(rows_by_cve), text
    )
    rows = [
        _case_row(row)
        for cve in sorted(rows_by_cve)
        for row in rows_by_cve[cve]
    ]
    return {
        "version": version,
        "rows": rows,
        "update": update,
        "near": near,
    }


# The 13 products of the update/near table, each with its version and the
# CPE ids its environment product names; the case is computed over every
# id of the product, merged, as the table does. The first CPE id is the
# primary one.
_TABLE_PRODUCTS = [
    ("f5:nginx", "1.25.3", ["f5:nginx", "f5:nginx_open_source", "f5:nginx_plus"]),
    ("jenkins:jenkins", "2.426.2", ["jenkins:jenkins"]),
    ("gitlab:gitlab", "16.5.0", ["gitlab:gitlab"]),
    ("apache:log4j", "2.14.1", ["apache:log4j"]),
    ("atlassian:confluence", "8.5.3",
     ["atlassian:confluence_server", "atlassian:confluence_data_center",
      "atlassian:confluence"]),
    ("php:php", "8.1.20", ["php:php"]),
    ("apache:tomcat", "9.0.80", ["apache:tomcat"]),
    ("wordpress:wordpress", "6.4.1", ["wordpress:wordpress"]),
    ("docker:docker", "24.0.5",
     ["docker:docker", "mobyproject:moby", "docker:docker_desktop"]),
    ("haproxy:haproxy", "2.8.3", ["haproxy:haproxy"]),
    ("postgresql:postgresql", "15.3", ["postgresql:postgresql"]),
    ("oracle:mysql", "8.0.34",
     ["oracle:mysql", "oracle:mysql_server", "mysql:mysql"]),
    ("redis:redis", "7.0.11", ["redis:redis", "redislabs:redis"]),
]


def _update_cases(conn, rng, same_of):
    """The update cases: the structural ones first, then the 13 products
    of the table (each over every CPE id it names, merged), then real
    products of the snapshot, each with a version picked from the rows'
    own bounds. `same_of` is the merged joined map (the file's groups and
    the snapshot's spelling table's), so the per-name exact-version sets
    read the same groups the lookup reads."""
    cases = [
        _update_case(rows_by_cve, version)
        for rows_by_cve, version in _STRUCTURAL_ROW_CASES
    ]
    cases.extend(_table_cases(conn, same_of))
    products = _real_update_products(conn, rng)
    while len(cases) < UPDATE_COUNT:
        if not products:
            break
        product_id, rows = rng.choice(products)
        version = _update_version(rows, rng)
        # the rows of the one product read under the per-name rule: its own
        # name is its key in the exact-version sets
        key_by_num = {
            number: same_of.get(product_id, product_id)
            for number in {row["product"] for row in rows}
        }
        rows_by_cve = _affected_rows_by_cve(
            conn, rows, version, key_by_num
        )
        cases.append(_update_case(rows_by_cve, version))
    return cases[:UPDATE_COUNT]


def _table_cases(conn, same_of):
    """The 13 products of the table, each as one case over every CPE id
    the product names, at the version the table gives."""
    by_num = {num: product_id for num, product_id, _cves in store.iter_products(conn)}
    nums = {product_id: num for num, product_id in by_num.items()}
    cases = []
    for _primary, version, product_ids in _TABLE_PRODUCTS:
        numbers = [nums[pid] for pid in product_ids if pid in nums]
        # the rows of the ids of one product read under the per-name rule:
        # names of one `same` group share one exact-version set
        key_by_num = {
            nums[pid]: same_of.get(pid, pid)
            for pid in product_ids if pid in nums
        }
        rows = list(store.iter_affects(conn, numbers))
        rows_by_cve = _affected_rows_by_cve(conn, rows, version, key_by_num)
        cases.append(_update_case(rows_by_cve, version))
    return cases


def _real_update_products(conn, rng):
    """Real products with at least one bound, as (id, rows), chosen with
    the fixed seed. The rows are the affects rows of the product."""
    products = list(store.iter_products(conn))  # (num, id, cves)
    if not products:
        return []
    by_num = {num: product_id for num, product_id, _cves in products}
    nums = [num for num, _pid, _cves in products]
    picked = rng.sample(nums, min(120, len(nums)))
    by_product = {}
    for row in store.iter_affects(conn, picked):
        by_product.setdefault(row["product"], []).append(row)
    found = []
    for number, rows in by_product.items():
        if not any(_text(row["end"]) for row in rows):
            continue  # no bound at all
        product_id = by_num.get(number)
        if product_id:
            found.append((product_id, rows))
    return found


def _text(value):
    """A stored text field, or None when it names nothing."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _update_version(rows, rng):
    """A version for the case: the end of one real row (an inclusive end
    is a version the range names, an exclusive one the fix), or None now
    and then for the near-null-without-a-version shape. A version that is
    inside some range gives a non-empty affected list."""
    ends = [_text(row["end"]) for row in rows if _text(row["end"])]
    if not ends:
        return None
    if rng.random() < 0.1:
        return None
    return rng.choice(ends)


def _affected_rows_by_cve(conn, rows, version, key_by_num=None):
    """{cve: [row, ...]} for the affected CVEs of these rows at the version
    the case uses: judge each row, merge the rows of one CVE, keep every
    row of the affected ones, rejected CVEs left out. The repair rule
    judges these rows again at the candidate versions. The version is the
    normalised text the case gives (None for no version). The
    more-precise-exact exception reads the exact versions of the row's own
    product name (`key_by_num`, as in the lookup), so the rows a case
    holds are the ones the lookup would call affected."""
    text = versions.normalize_version(version)
    all_rows = {}
    for row in rows:
        all_rows.setdefault(row["cve"], []).append(row)
    best = {}
    for cve_id, cve_rows in all_rows.items():
        exacts = service._exact_versions(cve_rows, key_by_num)
        for row in cve_rows:
            judgement = versions.judge(
                row, text,
                exacts.get(service._row_exact_key(row, key_by_num)),
            )
            current = best.get(cve_id)
            best[cve_id] = (
                judgement if current is None else versions.better(current, judgement)
            )
    ids = list(best)
    statuses = store.lookup_statuses(conn, ids)
    out = {}
    for cve_id, judgement in best.items():
        if statuses.get(cve_id) == "rejected":
            continue
        if judgement.verdict == versions.AFFECTED:
            out[cve_id] = all_rows[cve_id]
    return out