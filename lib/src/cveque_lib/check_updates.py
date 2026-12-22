"""check-updates: the repair rule is checked against itself, from the rows.

The lookup says an update "repairs N of M". This check looks each one up
again: it takes the advised version, judges every affected CVE's rows at it
from the snapshot, and counts the CVEs that are really gone and the ones
that are really a maybe. The gone CVEs must be exactly the N counted, the
maybes exactly the M, and N + M must be at most M. A mismatch means the
answer would reassure wrongly, so it is a failure. The advised version must
also never be older than the version the answer judges (the version the
product forms complete the given one to, when they complete it): advice
older than what a person runs would tell them to step back.

The counting here is the slow, plain way - judge every row at the advised
version - so it does not trust the fast difference array of the lookup; it
re-derives the truth from the rows.

    python -m cveque_lib check-updates [--data-dir DIR] [--limit N] [--all]
"""

import sqlite3

from . import environment, service, store, versions


def _versions_of(conn, number, want):
    """Up to `want` version texts to look a product up at: the ends and the
    exact versions of its rows, so some of them land inside a range."""
    columns = "version, end"
    sql = f"SELECT {columns} FROM affects WHERE product = ? LIMIT 400"
    seen = []
    found = set()
    for version_text, end in conn.execute(sql, (number,)):
        for value in (version_text, end):
            if not isinstance(value, str):
                continue
            text = value.strip()
            if not text or text in ("*", "-") or text in found:
                continue
            found.add(text)
            seen.append(text)
        if len(seen) >= want:
            break
    return seen[:want]


def _rejudge_count(rows_by_cve, affected, advised_version, later_than):
    """(gone, maybe) of the affected CVEs at the advised version, judged
    row by row from the rows. `later_than` True means the version is just
    past the advised one, so an inclusive end at it does not hold it."""
    text = versions.normalize_version(advised_version)
    gone = 0
    maybe = 0
    for entry in affected:
        rows = rows_by_cve.get(entry["cve"], [])
        precise = service._exact_versions(rows)
        best = None
        for row in rows:
            if (
                later_than
                and row.get("end") == advised_version
                and row.get("end_incl")
            ):
                judged = versions.judge({**row, "end_incl": 0}, text, precise)
            else:
                judged = versions.judge(row, text, precise)
            best = judged if best is None else versions.better(best, judged)
        verdict = versions.NO if best is None else best.verdict
        if verdict == versions.NO:
            gone += 1
        elif verdict == versions.MAYBE:
            maybe += 1
    return gone, maybe


def check_one(conn, product_id, version, version_forms=None):
    """Look one product up at one version and verify its update and near.
    Returns (ok, detail); detail is None when it is fine.

    The advice must never be older than the version the answer judges: the
    version the forms complete the given one to when they complete it, the
    given version otherwise. An advised version below it would tell a person
    to step back, so it fails the check however the counting went.
    """
    numbers = store.lookup_product_numbers(conn, [product_id])
    number = numbers.get(product_id)
    if number is None:
        return True, None  # unknown product: nothing to look up
    systems = [{"ref": "t", "products": [product_id], "version": version}]
    answer = service.lookup(
        conn, systems, cvss_threshold=6.0, epss_threshold=0.2, cvss_version=3,
        version_forms=version_forms,
    )
    system = answer["systems"][0]
    affected = system["affected"]
    judged_at = system.get("version_used")
    if judged_at is None:
        judged_at = version
    for field in ("update", "near"):
        advised = system[field]
        if advised is None:
            continue
        if (
            judged_at is not None
            and versions._compare(advised["version"], judged_at) == -1
        ):
            return False, (
                f"{product_id} at {version}: {field} advises "
                f"{advised['version']}, older than the version given "
                f"{judged_at}"
            )
        rows_by_cve = store.affects_by_cve(
            conn, [number], [entry["cve"] for entry in affected]
        )
        gone, maybe = _rejudge_count(
            rows_by_cve, affected, advised["version"], advised["later_than"]
        )
        if gone != advised["repairs"]:
            return False, (
                f"{product_id} at {version}: {field} {advised['version']} "
                f"claims {advised['repairs']} repairs, {gone} are gone"
            )
        if maybe != advised["maybe"]:
            return False, (
                f"{product_id} at {version}: {field} {advised['version']} "
                f"claims {advised['maybe']} maybes, {maybe} are"
            )
        if advised["repairs"] + advised["maybe"] > advised["of"]:
            return False, (
                f"{product_id} at {version}: {field} repairs + maybe is over "
                "of"
            )
    return True, None


def check(conn, product_ids, versions_per=3):
    """Check the given products at up to `versions_per` versions each.
    Returns (checked, failures); failures is [(product, version, detail)]."""
    failures = []
    checked = 0
    version_forms = environment.version_forms(environment.load_environment())
    nums_of = {}
    for product_id in product_ids:
        numbers = store.lookup_product_numbers(conn, [product_id])
        number = numbers.get(product_id)
        if number is None:
            continue
        nums_of[product_id] = number
    for product_id, number in nums_of.items():
        for version in _versions_of(conn, number, versions_per):
            ok, detail = check_one(conn, product_id, version, version_forms)
            checked += 1
            if not ok:
                failures.append((product_id, version, detail))
    return checked, failures