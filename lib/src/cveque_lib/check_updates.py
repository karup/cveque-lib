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
re-derives the truth from the rows. It keeps its own plain judging, its own
next real version (from anywhere for the update, in the system's line for
the near), its own worse of the two judgements and its own own-count, so a
mistake in the lookup's repair functions is a failure here, not a
confirmation. For a sample of 100 lookups it also checks
`own` with a plain loop over all the rows of the product.

    python -m cveque_lib check-updates [--data-dir DIR] [--limit N] [--all]
"""

from . import environment, service, store, versions

# How many lookups the own-count is checked for (reading every row of a
# product is the slow part, so it is a sample).
OWN_SAMPLE = 100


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


def _rejudge_count(rows_by_cve, affected, advised_version, later_than,
                   key_by_num=None):
    """(gone, maybe) of the affected CVEs at the advised version, judged
    row by row from the rows - the slow, plain way the check trusts over
    the fast estimate of the lookup. `later_than` True means the version is
    just past the advised one, so an inclusive end at it does not hold it
    and an excluding start at it does. The more-precise-exact exception
    reads the exact versions of the row's own product name (`key_by_num`,
    as in the lookup), so the counts agree with the answer they check."""
    text = versions.normalize_version(advised_version)
    gone = 0
    maybe = 0
    for entry in affected:
        rows = rows_by_cve.get(entry["cve"], [])
        exacts = service._exact_versions(rows, key_by_num)
        best = None
        for row in rows:
            judged = versions.judge(
                row, text,
                exacts.get(service._row_exact_key(row, key_by_num)),
                past=later_than,
            )
            best = judged if best is None else versions.better(best, judged)
        verdict = versions.NO if best is None else best.verdict
        if verdict == versions.NO:
            gone += 1
        elif verdict == versions.MAYBE:
            maybe += 1
    return gone, maybe


def _next_real(texts, above, version, in_line):
    """The check's own next real version: the lowest version text above
    `above` that the rows of the product name; from anywhere, or in the
    version line of `version` when `in_line` (the near's next real version
    stays in its line); None when there is none."""
    best = None
    for text in texts:
        if versions._compare(text, above) != 1:
            continue
        if in_line:
            if not versions.same_version_line(text, version):
                continue
        elif versions.other_numbering(text, version):
            continue
        if best is None or versions._compare(text, best) == -1:
            best = text
    return best


def _worse(a, b):
    """The check's own worse of two (gone, maybe) judgements: the fewer
    gone, with its maybes; of two with the same gone, the more maybes."""
    if b[0] < a[0] or (b[0] == a[0] and b[1] > a[1]):
        return b
    return a


def _count_own(all_rows_by_cve, advised_version, later_than, nxt):
    """The check's own own-count, a plain loop over all the rows of the
    product: how many of these CVEs judge affected at the version the answer
    stands for. A "later than" answer is counted at its next real version
    and is None without one (the answer's own is null then); an ordinary
    answer at the advised version."""
    if later_than:
        if nxt is None:
            return None
        at, past = nxt, False
    else:
        at, past = advised_version, False
    count = 0
    for rows in all_rows_by_cve.values():
        for row in rows:
            if versions.judge(row, at, past=past).verdict \
                    == versions.AFFECTED:
                count += 1
                break
    return count


def _all_rows_by_cve(conn, number):
    """{cve: [row, ...]} for every row of the product, the rejected CVEs
    left out, as the lookup's own counts have them."""
    grouped = {}
    for row in store.iter_affects(conn, [number]):
        grouped.setdefault(row["cve"], []).append(row)
    statuses = store.lookup_statuses(conn, list(grouped))
    return {
        cve: rows for cve, rows in grouped.items()
        if statuses.get(cve) != "rejected"
    }


def check_one(conn, product_id, version, version_forms=None, texts=None,
              check_own=False):
    """Look one product up at one version and verify its update and near.
    Returns (ok, detail); detail is None when it is fine.

    The advice must never be older than the version the answer judges: the
    version the forms complete the given one to when they complete it, the
    given version otherwise. An advised version below it would tell a person
    to step back, so it fails the check however the counting went.

    A "later than" advice is counted the way the lookup counts it: the check
    re-derives both judgements ("just past" the advised version and its next
    real version) with its own plain judging and takes the worse; the next
    real version is read from anywhere for the update and in the system's
    line for the near. With `check_own`, `own` is verified too, with a plain
    loop over all the rows of the product. `texts` are the version texts the
    rows of the product name; None reads them from the snapshot."""
    numbers = store.lookup_product_numbers(conn, [product_id])
    number = numbers.get(product_id)
    if number is None:
        return True, None  # unknown product: nothing to look up
    # every row the check reads is of this one product, so the product's
    # own name is its key in the per-product exact-version sets: the lookup
    # widens a system's products by their joined group, and this check
    # re-derives the answer of the one product it names
    key_by_num = service._exact_key_by_number(numbers, {})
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
    if texts is None:
        texts = service.named_version_texts(store.iter_affects(conn, [number]))
    all_rows_by_cve = _all_rows_by_cve(conn, number) if check_own else None
    for field, in_line in (("update", False), ("near", True)):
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
        nxt = None
        if advised["later_than"]:
            nxt = _next_real(
                texts, advised["version"], judged_at, in_line
            )
        gone, maybe = _rejudge_count(
            rows_by_cve, affected, advised["version"], advised["later_than"],
            key_by_num,
        )
        if nxt is not None:
            gone_n, maybe_n = _rejudge_count(
                rows_by_cve, affected, nxt, False, key_by_num
            )
            gone, maybe = _worse((gone, maybe), (gone_n, maybe_n))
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
        if check_own:
            own = _count_own(
                all_rows_by_cve, advised["version"],
                advised["later_than"], nxt,
            )
            if own != advised["own"]:
                return False, (
                    f"{product_id} at {version}: {field} "
                    f"{advised['version']} claims {advised['own']} own, "
                    f"{own} are"
                )
    return True, None


def check(conn, product_ids, versions_per=3):
    """Check the given products at up to `versions_per` versions each.
    Returns (checked, failures); failures is [(product, version, detail)].

    The first `OWN_SAMPLE` lookups also get their `own` count checked with a
    plain loop over all the rows of the product."""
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
    texts_by_num = {}
    for product_id, number in nums_of.items():
        for version in _versions_of(conn, number, versions_per):
            if number not in texts_by_num:
                texts_by_num[number] = service.named_version_texts(
                    store.iter_affects(conn, [number])
                )
            check_own = checked < OWN_SAMPLE
            ok, detail = check_one(
                conn, product_id, version, version_forms,
                texts=texts_by_num[number], check_own=check_own,
            )
            checked += 1
            if not ok:
                failures.append((product_id, version, detail))
    return checked, failures