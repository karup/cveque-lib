"""check-products: every product's cpe names against the snapshot.

A product lists the ``cpe`` names (``vendor:product`` as NVD writes them)
its CVEs are looked up under. When one of those names covers only a small
part of what NVD really tracks for that product, the page tells a person
the product is safe when it is not. This command finds that before it
happens.

For every product in the environment data it lists:

- its cpe names with the number of CVEs the snapshot gives each, and the
  number of **different** CVEs it covers (a name counted under two cpes is
  one CVE, so BIG-IP is 756, not the 3,851 the names add up to);
- every **similar** snapshot name the product does not cover and no other
  product covers, that is not decided file-wide, when that name holds more
  than a tenth of the different CVEs the product covers.

Two lists are part of "clean" as well, so a name no product was asked to
cover is still decided:

- every cpe name that has a CVE CISA added to its known exploited list in
  the last two years;
- the 60 cpe names with the most CVEs published in the last two years.

A name in either list is decided when a product covers it, when some
product omits it in ``cpe_not``, or when the file-wide ``not_offered`` list
of entities.json holds a prefix of it with a reason (``qualcomm:`` covers a
whole vendor, ``hikvision:ds-2cd`` a beginning of its names).

A name is *similar* to a covered cpe when its product part is equal to it
or, letters and digits only, a punctuation variant of it (``joomla!`` and
``joomla``); or, for the same vendor, a prefix (the shorter at least 4
characters), the same first two words, or at least two shared words. The
vendor does not matter for an equal product part, so ``magento:magento``
and ``adobe:magento`` are both the product "magento".

The snapshot is read read-only; no network.

    python -m cveque_lib check-products [--data-dir DIR] [folder]
"""

import sqlite3

from . import store

# A product covers less than this and it is worth a look: NVD tracks so
# few CVEs under it that a lookup says almost nothing. A note, never a
# failure.
LOW_COVERAGE = 5
# The two lists: the 60 names with the most CVEs published recently, and
# the last two years as "recent".
TOP_N = 60
RECENT_YEARS = 2


def _alnum(text):
    """The letters and digits of a product part, lower case, punctuation
    dropped, so "joomla!" and "joomla" are the same name."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _tokens(product):
    """The words of one product part, split on ``_``."""
    return set(product.split("_"))


def similar(n_vendor, n_product, c_vendor, c_product):
    """True when one snapshot product and one covered cpe are the same
    product or a close variant of it:

    - the product parts are equal, any vendor, or they are punctuation
      variants of each other (letters and digits only, so ``joomla!`` and
      ``joomla`` match);
    - the same vendor: a prefix (the shorter at least 4 characters, so
      ``office_2021`` and ``office``), the same first two words (so the
      Windows releases group by line: ``windows_11_24h2`` and
      ``windows_11_23h2``, but not ``windows_server_2008``), or at least
      two shared words (``internet_information_server`` and
      ``internet_information_services``).

    So ``microsoft:internet_explorer`` is not similar to
    ``microsoft:internet_information_server`` (one shared word, no
    prefix), and ``react-native-community:react_native_sms_user_consent``
    is not similar to ``facebook:react``."""
    if n_product == c_product or _alnum(n_product) == _alnum(c_product):
        return True
    if n_vendor != c_vendor:
        return False
    shorter, longer = (
        (n_product, c_product) if len(n_product) <= len(c_product)
        else (c_product, n_product)
    )
    if len(shorter) >= 4 and longer.startswith(shorter):
        return True
    n_alnum, c_alnum = _alnum(n_product), _alnum(c_product)
    a_short, a_long = (
        (n_alnum, c_alnum) if len(n_alnum) <= len(c_alnum)
        else (c_alnum, n_alnum)
    )
    if len(a_short) >= 4 and a_long.startswith(a_short):
        return True
    n_words = n_product.split("_")
    c_words = c_product.split("_")
    if (
        len(n_words) >= 2 and len(c_words) >= 2
        and n_words[0] == c_words[0] and n_words[1] == c_words[1]
    ):
        return True
    if len(_tokens(n_product) & _tokens(c_product)) >= 2:
        return True
    return False


def _has_table(conn, name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _load_snapshot(conn):
    """{id: (vendor, product, cves)} for every product the snapshot
    knows; empty when it has no product tables."""
    out = {}
    if not _has_table(conn, "products"):
        return out
    for _num, pid, cves in store.iter_products(conn):
        vendor, _, product = pid.partition(":")
        out[pid] = (vendor, product, cves if isinstance(cves, int) else 0)
    return out


def _num_index(conn):
    """{cpe id: product number} so the affects rows can be joined."""
    out = {}
    for num, pid in conn.execute("SELECT num, id FROM products"):
        out[pid] = num
    return out


def _distinct_cves(conn, nums, nums_of, fallback):
    """The number of different CVEs behind a product's cpes. Without the
    affects table the per-name counts are added, which double-counts a CVE
    under two names; that only happens on a snapshot built for a test."""
    if not nums or not _has_table(conn, "affects"):
        return fallback
    placeholders = ",".join("?" * len(nums))
    try:
        return conn.execute(
            f"SELECT COUNT(DISTINCT cve) FROM affects "
            f"WHERE product IN ({placeholders})", nums,
        ).fetchone()[0]
    except sqlite3.Error:
        return fallback


def _cutoff(conn):
    """The date two years before the snapshot was built, as YYYY-MM-DD,
    or None when the snapshot says no date."""
    day = None
    if _has_table(conn, "meta"):
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key='built_at'"
            ).fetchone()
            if row and row[0]:
                day = str(row[0])[:10]
        except sqlite3.Error:
            day = None
    if not day:
        try:
            day = str(store.snapshot_anchor(conn))[:10]
        except Exception:  # noqa: BLE001 - an old snapshot has no anchor
            day = None
    if not day or len(day) < 10:
        return None
    year, month, dom = day.split("-")
    try:
        recent = int(year) - RECENT_YEARS
    except ValueError:
        return None
    return f"{recent:04d}-{month}-{dom}"


def _kev_names(conn, cutoff):
    """[(cpe id, CVEs added to KEV)] for the names CISA added in the last
    two years; empty without the tables or a date."""
    if not cutoff or not (_has_table(conn, "cves") and _has_table(conn, "affects")):
        return []
    try:
        return conn.execute(
            "SELECT p.id, COUNT(DISTINCT c.id) FROM cves c "
            "JOIN affects a ON a.cve = c.id "
            "JOIN products p ON p.num = a.product "
            "WHERE c.kev_added >= ? GROUP BY p.id", (cutoff,),
        ).fetchall()
    except sqlite3.Error:
        return []


def _top_names(conn, cutoff):
    """[(cpe id, CVEs published)] for the TOP_N names with the most CVEs
    published in the last two years; empty without the tables or a date."""
    if not cutoff or not (_has_table(conn, "cves") and _has_table(conn, "affects")):
        return []
    try:
        return conn.execute(
            "SELECT p.id, COUNT(DISTINCT a.cve) FROM cves c "
            "JOIN affects a ON a.cve = c.id "
            "JOIN products p ON p.num = a.product "
            "WHERE c.published >= ? GROUP BY p.id "
            "ORDER BY COUNT(DISTINCT a.cve) DESC LIMIT ?", (cutoff, TOP_N),
        ).fetchall()
    except sqlite3.Error:
        return []


def _not_offered(data):
    """[(prefix, reason)] of the file-wide not_offered list; a name is
    decided when one of these prefixes is the start of it."""
    out = []
    for entry in data.get("not_offered") or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        reason = entry.get("reason")
        if isinstance(name, str) and name:
            out.append((name, reason if isinstance(reason, str) else ""))
    return out


def _decided_by_not_offered(name, prefixes):
    """The reason of the longest not_offered prefix of `name`, or None."""
    best = None
    for prefix, reason in prefixes:
        if name.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, reason)
    return best


def check(conn, data):
    """Check every product of `data` against the snapshot in `conn`.

    Returns ``(rows, problems, lists)``. One row per product, in the data's
    order::

        {"id", "name", "covered": [(cpe, count), ...], "absent": [cpe],
         "covered_total", "omitted": [(cpe, reason)], "missing": [(pid,
         count)], "no_cpe", "low"}

    `covered_total` is the number of different CVEs. `lists` is
    ``{"kev": [(cpe, cves), ...], "top": [(cpe, cves), ...]}`` with a
    ``"decided"`` reason per name. `problems` lists what is not decided
    yet: a similar name no product covers and nothing decides, a cpe the
    snapshot does not know, and a name in either list that nothing covers
    or puts in ``not_offered``.
    """
    data = data if isinstance(data, dict) else {}
    snapshot = _load_snapshot(conn)
    nums_of = _num_index(conn) if _has_table(conn, "products") else {}
    products = [p for p in data.get("products", []) if isinstance(p, dict)]
    prefixes = _not_offered(data)

    # every cpe any product covers, so a name another product covers is
    # never a problem for this one; and every cpe any product omits on
    # purpose, so a name decided once is decided for every product
    covered_anywhere = set()
    omitted_anywhere = set()
    for product in products:
        for cpe in product.get("cpe", []):
            if isinstance(cpe, str) and cpe in snapshot:
                covered_anywhere.add(cpe)
        for entry in product.get("cpe_not", []):
            if isinstance(entry, dict) and isinstance(entry.get("cpe"), str):
                omitted_anywhere.add(entry["cpe"])

    # the candidate index: every name of a vendor, and every name whose
    # product part is the same letters and digits (so "joomla!" meets
    # "joomla" even though no whole word they share)
    by_vendor = {}
    by_alnum = {}
    for pid, (vendor, product, _count) in snapshot.items():
        by_vendor.setdefault(vendor, []).append(pid)
        by_alnum.setdefault(_alnum(product), []).append(pid)

    rows = []
    problems = []
    for product in products:
        product_id = product.get("id")
        name = product.get("name")
        cpes = [c for c in product.get("cpe", []) if isinstance(c, str)]
        covered = [(cpe, snapshot[cpe][2]) for cpe in cpes if cpe in snapshot]
        absent = [cpe for cpe in cpes if cpe not in snapshot]
        summed = sum(count for _cpe, count in covered)
        nums = [nums_of[c] for c in cpes if c in nums_of]
        covered_total = _distinct_cves(conn, nums, nums_of, summed)
        omitted = []
        for entry in product.get("cpe_not", []):
            if not isinstance(entry, dict):
                continue
            cpe = entry.get("cpe")
            reason = entry.get("reason")
            if isinstance(cpe, str):
                omitted.append((cpe, reason if isinstance(reason, str) else ""))

        missing = []
        if cpes:
            candidates = set()
            for cpe in cpes:
                if cpe not in snapshot:
                    continue
                vendor, ppart, _count = snapshot[cpe]
                candidates.update(by_vendor.get(vendor, []))
                candidates.update(by_alnum.get(_alnum(ppart), []))
            threshold = covered_total / 10.0
            for pid in candidates:
                if pid in covered_anywhere or pid in omitted_anywhere:
                    continue
                if _decided_by_not_offered(pid, prefixes):
                    continue
                n_vendor, n_product, count = snapshot[pid]
                if count <= threshold:
                    continue
                if any(
                    cpe in snapshot
                    and similar(
                        n_vendor, n_product, snapshot[cpe][0], snapshot[cpe][1]
                    )
                    for cpe in cpes
                ):
                    missing.append((pid, count))
            missing.sort(key=lambda pair: (-pair[1], pair[0]))

        no_cpe = not cpes
        low = bool(cpes) and covered_total < LOW_COVERAGE
        rows.append({
            "id": product_id,
            "name": name,
            "covered": covered,
            "absent": absent,
            "covered_total": covered_total,
            "omitted": omitted,
            "missing": missing,
            "no_cpe": no_cpe,
            "low": low,
        })
        for cpe in absent:
            problems.append(
                f"{product_id}: cpe {cpe} is not in the snapshot"
            )
        for pid, count in missing:
            problems.append(
                f"{product_id}: {pid} has {count} cves and is not covered "
                f"(covers {covered_total} different); add it to cpe, cpe_not "
                f"or not_offered"
            )

    # the two lists, each name decided by a product, cpe_not or not_offered
    cutoff = _cutoff(conn)
    lists = {"cutoff": cutoff, "kev": [], "top": []}
    if cutoff:
        for pid, count in _kev_names(conn, cutoff):
            how = _list_decision(pid, covered_anywhere, omitted_anywhere,
                                 prefixes)
            lists["kev"].append({"name": pid, "cves": count, "decided": how})
            if how is None:
                problems.append(
                    f"KEV name {pid} ({count} cves added in the last "
                    f"{RECENT_YEARS} years) is covered by no product and "
                    "not in not_offered"
                )
        for pid, count in _top_names(conn, cutoff):
            how = _list_decision(pid, covered_anywhere, omitted_anywhere,
                                 prefixes)
            lists["top"].append({"name": pid, "cves": count, "decided": how})
            if how is None:
                problems.append(
                    f"top-{TOP_N} name {pid} ({count} cves published in the "
                    f"last {RECENT_YEARS} years) is covered by no product "
                    "and not in not_offered"
                )
    return rows, problems, lists


def _list_decision(pid, covered_anywhere, omitted_anywhere, prefixes):
    """How one list name is decided: "covered", "cpe_not" or the
    not_offered reason; None when nothing decides it."""
    if pid in covered_anywhere:
        return "covered"
    if pid in omitted_anywhere:
        return "cpe_not"
    hit = _decided_by_not_offered(pid, prefixes)
    if hit:
        return hit[1] or f"not_offered {hit[0]}"
    return None


def format_table(rows):
    """The full table, one block per product: its covered names with
    their counts and the number of different CVEs, the names it omits on
    purpose, and the similar names it does not cover yet."""
    lines = []
    for row in rows:
        head = f"{row['id']} ({row['name']})"
        if row["no_cpe"]:
            lines.append(f"{head}: no cpe, not looked up")
            continue
        parts = [f"{cpe} = {count}" for cpe, count in row["covered"]]
        lines.append(
            f"{head}: covers {row['covered_total']} different "
            f"({', '.join(parts) if parts else 'nothing'})"
        )
        for cpe in row["absent"]:
            lines.append(f"    absent from the snapshot: {cpe}")
        for cpe, reason in row["omitted"]:
            lines.append(f"    omitted on purpose: {cpe} ({reason})")
        for pid, count in row["missing"]:
            lines.append(f"    NOT COVERED: {pid} = {count}")
        if row["low"]:
            lines.append(
                f"    low coverage: under {LOW_COVERAGE} cves, a lookup "
                "says almost nothing"
            )
    return lines


def format_lists(lists):
    """The two lists, as lines for a person: how many names each holds and
    how many are decided; the undecided ones are problems already."""
    cutoff = lists.get("cutoff")
    if not cutoff:
        return ["the snapshot gives no build date, so the two lists are "
                "empty"]
    out = []
    for label, key in (("in CISA's known exploited list", "kev"),
                       (f"the {TOP_N} with the most CVEs published", "top")):
        names = lists.get(key, [])
        undecided = [n for n in names if n["decided"] is None]
        out.append(
            f"{label} since {cutoff}: {len(names)} names, "
            f"{len(names) - len(undecided)} decided, {len(undecided)} "
            "undecided"
        )
    return out