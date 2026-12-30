"""check-known: the hand-written known CVEs against the snapshot.

`tests/known.json` holds well-known CVEs, each written by hand from the
vendor's own advisory with an affected and a repaired version, never taken
from the lookup. This check runs them through the **public** lookup
(`Library.lookup`) on the real snapshot, so it proves what a user really
sees - the version-form gate, the completion and the judging are the ones a
user gets - and answers one question per case: does the lookup ever tell a
person a version they are affected by is safe?

The rules the task sets:

- An entry comes from the vendor's advisory and is **never bent to our
  answer**. If our answer is wrong, the entry stays and the check fails; it
  is reported, not fixed by editing the entry or by changing code outside
  this file.
- The affected version must **never** answer "no". A case whose affected
  version answers "no" is a failure - either the snapshot does not really
  cover that CVE and product, or a version rule is wrong.
- The repaired version **should** answer "no"; one that still answers
  "affected" is a failure too, and one that answers "maybe" is reported so
  a person can look.
- "maybe" on the affected version **passes** but is counted on its own
  line: a version in a form the product does not use answers "maybe", never
  "no" (ProxyLogon's Exchange build numbers are the example the task gives).
- Where NVD's own ranges differ from the advisory, the entry keeps the
  vendor's versions and says so in `"nvd_differs"`; the check prints it but
  does not fail for it.

Every case lands in exactly one of five categories:

- ``right``: the affected version answers "affected" and the repaired one
  answers "no".
- ``maybe``: the affected or the repaired version answers "maybe" and there
  is no hard failure.
- ``wrong``: a hard failure - the affected version answers "no", the
  repaired one still answers "affected", or the case could not run (a bad
  field, a version that normalises to nothing, an unknown product, or no
  rows for that CVE and product).
- ``NVD differs``: the entry carries an ``nvd_differs`` note.
- ``known limit``: the repaired version still answers "affected" and the
  entry's ``known_limit`` says why our data cannot do better.

An affected version that answers "no" is always ``wrong``; no note excuses it.

    python -m cveque_lib check-known [--data-dir DIR] [known.json]
"""

import json
from pathlib import Path

from . import environment as environment_module
from . import store, versions
from .errors import LibraryError

# The row columns the coverage probe reads, in the store's order.
_ROW_COLUMNS = (
    "version", "version_update", "start", "start_incl",
    "end", "end_incl", "platform",
)

# Where the shipped known.json lives, beside the tests.
_KNOWN_PATH = Path(__file__).resolve().parent.parent.parent / "tests" / "known.json"

# The four categories, in the order the summary counts them.
CATEGORIES = ("right", "maybe", "wrong", "NVD differs", "known limit")


def known_path():
    """The folder of the shipped known.json."""
    return _KNOWN_PATH


def load_cases(path):
    """The cases of one known.json, or the problems of reading it."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return None, [f"{path}: cannot be read"]
    try:
        data = json.loads(text)
    except ValueError:
        return None, [f"{path}: is not valid JSON"]
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list):
        return None, [f"{path}: has no 'cases' list"]
    clean = []
    problems = []
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            problems.append(f"case {index}: not an object")
            continue
        for field in ("cve", "product", "affected", "repaired"):
            value = case.get(field)
            if not isinstance(value, str) or not value.strip():
                problems.append(
                    f"case {index} ({case.get('cve', '?')}): "
                    f"'{field}' must be a non-empty string"
                )
        clean.append(case)
    return clean, problems


def _rows_for(conn, number, cve_id):
    """The affects rows of one CVE under one product number."""
    columns = ",".join(_ROW_COLUMNS)
    sql = (
        f"SELECT {columns} FROM affects WHERE product = ? AND cve = ?"
    )
    return [
        dict(zip(_ROW_COLUMNS, tuple(row)))
        for row in conn.execute(sql, (number, cve_id))
    ]


def _covered_ids(product_id, joined):
    """The product ids a lookup of `product_id` judges: the product itself,
    its `same` group (both ways) and its `see` targets (one way). A CVE that
    stands under a joined name covers the product, so the coverage probe
    reads the rows of every one of these."""
    ids = [product_id]
    group = joined.get("same_of", {}).get(product_id)
    if group:
        ids.extend(joined.get("members", {}).get(group, []))
    ids.extend(joined.get("see_of", {}).get(product_id, []))
    out = []
    seen = set()
    for name in ids:
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _verdict(system, cve_id):
    """(verdict, why) of one CVE in one lookup system answer: "affected",
    "maybe" or "no". A CVE the answer does not name is "no", which is what
    the lookup tells a user who runs it."""
    for entry in system["affected"]:
        if entry["cve"] == cve_id:
            return "affected", None
    for entry in system["maybe"]:
        if entry["cve"] == cve_id:
            return "maybe", entry.get("why")
    return "no", None


def _system_by_ref(answer, ref):
    """The system answer with one ref, or None when the answer has none."""
    for system in answer["systems"]:
        if system["ref"] == ref:
            return system
    return None


def _classify(status, affected, repaired, nvd_differs, known_limit=""):
    """The category of one case; see the module docstring for the rules."""
    if status != "ok":
        return "wrong"
    # a false all-clear is wrong whatever a note says; a note only explains
    # a false alarm on the repaired version
    if affected == "no":
        return "wrong"
    if nvd_differs:
        return "NVD differs"
    if repaired == "affected":
        return "known limit" if known_limit else "wrong"
    if affected == "maybe" or repaired == "maybe":
        return "maybe"
    return "right"


def _check_one(lib, conn, case, joined=None):
    """One case through the public lookup; one result dict."""
    joined = joined or {"same_of": {}, "members": {}, "see_of": {}, "names": set()}
    cve_id = case.get("cve", "?")
    product_id = case.get("product", "")
    result = {
        "cve": cve_id,
        "product": product_id,
        "name": case.get("name") or "",
        "status": "ok",
        "affected": None,
        "repaired": None,
        "affected_version": case.get("affected") or "",
        "repaired_version": case.get("repaired") or "",
        "why": None,
        "note": case.get("note") or "",
        "nvd_differs": case.get("nvd_differs") or "",
        "known_limit": case.get("known_limit") or "",
        "check": bool(case.get("check")),
        "category": "wrong",
        "ok": False,
    }
    for field in ("cve", "product"):
        value = case.get(field)
        if not isinstance(value, str) or not value.strip():
            result["status"] = f"bad '{field}'"
            result["category"] = "wrong"
            return result
    affected = versions.normalize_version(case.get("affected"))
    repaired = versions.normalize_version(case.get("repaired"))
    if affected is None or repaired is None:
        result["status"] = "bad version"
        result["category"] = "wrong"
        return result
    # coverage, so an unknown product and no rows are reported as such; a
    # joined group is part of the product, so the CVE may stand under any of
    # its names or a `see` target and still covers it
    covered = _covered_ids(product_id, joined)
    numbers = store.lookup_product_numbers(conn, covered)
    if product_id not in numbers and product_id not in joined.get("names", set()):
        result["status"] = "unknown product"
        result["category"] = "wrong"
        return result
    if not any(_rows_for(conn, number, cve_id) for number in numbers.values()):
        result["status"] = "no rows"
        result["category"] = "wrong"
        return result
    # the answer a user really gets: one lookup, the two versions
    try:
        answer = lib.lookup(systems=[
            {"ref": "affected", "products": [product_id],
             "version": case["affected"]},
            {"ref": "repaired", "products": [product_id],
             "version": case["repaired"]},
        ])
    except LibraryError as exc:
        result["status"] = f"lookup failed: {exc.message}"
        result["category"] = "wrong"
        return result
    sys_aff = _system_by_ref(answer, "affected")
    sys_rep = _system_by_ref(answer, "repaired")
    if sys_aff is None or sys_rep is None:
        result["status"] = "lookup gave no system"
        result["category"] = "wrong"
        return result
    aff_verdict, aff_why = _verdict(sys_aff, cve_id)
    rep_verdict, _rep_why = _verdict(sys_rep, cve_id)
    result["affected"] = aff_verdict
    result["repaired"] = rep_verdict
    result["why"] = aff_why if aff_verdict == "maybe" else None
    result["category"] = _classify(
        "ok", aff_verdict, rep_verdict, result["nvd_differs"],
        result["known_limit"],
    )
    result["ok"] = result["category"] != "wrong"
    return result


def check(lib, conn, cases):
    """Run the cases through the public lookup; one result dict per case.

    `lib` is the `Library` whose `lookup` answers, `conn` is a read connection
    to the same snapshot used only to tell an unknown product and no rows from
    a version the lookup judges. Each result carries a "category", one of
    :data:`CATEGORIES`, and "ok", true for every category but "wrong". The
    joined groups are the file's and the snapshot's spelling table's, merged,
    so the coverage probe reads the rows the public lookup judges.
    """
    joined = environment_module.joined_maps(
        environment_module.load_environment(), store.load_spelling(conn)
    )
    return [
        _check_one(lib, conn, case, joined) for case in cases
    ]


def counts(results):
    """{category: number of cases} over the four categories."""
    out = {name: 0 for name in CATEGORIES}
    for result in results:
        out[result["category"]] += 1
    return out


def failures(results):
    """The results in the "wrong" category."""
    return [r for r in results if r["category"] == "wrong"]


def format_results(results):
    """The table: one line per case - CVE, product, both versions and the
    answer the lookup gave each, then the category. An entry marked
    ``check`` carries a trailing ``*`` for the vendor's page."""
    lines = []
    for result in results:
        head = f"{result['cve']} ({result['product']})"
        mark = " *" if result["check"] else ""
        if result["status"] != "ok":
            lines.append(f"{head}: {result['status']} "
                         f"[{result['category']}]{mark}")
            continue
        why = f" ({result['why']})" if result["why"] else ""
        nvd = " nvd_differs" if result["nvd_differs"] else ""
        lines.append(
            f"{head}: affected {result['affected_version']} -> "
            f"{result['affected']}{why}, repaired "
            f"{result['repaired_version']} -> {result['repaired']}"
            f"{nvd} [{result['category']}]{mark}"
        )
    return lines


def summary_line(results):
    """The numbers of every category, one line."""
    numbers = counts(results)
    return (
        f"{numbers['right']} right, {numbers['maybe']} maybe, "
        f"{numbers['wrong']} wrong, "
        f"{numbers['NVD differs']} NVD differs, "
        f"{numbers['known limit']} known limit"
    )
