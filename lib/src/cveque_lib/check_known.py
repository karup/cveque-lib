"""check-known: the hand-written known CVEs against the snapshot.

`tests/known.json` holds well-known CVEs, each written by hand from the
vendor's own advisory with an affected and a repaired version, never taken
from the lookup. This check runs them on the real snapshot and answers one
question per case: does the lookup ever tell a person a version they are
affected by is safe?

The rule the task sets: the affected version must never judge as "no". A
case whose affected version judges "no" is a failure - either the snapshot
does not really cover that CVE and product, or a version rule is wrong (a
more precise version made the CVEs disappear, or a version in another form
answered "not affected"). The repaired version should judge "no"; one that
still judges "affected" is a failure too, and one that judges "maybe" is
reported so a person can look.

    python -m cveque_lib check-known [--data-dir DIR] [known.json]
"""

import json
from pathlib import Path

from . import service, store, versions

# The row columns the judge reads, in the store's order.
_ROW_COLUMNS = (
    "version", "version_update", "start", "start_incl",
    "end", "end_incl", "platform",
)

# Where the shipped known.json lives, beside the tests.
_KNOWN_PATH = Path(__file__).resolve().parent.parent.parent / "tests" / "known.json"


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


def _best(rows, version):
    """best_of over the rows at one version, as (verdict, why). The exact
    versions the CVE names go to the judge as `precise_exact`, so this
    answers as the lookup does."""
    precise = service._exact_versions(rows)
    best = None
    for row in rows:
        judgement = versions.judge(row, version, precise)
        best = judgement if best is None else versions.better(best, judgement)
    if best is None:
        return versions.NO, None
    return best.verdict, best.why


def check(conn, cases):
    """Run the cases on the snapshot; one result dict per case.

    Each result: ``{"cve", "product", "status", "affected", "repaired",
    "why", "note", "ok"}``. `status` is "ok" when the case ran, otherwise
    why it could not ("unknown product", "no rows", "bad version"). `ok` is
    True only when the affected version does not judge "no" and the repaired
    version does not judge "affected".
    """
    results = []
    for case in cases:
        cve_id = case.get("cve", "?")
        product_id = case.get("product", "")
        result = {
            "cve": cve_id,
            "product": product_id,
            "status": "ok",
            "affected": None,
            "repaired": None,
            "why": None,
            "note": case.get("note") or "",
            "ok": False,
        }
        numbers = store.lookup_product_numbers(conn, [product_id])
        number = numbers.get(product_id)
        if number is None:
            result["status"] = "unknown product"
            results.append(result)
            continue
        affected = versions.normalize_version(case.get("affected"))
        repaired = versions.normalize_version(case.get("repaired"))
        if affected is None or repaired is None:
            result["status"] = "bad version"
            results.append(result)
            continue
        rows = _rows_for(conn, number, cve_id)
        if not rows:
            result["status"] = "no rows"
            results.append(result)
            continue
        aff_verdict, aff_why = _best(rows, affected)
        rep_verdict, _rep_why = _best(rows, repaired)
        result["affected"] = aff_verdict
        result["why"] = aff_why if aff_verdict == versions.MAYBE else None
        result["repaired"] = rep_verdict
        # the affected version must never be "no"; the repaired one must
        # not still be "affected"
        result["ok"] = (
            aff_verdict != versions.NO and rep_verdict != versions.AFFECTED
        )
        results.append(result)
    return results


def failures(results):
    """The results that are not a pass, with why."""
    out = []
    for result in results:
        if result["status"] != "ok":
            out.append(result)
        elif not result["ok"]:
            out.append(result)
    return out


def format_results(results):
    """One line per case for a person."""
    lines = []
    for result in results:
        head = f"{result['cve']} ({result['product']})"
        if result["status"] != "ok":
            lines.append(f"{head}: {result['status']}")
            continue
        why = f" ({result['why']})" if result["why"] else ""
        lines.append(
            f"{head}: affected={result['affected']}{why} "
            f"repaired={result['repaired']}"
        )
    return lines