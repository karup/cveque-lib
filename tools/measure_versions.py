"""measure_versions.py: how the lookup answers real products at real versions.

For every CPE product the environment data names, this samples three versions
from the product's own affects rows in the snapshot (an old, a middle and a
new one), asks the public lookup (``Library.lookup``) what each answers, and
classifies it affected, maybe or no. It reports the totals and every product
whose "maybe" share is over 25%, with the reason in one line, so a person can
see where the version forms do not cover how the data (and people) write
versions. This is the broad companion to ``check-known``, which judges a
hand-written list of well-known CVEs.

The verdict of one (product, version) is the lookup's own system answer:

- a version that fits none of the product's declared version forms is
  "maybe" (the version-form gate, reason "version form");
- otherwise a version the lookup lists as affected is "affected";
- a version it lists as maybe (an update or a platform row) is "maybe", with
  that reason ("update" or "platform");
- a version it does not list at all is "no".

The versions sampled are the exact versions and the range ends the product's
own rows carry, ordered by their number runs, so they are versions the data
really mentions rather than ones invented here. A product with fewer than
three distinct versions is sampled with what it has.

Run with the repo's venv, against the real snapshot in ``data/``:

    .venv\\Scripts\\python tools\\measure_versions.py
"""

import re
import sys
from collections import Counter
from pathlib import Path

from cveque_lib import Library, Settings, store
from cveque_lib import environment as environment_module
from cveque_lib.refresh import read_pointer

REPO = Path(__file__).resolve().parent.parent

# The share of "maybe" answers over which a product is reported.
MAYBE_SHARE = 0.25

_DIGITS = re.compile(r"\d+")


def _sort_key(text):
    """A version-ish ordering key: the number runs of the text, as ints, so
    "1.8.0_301", "9.6p1" and "13.1 48.47" order by their numbers."""
    return tuple(int(part) for part in _DIGITS.findall(text))


def cpe_products(data):
    """Every CPE product id the environment data names, in order, no repeats.
    The rows and the lookup are both per CPE product id, so that is the unit
    measured here."""
    ordered = []
    seen = set()
    for product in (data or {}).get("products", []):
        if not isinstance(product, dict):
            continue
        for cpe in product.get("cpe", []):
            if isinstance(cpe, str) and cpe and cpe not in seen:
                seen.add(cpe)
                ordered.append(cpe)
    return ordered


def sample_versions(rows):
    """Up to three versions (old, middle, new) from a product's rows.

    The version texts are the exact versions and the range ends the rows
    carry; "*" and empty texts are not versions. They are ordered by their
    number runs and the first, the middle and the last are taken. Fewer
    distinct versions than three gives what there is, in order.
    """
    texts = set()
    for row in rows:
        for field in ("version", "start", "end"):
            text = (row.get(field) or "").strip()
            if text and text != "*":
                texts.add(text)
    ordered = sorted(texts, key=_sort_key)
    if len(ordered) <= 3:
        return ordered
    return [ordered[0], ordered[len(ordered) // 2], ordered[-1]]


def _rows_for(conn, number):
    """A product's affects rows, only the columns the sampler reads."""
    return [
        {"version": version, "start": start, "end": end}
        for version, start, end in conn.execute(
            "SELECT version, start, end FROM affects WHERE product = ?",
            (number,),
        )
    ]


def _verdict(system):
    """(verdict, reason) of one (product, version) from its system answer;
    see the module docstring for the rules."""
    if system.get("version_form") == "unknown":
        return "maybe", "version form"
    if system.get("affected"):
        return "affected", None
    if system.get("maybe"):
        return "maybe", system["maybe"][0].get("why") or "maybe"
    return "no", None


def measure(lib, conn, product_ids):
    """One result dict per product the snapshot knows: its sampled versions
    and the verdict the lookup gave each. A product the snapshot does not
    know, or with no versions to sample, is left out; a product too big to
    look up at once carries an "error" instead of samples."""
    numbers = store.lookup_product_numbers(conn, product_ids)
    results = []
    for product_id in product_ids:
        number = numbers.get(product_id)
        if number is None:
            continue
        versions = sample_versions(_rows_for(conn, number))
        if not versions:
            continue
        refs = [f"v{index}" for index in range(len(versions))]
        by_ref = dict(zip(refs, versions))
        systems = [
            {"ref": ref, "products": [product_id], "version": by_ref[ref]}
            for ref in refs
        ]
        try:
            answer = lib.lookup(systems=systems)
        except Exception as exc:  # too many rows or CVEs for one call
            results.append({
                "product": product_id,
                "error": str(getattr(exc, "message", exc)),
                "samples": [],
            })
            continue
        samples = []
        for system in answer["systems"]:
            verdict, reason = _verdict(system)
            samples.append({
                "version": by_ref.get(system["ref"], ""),
                "verdict": verdict,
                "reason": reason,
            })
        results.append({"product": product_id, "samples": samples})
    return results


def report(results, built_at=None):
    """The lines to print: the totals, then each product over the maybe
    share with its reason in one line."""
    lines = []
    totals = Counter()
    samples_total = 0
    flagged = []
    for result in results:
        if result.get("error"):
            continue
        samples = result["samples"]
        samples_total += len(samples)
        maybe = 0
        reasons = Counter()
        for sample in samples:
            totals[sample["verdict"]] += 1
            if sample["verdict"] == "maybe":
                maybe += 1
                reasons[sample["reason"] or "maybe"] += 1
        if samples and maybe / len(samples) > MAYBE_SHARE:
            flagged.append((result["product"], maybe, len(samples), reasons))
    lines.append(
        f"measured {len([r for r in results if not r.get('error')])} products "
        f"at {samples_total} versions"
        + (f" (snapshot {built_at})" if built_at else "")
    )
    lines.append(
        f"totals: {totals['affected']} affected, {totals['maybe']} maybe, "
        f"{totals['no']} no"
    )
    errors = [r for r in results if r.get("error")]
    if errors:
        lines.append(f"{len(errors)} products could not be looked up:")
        for result in errors:
            lines.append(f"  {result['product']}: {result['error']}")
    lines.append(
        f"{len(flagged)} products over {MAYBE_SHARE:.0%} maybe:"
    )
    for product, maybe, total, reasons in sorted(
        flagged, key=lambda item: (-item[1] / item[2], item[0])
    ):
        detail = ", ".join(
            f"{reason} x{count}" for reason, count in reasons.most_common()
        )
        lines.append(f"  {product}: {maybe}/{total} maybe ({detail})")
    return lines


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    data_dir = REPO / "data"
    if argv:
        data_dir = Path(argv[0])
    snapshot_path = read_pointer(data_dir)
    if snapshot_path is None:
        print(f"no snapshot in {data_dir} (run refresh first)", file=sys.stderr)
        return 2
    data = environment_module.load_environment()
    product_ids = cpe_products(data)
    lib = Library(Settings(data_dir=data_dir, plugins=[]))
    conn = store.open_read(snapshot_path)
    try:
        built_at = store.get_meta(conn).get("built_at")
        results = measure(lib, conn, product_ids)
    finally:
        conn.close()
    for line in report(results, built_at):
        print(line, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
