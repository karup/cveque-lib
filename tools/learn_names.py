"""Learn the reported names file (task 67).

The reporter's `affected` field names products in the reporter's own
words; NVD's CPE matches name them as the lookup knows them. For the CVEs
that carry both, this tool learns which cleaned (vendor, product) pair
goes to which CPE product, and which cleaned vendor goes to which CPE
vendor, and writes `lib/src/cveque_lib/reported_names.json`.

A CVE votes when it has exactly one CPE software product (a vulnerable
match of part a or o with a readable vendor and product) and its
`affected` entries name exactly one cleaned pair. Products learn from at
least 3 such CVEs with at least 90% agreeing; vendors from at least 5
with at least 95% agreeing. Only pairs whose learned answer differs from
what the vendor table plus the clean names would give are written (the
rest the clean names already answer). A "hand" part in the file wins over
both learned parts and is kept by the tool; the two hand entries of the
task are always put there.

The tool reads the cached feeds of every year (no network) and prints 30
random learned pairs for a human look. Run with the repo's venv:

    .venv\\Scripts\\python tools\\learn_names.py [--data-dir DIR]
"""

import argparse
import gzip
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import ijson

REPO = Path(__file__).resolve().parent.parent
NAMES_PATH = REPO / "lib" / "src" / "cveque_lib" / "reported_names.json"

sys.path.insert(0, str(REPO / "lib" / "src"))

from cveque_lib import reported, sources  # noqa: E402

# The hand entries of the task: they win over both learned parts.
HAND_ENTRIES = {
    "linux:linux": "linux:linux_kernel",
    "the_gnu_c_library:glibc": "gnu:glibc",
}

# The hand entries of task 67 round 2 (section 5c): the reporter's own clean
# names to the product ids NVD's CPE names use. A value may be one id or a
# list of them. Each target is checked against the product ids NVD's CPE
# names hold before it is kept (main() does that); a target NVD does not use
# is left out and reported. The keys were looked up in the feed.
HAND_EXTRA = {
    # Apple names iOS and iPadOS as one product; NVD keeps them apart.
    "apple:ios_and_ipados": ["apple:iphone_os", "apple:ipados"],
    # Citrix and Cisco spellings of products NVD names otherwise.
    "citrix:netscaler_adc": "citrix:netscaler_application_delivery_controller",
    "cisco:cisco_secure_firewall_adaptive_security_appliance_asa_software":
        "cisco:adaptive_security_appliance_software",
    "cisco:cisco_adaptive_security_appliance_asa_software":
        "cisco:adaptive_security_appliance_software",
    # MediaWiki itself, under the foundation's name.
    "wikimedia_foundation:mediawiki": "mediawiki:mediawiki",
}

# Vendors never learned: Qualcomm is its own vendor, only some of its CVEs
# carry Android as NVD's product.
NOT_LEARNED_VENDORS = {"qualcomm_inc."}

# The reporter's SQL Server names (per update and per platform) to the year
# product NVD uses (task 67 round 2). Generated from the feed's distinct
# pairs; a year NVD does not name (2012, 2014, the driver names) is not
# here. Every target below is one NVD's CPE names use.
HAND_SQL_SERVER = {
    "microsoft:microsoft_sql_server_2008_r2_service_pack_3_qfe":
        "microsoft:sql_server_2008",
    "microsoft:microsoft_sql_server_2008_service_pack_4_qfe":
        "microsoft:sql_server_2008",
    "microsoft:microsoft_sql_server_2016_for_service_pack_2_gdr":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_for_x64_based_systems_service_pack_1_gdr":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_for_x64_based_systems_service_pack_2_gdr":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_service_pack_2_cu_15":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_service_pack_2_cu_17":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_service_pack_3_azure_connect_feature_pack":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2016_service_pack_3_gdr":
        "microsoft:sql_server_2016",
    "microsoft:microsoft_sql_server_2017_cu_22": "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_cu_29": "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_cu_31": "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_for_x64_based_systems_cu+gdr":
        "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_for_x64_based_systems_cu31":
        "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_for_x64_based_systems_gdr":
        "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2017_gdr": "microsoft:sql_server_2017",
    "microsoft:microsoft_sql_server_2019_cu_16": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_18": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_21": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_22": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_25": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_28": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_29": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_32": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_cu_8": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_for_x64_based_systems_cu32":
        "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_for_x64_based_systems_cu_27":
        "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2019_gdr": "microsoft:sql_server_2019",
    "microsoft:microsoft_sql_server_2022_cu_10": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_19": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_20": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_21": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_26": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_5": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_cu_8": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_cu_12": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_cu_13": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_cu_14": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_cu_15": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu27":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu28":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu_22":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu_23":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu_24":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_for_x64_based_systems_cu_25":
        "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2022_gdr": "microsoft:sql_server_2022",
    "microsoft:microsoft_sql_server_2025_cu10": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_cu8": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_cu_2": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_cu_3": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_cu_4": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_cu_6": "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_for_x64_based_systems_cu11":
        "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_for_x64_based_systems_cu9":
        "microsoft:sql_server_2025",
    "microsoft:microsoft_sql_server_2025_for_x64_based_systems_gdr":
        "microsoft:sql_server_2025",
}

# The thresholds: (at least this many votes, the agreeing share as a
# fraction kept as integers for an exact compare).
PRODUCT_MIN_VOTES = 3
PRODUCT_AGREE = (9, 10)  # 90%
VENDOR_MIN_VOTES = 5
VENDOR_AGREE = (19, 20)  # 95%

# The library keeps the shipped plugin ids out of every library file
# outside plugins/ (lib/tests/test_boundaries.py); a learned id that
# would name one is not learned, and the clean name stands in its place
# (task 67: "rapid7:metasploit" is the tool, the plugin id is a name of
# this repository). The tool is no library file, so the ids may sit here.
_PLUGIN_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:nvd_extra|metasploit|osv)(?![A-Za-z0-9_])"
)


def _names_a_plugin(text):
    return _PLUGIN_ID_RE.search(text) is not None


_SEED = 67
_RANDOM_PAIRS = 30


def _cpe_software_products(cve):
    """The distinct (vendor, product) of the vulnerable a/o cpeMatches of
    one CVE, in document order, or an empty list when there is none or
    more than the caller's business (the caller counts them)."""
    out = []
    seen = set()
    for criteria, vulnerable in sources.iter_cpe_matches(cve):
        if not vulnerable:
            continue
        fields = sources.split_cpe(criteria)
        if len(fields) < sources._CPE_MIN_FIELDS:
            continue
        if fields[sources._CPE_PART] not in sources._CPE_SOFTWARE_PARTS:
            continue
        vendor = sources._named_field(fields[sources._CPE_VENDOR])
        product = sources._named_field(fields[sources._CPE_PRODUCT])
        if not vendor or not product:
            continue
        key = (vendor, product)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _affected_pairs(cve):
    """(the distinct cleaned pairs of the CVE's affected entries, the
    cleaned vendor of the first entry whose raw vendor is a real name).

    A pair is (clean vendor, clean product); a missing or placeholder
    vendor stands as the product's clean name (the rule of the library).
    An entry whose product is a placeholder or missing names no product
    and is skipped."""
    pairs = []
    seen = set()
    vendor_vote = None
    groups = cve.get("affected")
    if not isinstance(groups, list):
        return pairs, vendor_vote
    for group in groups:
        if not isinstance(group, dict):
            continue
        data = group.get("affectedData")
        if not isinstance(data, list):
            continue
        for entry in data:
            if not isinstance(entry, dict):
                continue
            raw_vendor = entry.get("vendor")
            product = reported.clean_name(entry.get("product"))
            if product is None:
                continue
            vendor = reported.clean_name(raw_vendor)
            if vendor is None:
                vendor = product
            key = (vendor, product)
            if key not in seen:
                seen.add(key)
                pairs.append(key)
            if vendor_vote is None and reported.clean_name(raw_vendor) is not None:
                vendor_vote = reported.clean_name(raw_vendor)
    return pairs, vendor_vote


def _all_cpe_products(cve):
    """The set of (vendor, product) every cpeMatch of one CVE names (parts
    a and o, a readable vendor and product, vulnerable or not): the product
    ids NVD uses, which the simpler forms of task 67 round 2 are measured
    against."""
    out = set()
    for criteria, _vulnerable in sources.iter_cpe_matches(cve):
        fields = sources.split_cpe(criteria)
        if len(fields) < sources._CPE_MIN_FIELDS:
            continue
        if fields[sources._CPE_PART] not in sources._CPE_SOFTWARE_PARTS:
            continue
        vendor = sources._named_field(fields[sources._CPE_VENDOR])
        product = sources._named_field(fields[sources._CPE_PRODUCT])
        if vendor and product:
            out.add((vendor, product))
    return out


# The simpler forms of a product id (task 67, round 2), each keeping the
# vendor: drop the vendor's name at the start, "_version_" to "_", drop
# "_server_core_installation", and "_" against "-" in either direction.
_SERVER_CORE = "_server_core_installation"


def _simplifications(product, vendor_names):
    """The simpler forms of a product, in the order the task lists them:
    each form alone, then the forms together in that order, then the dash
    and underscore swaps. Only the forms that change the text, once each."""
    def drop_vendor(text):
        for name in vendor_names:
            if name and (text == name or text.startswith(name + "_")):
                rest = text[len(name):].lstrip("_")
                if rest:
                    return rest
        return text

    def de_version(text):
        return text.replace("_version_", "_")

    def drop_core(text):
        return text.replace(_SERVER_CORE, "").strip("_")

    alone_one = drop_vendor(product)
    alone_two = de_version(product)
    alone_three = drop_core(product)
    together = drop_core(de_version(drop_vendor(product)))
    ordered = [alone_one, alone_two, alone_three, together,
               product.replace("_", "-"), product.replace("-", "_"),
               together.replace("_", "-"), together.replace("-", "_")]
    out = []
    for candidate in ordered:
        if candidate and candidate != product and candidate not in out:
            out.append(candidate)
    return out


def _iter_cves(cache_dir):
    """Stream the CVE objects of every cached feed year, in year order."""
    for gz_path in sorted(Path(cache_dir).glob("nvdcve-2.0-*.json.gz")):
        stem = gz_path.name
        year = stem[len("nvdcve-2.0-"):-len(".json.gz")]
        if not year.isdigit():
            continue
        try:
            with gzip.open(gz_path, "rb") as handle:
                for cve in ijson.items(handle, "vulnerabilities.item.cve",
                                       use_float=True):
                    yield int(year), cve
        except (OSError, EOFError, ValueError) as exc:
            print(f"feed {year}: unreadable, skipped ({exc})",
                  file=sys.stderr, flush=True)


def learn(cache_dir, hand_keys=None):
    """(the learned products, the learned vendors, the counts, the set of
    product ids NVD's CPE names use, the simpler-form names)."""
    if hand_keys is None:
        hand_keys = set(HAND_ENTRIES)
    product_votes = defaultdict(Counter)
    vendor_votes = defaultdict(Counter)
    vendor_reporter = defaultdict(set)  # vendor -> the reporter products
    vendor_cpes = defaultdict(set)      # vendor -> the CPE products, both
    nvd_products = set()                # every (vendor, product) NVD's CPE uses
    reporter_pairs = set()              # every cleaned pair the feeds name
    scanned = both = qualifying = 0
    for _year, cve in _iter_cves(cache_dir):
        if not isinstance(cve, dict):
            continue
        scanned += 1
        nvd_products |= _all_cpe_products(cve)
        affected = cve.get("affected")
        if not isinstance(affected, list) or not affected:
            continue
        pairs, vendor_vote = _affected_pairs(cve)
        reporter_pairs.update(pairs)
        cpes = _cpe_software_products(cve)
        if not cpes:
            continue
        both += 1
        if len(cpes) != 1:
            continue
        if len(pairs) != 1:
            continue
        qualifying += 1
        pair = pairs[0]
        cpe_id = f"{cpes[0][0]}:{cpes[0][1]}"
        product_votes[pair][cpe_id] += 1
        if vendor_vote is not None:
            vendor_votes[vendor_vote][cpes[0][0]] += 1
            vendor_reporter[vendor_vote].add(pair)
            vendor_cpes[vendor_vote].add(cpes[0])

    # The vendors first: the products filter against them. A vendor is
    # learned only when the CVEs it is learned from hold at least 3
    # different reporter products AND at least 3 different CPE products
    # (task 67, round 2: qualcomm_inc. is no google).
    vendors = {}
    skipped_plugins = 0
    for vendor, counter in vendor_votes.items():
        total = sum(counter.values())
        if vendor in NOT_LEARNED_VENDORS or total < VENDOR_MIN_VOTES:
            continue
        answer, count = counter.most_common(1)[0]
        if count * VENDOR_AGREE[1] < total * VENDOR_AGREE[0]:
            continue
        if answer == vendor:
            continue  # the clean name already gives it
        if (len(vendor_reporter[vendor]) < 3
                or len(vendor_cpes[vendor]) < 3):
            continue
        if _names_a_plugin(vendor) or _names_a_plugin(answer):
            skipped_plugins += 1
            continue
        vendors[vendor] = answer

    products = {}
    for pair, counter in product_votes.items():
        total = sum(counter.values())
        if total < PRODUCT_MIN_VOTES:
            continue
        answer, count = counter.most_common(1)[0]
        if count * PRODUCT_AGREE[1] < total * PRODUCT_AGREE[0]:
            continue  # the votes do not agree
        pair_key = f"{pair[0]}:{pair[1]}"
        # Only pairs whose answer differs from the vendor table plus the
        # clean names; a hand pair is the hand's, not the learned one's.
        fallback_vendor = vendors.get(pair[0], pair[0])
        fallback = f"{fallback_vendor}:{pair[1]}"
        if answer == fallback or pair_key in hand_keys:
            continue
        if _names_a_plugin(pair_key) or _names_a_plugin(answer):
            skipped_plugins += 1
            continue
        products[pair_key] = answer

    # The simpler forms (task 67, round 2): a reporter pair whose id after
    # the vendor table is not one NVD's CPE names is given the first simpler
    # form of its product that IS one, same vendor only.
    simplified = {}
    for vendor_name, product_name in sorted(reporter_pairs):
        pair_key = f"{vendor_name}:{product_name}"
        if pair_key in hand_keys or pair_key in products:
            continue
        mapped_vendor = vendors.get(vendor_name, vendor_name)
        if (mapped_vendor, product_name) in nvd_products:
            continue
        for candidate in _simplifications(product_name,
                                          [mapped_vendor, vendor_name]):
            if (mapped_vendor, candidate) not in nvd_products:
                continue  # this simpler form is not one NVD's CPE names
            answer = f"{mapped_vendor}:{candidate}"
            if _names_a_plugin(pair_key) or _names_a_plugin(answer):
                skipped_plugins += 1
                break  # its simpler forms would name a shipped plugin
            products.setdefault(pair_key, answer)
            simplified[pair_key] = answer
            break

    counts = {
        "scanned": scanned,
        "with_both": both,
        "qualifying": qualifying,
        "product_pairs": len(product_votes),
        "vendor_names": len(vendor_votes),
        "nvd_products": len(nvd_products),
        "reporter_pairs": len(reporter_pairs),
        "simplified": len(simplified),
        "skipped_plugins": skipped_plugins,
    }
    return products, vendors, counts, nvd_products, simplified


def _verify_hand(hand, nvd_products):
    """Keep only the hand targets that are product ids NVD's CPE names use
    (task 67 round 2). A target NVD does not use is left out; an entry with
    no target left is left out. Returns (the hand, the dropped targets as
    (key, target) pairs)."""
    out = {}
    dropped = []
    for key, value in hand.items():
        items = value if isinstance(value, list) else [value]
        kept = []
        for item in items:
            if not isinstance(item, str) or not item:
                continue
            vendor, _, product = item.partition(":")
            if vendor and product and (vendor, product) in nvd_products:
                kept.append(item)
            else:
                dropped.append((key, item))
        if kept:
            out[key] = kept if isinstance(value, list) else kept[0]
    return out, dropped


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python tools\\learn_names.py",
        description="Learn the reported names file from the cached feeds.",
    )
    parser.add_argument(
        "--data-dir", default=str(REPO / "data"),
        help="the snapshot directory whose cache/ holds the feeds "
             "(default: the repo's data)",
    )
    parser.add_argument(
        "--out", default=str(NAMES_PATH),
        help="where to write the names file",
    )
    args = parser.parse_args(argv)

    cache_dir = Path(args.data_dir) / "cache"
    if not cache_dir.is_dir():
        print(f"no cache directory: {cache_dir}", file=sys.stderr, flush=True)
        return 2

    # The hand keys are kept out of the learned parts (the hand wins).
    hand_keys = (set(HAND_ENTRIES) | set(HAND_EXTRA) | set(HAND_SQL_SERVER))
    products, vendors, counts, nvd_products, simplified = learn(
        cache_dir, hand_keys)

    # The hand part: the tool's entries first (they win), then the file's
    # own hand (a value may be a text or a list of ids).
    hand = {}
    for source in (HAND_ENTRIES, HAND_EXTRA, HAND_SQL_SERVER):
        for key, value in source.items():
            hand.setdefault(key, value)
    out_path = Path(args.out)
    if out_path.is_file():
        try:
            old = json.loads(out_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            old = None
        if isinstance(old, dict):
            old_hand = old.get("hand")
            if isinstance(old_hand, dict):
                for key, value in old_hand.items():
                    if not isinstance(key, str):
                        continue
                    if isinstance(value, str):
                        hand.setdefault(key, value)
                    elif isinstance(value, list):
                        ids = [v for v in value if isinstance(v, str) and v]
                        if ids:
                            hand.setdefault(key, ids)

    # Every hand target must be a product id NVD's CPE names use (task 67
    # round 2); one it does not use is left out and reported.
    hand, dropped_hand = _verify_hand(hand, nvd_products)

    names = {
        "hand": {k: hand[k] for k in sorted(hand)},
        "products": {k: products[k] for k in sorted(products)},
        "vendors": {k: vendors[k] for k in sorted(vendors)},
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(names, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"scanned {counts['scanned']} CVEs, {counts['with_both']} with "
          f"both CPE and affected, {counts['qualifying']} qualifying")
    print(f"NVD's CPE names {counts['nvd_products']} product ids; the feeds' "
          f"affected name {counts['reporter_pairs']} cleaned pairs")
    skipped = counts["skipped_plugins"]
    kept_out = f"; {skipped} learned entries kept out (they would name a shipped plugin)" if skipped else ""
    print(f"wrote {out_path}: {len(names['hand'])} hand, "
          f"{len(names['products'])} products, {len(names['vendors'])} vendors"
          f"{kept_out}")
    if dropped_hand:
        print(f"{len(dropped_hand)} hand targets left out (NVD's CPE names "
              f"do not use them):")
        for key, target in dropped_hand:
            print(f"  {key} -> {target}")

    # 30 random learned pairs for a human look (a fixed seed: the same
    # look every run).
    learned = sorted(products.items())
    if learned:
        rng = random.Random(_SEED)
        print(f"\n{_RANDOM_PAIRS} random learned pairs (look at them):")
        for pair_key, answer in rng.sample(learned, min(_RANDOM_PAIRS, len(learned))):
            print(f"  {pair_key} -> {answer}")

    # The simpler forms of task 67 round 2: how many, and 40 random.
    print(f"\n{counts['simplified']} product names from the simpler forms")
    if simplified:
        rng = random.Random(_SEED + 1)
        print("40 random simpler-form names (look at them):")
        for pair_key, answer in rng.sample(sorted(simplified.items()),
                                           min(40, len(simplified))):
            print(f"  {pair_key} -> {answer}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())