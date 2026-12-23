"""Run the refresh, export the data as plain files, or check the
environment data.

    python -m cveque_lib refresh [--years 2024,2025] [--data-dir DIR]
    python -m cveque_lib export FOLDER [--data-dir DIR]
    python -m cveque_lib check-environment [folder]
    python -m cveque_lib check-products [--data-dir DIR] [folder]
    python -m cveque_lib check-known [--data-dir DIR] [known.json]
    python -m cveque_lib check-updates [--data-dir DIR] [--limit N] [--all]

The HTTP server is a separate package: ``python -m cveque_api``.
"""

import sys
from pathlib import Path

from . import environment
from .refresh import main as refresh_main


def _check_environment(folder) -> int:
    """check-environment: every problem on its own line, exit 1; or the one
    "are fine" line, exit 0. The hints (a tag used only once) come after
    the line and never fail the check."""
    target = Path(folder) if folder else environment.shipped_dir()
    data, problems = environment.read_files(target)
    problems = problems + environment.check(data)
    if problems:
        print("\n".join(problems), flush=True)
        print(f"{len(problems)} to fix", flush=True)
        return 1
    entities, products, rows, parsers = environment.counts(data)
    print(
        f"{entities} entities, {products} products, {rows} table rows and "
        f"{parsers} parsers are fine",
        flush=True,
    )
    for hint in environment.tag_hints(data):
        print(hint, flush=True)
    return 0


def _check_products(argv) -> int:
    """check-products: every product's cpe names against the snapshot.
    The full table comes first, then the problems (a similar name no
    product covers and that is not in cpe_not, a cpe the snapshot does
    not know), exit 1; or the "are fine" line, exit 0."""
    import argparse

    from . import check_products, store
    from .config import ConfigError, Settings, load_settings
    from .refresh import read_pointer

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib check-products",
        description=(
            "Check every product's cpe names against the snapshot."
        ),
    )
    parser.add_argument(
        "folder", nargs="?", default=None,
        help="the environment data folder (default: the shipped one)",
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="snapshot directory (default: THREAT_DATA_DIR)",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2
    data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir
    snapshot_path = read_pointer(data_dir)
    if snapshot_path is None:
        print(
            "check-products failed: no snapshot in "
            f"{data_dir} (run refresh first)",
            file=sys.stderr, flush=True,
        )
        return 2

    target = Path(args.folder) if args.folder else environment.shipped_dir()
    data, env_problems = environment.read_files(target)
    if env_problems:
        print("\n".join(env_problems), file=sys.stderr, flush=True)
        print(f"{len(env_problems)} environment problems to fix",
              file=sys.stderr, flush=True)
        return 1

    conn = store.open_read(snapshot_path)
    try:
        rows, problems, lists = check_products.check(conn, data)
    finally:
        conn.close()

    for line in check_products.format_table(rows):
        print(line, flush=True)
    for line in check_products.format_lists(lists):
        print(line, flush=True)
    if problems:
        print(f"\n{len(problems)} to fix", flush=True)
        for problem in problems:
            print(f"  {problem}", flush=True)
        return 1
    print(
        f"\n{len(rows)} products, every cpe name decided, are fine",
        flush=True,
    )
    return 0


def _check_known(argv) -> int:
    """check-known: the hand-written known CVEs against the real snapshot,
    asked through the public lookup. Every case on its own line (a table of
    CVE, product, version, answer), then the four numbers - right, maybe,
    wrong, NVD differs. Exit 1 when any case is "wrong" (an affected version
    that answers "no", a repaired one still "affected", or a case the
    snapshot cannot run); the "NVD differs" and "maybe" cases are printed
    but never fail."""
    import argparse

    from . import Library, check_known, store
    from .config import ConfigError, Settings, load_settings
    from .refresh import read_pointer

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib check-known",
        description=(
            "Run the hand-written known CVEs (tests/known.json) through the "
            "public lookup on the snapshot; the affected version must never "
            "answer 'no'."
        ),
    )
    parser.add_argument(
        "known", nargs="?", default=None,
        help="the known.json file (default: the shipped tests/known.json)",
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="snapshot directory (default: THREAT_DATA_DIR)",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2
    data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir
    snapshot_path = read_pointer(data_dir)
    if snapshot_path is None:
        print(
            f"check-known failed: no snapshot in {data_dir} (run refresh "
            "first)",
            file=sys.stderr, flush=True,
        )
        return 2

    known = Path(args.known) if args.known else check_known.known_path()
    cases, problems = check_known.load_cases(known)
    if problems:
        print("\n".join(problems), file=sys.stderr, flush=True)
        print(f"{len(problems)} problems in {known}", file=sys.stderr,
              flush=True)
        return 1

    lib = Library(Settings(data_dir=data_dir, plugins=settings.plugins))
    conn = store.open_read(snapshot_path)
    try:
        results = check_known.check(lib, conn, cases)
    finally:
        conn.close()

    for line in check_known.format_results(results):
        print(line, flush=True)
    bad = check_known.failures(results)
    if bad:
        print(f"\n{len(bad)} of {len(results)} wrong", flush=True)
        for result in bad:
            detail = result["status"]
            if result["status"] == "ok":
                detail = (
                    f"affected={result['affected']} "
                    f"repaired={result['repaired']}"
                )
            print(f"  {result['cve']} ({result['product']}): {detail}",
                  flush=True)
    print("", flush=True)
    print(check_known.summary_line(results), flush=True)
    return 1 if bad else 0


def _check_updates(argv) -> int:
    """check-updates: the repair rule checked against the rows. Every
    product looked up at three versions each; the advised version's counted
    repairs and maybes re-derived from the rows. Every mismatch on its own
    line, exit 1; or the "are fine" line, exit 0."""
    import argparse

    from . import check_updates, store
    from .config import ConfigError, load_settings
    from .refresh import read_pointer

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib check-updates",
        description=(
            "Look every product up and check its update and near by "
            "re-judging the rows at the advised version."
        ),
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="snapshot directory (default: THREAT_DATA_DIR)",
    )
    parser.add_argument(
        "--limit", type=int, default=400,
        help="check at most this many products (default 400)",
    )
    parser.add_argument(
        "--all", action="store_true",
        help="check every product (slow on the real snapshot)",
    )
    parser.add_argument(
        "--versions", type=int, default=3,
        help="versions to look each product up at (default 3)",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2
    data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir
    snapshot_path = read_pointer(data_dir)
    if snapshot_path is None:
        print(
            f"check-updates failed: no snapshot in {data_dir} (run refresh "
            "first)",
            file=sys.stderr, flush=True,
        )
        return 2

    conn = store.open_read(snapshot_path)
    try:
        product_ids = [pid for _num, pid, _cves in store.iter_products(conn)]
        if not args.all and len(product_ids) > args.limit:
            step = max(1, len(product_ids) // args.limit)
            product_ids = product_ids[::step][: args.limit]
        checked, failures = check_updates.check(
            conn, product_ids, args.versions
        )
    finally:
        conn.close()

    if failures:
        for _product_id, _version, detail in failures:
            print(f"  {detail}", flush=True)
        print(f"\n{len(failures)} of {checked} lookups reassure wrongly",
              flush=True)
        return 1
    print(
        f"{checked} lookups over {len(product_ids)} products: every advised "
        "version really repairs what it counts, are fine",
        flush=True,
    )
    return 0


def _export(argv) -> int:
    """export: write the snapshot and the environment as plain files."""
    import argparse
    import json

    from . import Library
    from .config import ConfigError, Settings, load_settings
    from .errors import LibraryError
    from .export import check_folder

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib export",
        description=(
            "Write the snapshot and the environment as plain static files."
        ),
    )
    parser.add_argument(
        "folder",
        help="the folder to write the export into: new, empty, or one "
             "of ours",
    )
    parser.add_argument(
        "--data-dir", default=None,
        help="snapshot directory (default: THREAT_DATA_DIR)",
    )
    args = parser.parse_args(argv)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2

    try:
        check_folder(args.folder)
    except LibraryError as exc:
        # task 59: a folder that is not ours to write in is a usage
        # error, exit 2, and nothing is written or renamed
        print(f"export failed: {exc.message}", file=sys.stderr, flush=True)
        return 2

    data_dir = Path(args.data_dir) if args.data_dir else settings.data_dir
    lib = Library(Settings(data_dir=data_dir, plugins=settings.plugins))
    try:
        summary = lib.export(args.folder, log=print)
    except LibraryError as exc:
        print(f"export failed: {exc.message}", file=sys.stderr, flush=True)
        return 2 if exc.code == "validation" else 1
    except Exception as exc:  # noqa: BLE001 - report any failure, exit non-zero
        print(f"export failed: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        return 1
    print(json.dumps(summary), flush=True)
    return 0


def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else list(argv))
    if raw[:1] == ["check-environment"]:
        return _check_environment(raw[1] if len(raw) > 1 else None)
    if raw[:1] == ["check-products"]:
        return _check_products(raw[1:])
    if raw[:1] == ["check-known"]:
        return _check_known(raw[1:])
    if raw[:1] == ["check-updates"]:
        return _check_updates(raw[1:])
    if raw[:1] == ["refresh"]:
        return refresh_main(raw[1:])
    if raw[:1] == ["export"]:
        return _export(raw[1:])
    print(
        "usage: python -m cveque_lib "
        "refresh | export | check-environment | check-products | "
        "check-known | check-updates",
        file=sys.stderr,
        flush=True,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())