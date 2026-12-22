"""Run the refresh, export the data as plain files, or check the
environment data.

    python -m cveque_lib refresh [--years 2024,2025] [--data-dir DIR]
    python -m cveque_lib export FOLDER [--data-dir DIR]
    python -m cveque_lib check-environment [folder]
    python -m cveque_lib check-products [--data-dir DIR] [folder]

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


def _export(argv) -> int:
    """export: write the snapshot and the environment as plain files."""
    import argparse
    import json

    from . import Library
    from .config import ConfigError, Settings, load_settings
    from .errors import LibraryError

    parser = argparse.ArgumentParser(
        prog="python -m cveque_lib export",
        description=(
            "Write the snapshot and the environment as plain static files."
        ),
    )
    parser.add_argument("folder", help="the folder to write the export into")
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
    lib = Library(Settings(data_dir=data_dir, plugins=settings.plugins))
    try:
        summary = lib.export(args.folder, log=print)
    except LibraryError as exc:
        print(f"export failed: {exc.message}", file=sys.stderr, flush=True)
        return 1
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
    if raw[:1] == ["refresh"]:
        return refresh_main(raw[1:])
    if raw[:1] == ["export"]:
        return _export(raw[1:])
    print(
        "usage: python -m cveque_lib "
        "refresh | export | check-environment | check-products",
        file=sys.stderr,
        flush=True,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())