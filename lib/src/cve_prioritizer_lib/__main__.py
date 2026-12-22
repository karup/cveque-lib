"""Run the refresh, export the data as plain files, or check the
environment data.

    python -m cve_prioritizer_lib refresh [--years 2024,2025] [--data-dir DIR]
    python -m cve_prioritizer_lib export FOLDER [--data-dir DIR]
    python -m cve_prioritizer_lib check-environment [folder]

The HTTP server is a separate package: ``python -m cve_prioritizer_serve``.
"""

import sys
from pathlib import Path

from . import environment
from .refresh import main as refresh_main


def _check_environment(folder) -> int:
    """check-environment: every problem on its own line, exit 1; or the one
    "are fine" line, exit 0."""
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
    return 0


def _export(argv) -> int:
    """export: write the snapshot and the environment as plain files."""
    import argparse
    import json

    from . import Library
    from .config import ConfigError, Settings, load_settings
    from .errors import LibraryError

    parser = argparse.ArgumentParser(
        prog="python -m cve_prioritizer_lib export",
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
    if raw[:1] == ["refresh"]:
        return refresh_main(raw[1:])
    if raw[:1] == ["export"]:
        return _export(raw[1:])
    print(
        "usage: python -m cve_prioritizer_lib "
        "refresh | export | check-environment",
        file=sys.stderr,
        flush=True,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())