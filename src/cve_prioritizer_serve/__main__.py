"""Run the API server or check the environment data.

    python -m cve_prioritizer_serve                 the server
    python -m cve_prioritizer_serve check-environment [folder]
"""

import argparse
import logging
import sys
from pathlib import Path

import uvicorn

from .api import create_app
from .config import ConfigError, load_settings


def _configure_console_logging() -> None:
    """Show this package's INFO log on the console. uvicorn configures only
    its own loggers, so without a handler here the auto-refresh thread's
    refresh lines (logged at INFO through the module logger) would be
    dropped. Called once when the server starts."""
    pkg = logging.getLogger("cve_prioritizer_serve")
    if not pkg.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        pkg.addHandler(handler)
    pkg.setLevel(logging.INFO)


def _check_environment(folder) -> int:
    """check-environment: every problem on its own line, exit 1; or the one
    "are fine" line, exit 0."""
    from . import environment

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


def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else list(argv))
    if raw[:1] == ["check-environment"]:
        return _check_environment(raw[1] if len(raw) > 1 else None)

    _configure_console_logging()
    parser = argparse.ArgumentParser(prog="python -m cve_prioritizer_serve")
    parser.add_argument(
        "--site", default=None,
        help="folder to serve at / (must be an existing folder with index.html)",
    )
    parser.add_argument("--host", default=None, help="bind address (default: THREAT_HOST)")
    parser.add_argument("--port", type=int, default=None,
                        help="bind port (default: THREAT_PORT)")
    parser.add_argument("--auto-refresh", action="store_true", default=None,
                        help="enable the background refresh thread")
    args = parser.parse_args(raw)

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2

    if args.host is not None:
        settings.host = args.host
    if args.port is not None:
        settings.port = args.port
    if args.auto_refresh:
        settings.auto_refresh = True
    if args.site is not None:
        settings.site_dir = Path(args.site)

    try:
        app = create_app(settings)
    except ValueError as exc:
        print(str(exc), file=sys.stderr, flush=True)
        return 2

    # access_log off: uvicorn's log would record /cves/<ID> paths
    uvicorn.run(app, host=settings.host, port=settings.port, access_log=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
