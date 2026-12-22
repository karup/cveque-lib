"""Run the API server.

    python -m cve_prioritizer_serve [--site DIR] [--host HOST] [--port PORT]
                                    [--auto-refresh]

The refresh and the environment checker live in the library:
``python -m cve_prioritizer_lib refresh`` and
``python -m cve_prioritizer_lib check-environment``.
"""

import argparse
import logging
import sys
from pathlib import Path

import uvicorn

from .app import create_app
from .settings import ConfigError, load_settings


def _configure_console_logging() -> None:
    """Show the packages' INFO log on the console. uvicorn configures only
    its own loggers, so without a handler here the auto-refresh thread's
    refresh lines (logged at INFO through the library logger) would be
    dropped. Called once when the server starts."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    for name in ("cve_prioritizer_serve", "cve_prioritizer_lib"):
        pkg = logging.getLogger(name)
        if not pkg.handlers:
            pkg.addHandler(handler)
        pkg.setLevel(logging.INFO)


def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else list(argv))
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
        settings.lib.auto_refresh = True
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