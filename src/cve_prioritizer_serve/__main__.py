"""Run the API server: python -m cve_prioritizer_serve"""

import argparse
import sys
from pathlib import Path

import uvicorn

from .api import create_app
from .config import ConfigError, load_settings


def main(argv=None) -> int:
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
    args = parser.parse_args(argv)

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
