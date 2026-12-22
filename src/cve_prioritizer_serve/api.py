"""FastAPI app factory for the read-only snapshot API.

One read-only SQLite connection per request, following current.txt. No
endpoint ever downloads or triggers a refresh; only the optional background
auto-refresh thread does. Request bodies and CVE lists are never logged.
"""

import logging
import math
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse
from starlette.routing import Match, Mount
from starlette.staticfiles import StaticFiles

from . import environment, service, store, versions
from .config import MAX_BODY_BYTES, load_settings
from .refresh import (
    REFRESH_CHECK_SECONDS,
    REFRESH_RETRY_SECONDS,
    RefreshError,
    RefreshLocked,
    needs_refresh,
    parse_built_at,
    read_pointer,
    refresh,
)
from .sources import SourceError

logger = logging.getLogger(__name__)

NVD_NOTICE = (
    "This product uses data from the NVD API but is not endorsed or certified "
    "by the NVD."
)
STALE_SECONDS = 48 * 3600
GZIP_MIN_SIZE = 1024  # compress responses over 1 KB

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "content-security-policy": CONTENT_SECURITY_POLICY,
}


class SecurityHeadersMiddleware:
    """Security headers on every response.

    API responses get Cache-Control: no-store; site responses get
    Cache-Control: no-cache. Any Cache-Control set further in is replaced.
    The one exception is GET /environment: it serves shipped static data and
    is revalidated with an ETag, so it gets no-cache like the site.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        is_api = path == "/api" or path.startswith("/api/")
        cacheable = not is_api or path == "/api/v1/environment"
        cache_control = b"no-cache" if cacheable else b"no-store"

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() != b"cache-control"
                ]
                headers.extend(
                    [(key.encode(), value.encode()) for key, value in SECURITY_HEADERS.items()]
                )
                headers.append((b"cache-control", cache_control))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class ApiError(Exception):
    """An error with a contract-shaped response."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class BodyTooLargeError(Exception):
    """Request body exceeded the size limit."""


class BodyLimitMiddleware:
    """Reject POST bodies over max_bytes while they stream.

    Counts bytes as they arrive, so the 1 MiB limit holds for chunked bodies
    that send no Content-Length. The check happens before the body is fully
    received; the exception is mapped to a 413 body_too_large response.
    """

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        total = 0

        async def counting_receive():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes:
                    raise BodyTooLargeError()
            return message

        await self.app(scope, counting_receive, send)


def _coerce_option(raw, key: str, *, as_int: bool = False,
                   lo=None, hi=None, allowed=None):
    """Validate one threshold/version option. Raises ApiError 422."""
    label = f"'{key}'"
    if isinstance(raw, bool):
        raise ApiError(422, "validation", f"{label} must be a number")
    if isinstance(raw, str):
        text = raw.strip()
        try:
            value = float(text)
        except ValueError:
            raise ApiError(422, "validation", f"{label} must be a number")
    elif isinstance(raw, (int, float)):
        try:
            value = float(raw)
        except OverflowError:
            # an integer too large to convert to float
            raise ApiError(422, "validation", f"{label} must be a number")
    else:
        raise ApiError(422, "validation", f"{label} must be a number")
    if not math.isfinite(value):
        raise ApiError(422, "validation", f"{label} must be finite")
    if as_int:
        if value != int(value):
            raise ApiError(422, "validation", f"{label} must be an integer")
        value = int(value)
    if lo is not None and value < lo:
        raise ApiError(422, "validation", f"{label} must be between {lo} and {hi}")
    if hi is not None and value > hi:
        raise ApiError(422, "validation", f"{label} must be between {lo} and {hi}")
    if allowed is not None and value not in allowed:
        raise ApiError(422, "validation", f"{label} must be one of {sorted(allowed)}")
    return value


async def _json_object(request: Request) -> dict:
    """The request body as a JSON object; 422 for anything else."""
    try:
        payload = await request.json()
    except RecursionError:
        raise ApiError(422, "validation", "request body is too deeply nested")
    except ValueError:
        raise ApiError(422, "validation", "request body must be valid JSON")
    if not isinstance(payload, dict):
        raise ApiError(422, "validation", "request body must be a JSON object")
    return payload


def _score_options(payload: dict, settings):
    """The options POST /score and POST /lookup share.

    Returns (cvss_threshold, epss_threshold, cvss_version, metrics, facts);
    metrics is None when the request names none, else the distinct names in
    request order. facts is a boolean, False by default. Raises ApiError 422
    for anything that does not fit.
    """
    cvss_threshold = _coerce_option(
        payload.get("cvss_threshold", settings.cvss_threshold),
        "cvss_threshold", lo=0.0, hi=10.0,
    )
    epss_threshold = _coerce_option(
        payload.get("epss_threshold", settings.epss_threshold),
        "epss_threshold", lo=0.0, hi=1.0,
    )
    cvss_version = _coerce_option(
        payload.get("cvss_version", settings.cvss_version),
        "cvss_version", as_int=True, allowed={3, 4},
    )
    metrics_option = payload.get("metrics")
    metrics = None
    if metrics_option is not None:
        if not isinstance(metrics_option, list):
            raise ApiError(
                422, "validation", "'metrics' must be a list of strings"
            )
        if len(metrics_option) > 20:
            raise ApiError(
                422, "validation", "at most 20 metrics per request"
            )
        for item in metrics_option:
            if not isinstance(item, str):
                raise ApiError(
                    422, "validation", "'metrics' must be a list of strings"
                )
        # duplicates ignored, request order kept
        metrics = list(dict.fromkeys(metrics_option))
    facts = payload.get("facts", False)
    if not isinstance(facts, bool):
        raise ApiError(422, "validation", "'facts' must be a boolean")
    return cvss_threshold, epss_threshold, cvss_version, metrics, facts


def _known_metrics(conn, metrics):
    """422 when a named plugin metric is unknown in this snapshot."""
    if not metrics:
        return
    known = store.resolve_metric_nums(conn, metrics)
    if len(known) != len(metrics):
        raise ApiError(422, "validation", "unknown plugin metric")


def _coerce_limit(raw, *, lo: int, hi: int, default: int) -> int:
    """One small integer query parameter; 422 for anything else.

    A digit text longer than int() takes (more than 4300 digits) is a 422,
    never a 500.
    """
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise ApiError(422, "validation", "'limit' must be an integer")
    if value < lo or value > hi:
        raise ApiError(422, "validation", f"'limit' must be between {lo} and {hi}")
    return value


# POST /lookup bounds, from the contract.
MAX_SYSTEMS = 100
MAX_REF_LEN = 64
MAX_PRODUCTS = 10
MAX_VERSION_LEN = 64


def _lookup_systems(submitted):
    """Validate and normalise the "systems" list; 422 for anything else.

    Nothing a user sent ever comes back in an error text: product names and
    versions are as private as CVE lists. A ref or a product id that UTF-8
    cannot encode is replaced, so the answer stays encodable.
    """
    if not isinstance(submitted, list):
        raise ApiError(422, "validation", "'systems' must be a list")
    if not submitted:
        raise ApiError(422, "validation", "'systems' must not be empty")
    if len(submitted) > MAX_SYSTEMS:
        raise ApiError(
            422, "validation", f"at most {MAX_SYSTEMS} systems per request"
        )
    systems = []
    refs = set()
    for item in submitted:
        if not isinstance(item, dict):
            raise ApiError(422, "validation", "each system must be an object")
        ref = item.get("ref")
        if not isinstance(ref, str):
            raise ApiError(422, "validation", "'ref' must be a string")
        ref = ref.strip()
        if not ref or len(ref) > MAX_REF_LEN:
            raise ApiError(
                422, "validation", f"'ref' must be 1 to {MAX_REF_LEN} characters"
            )
        if ref in refs:
            raise ApiError(422, "validation", "'ref' must be unique")
        refs.add(ref)
        products = item.get("products")
        if not isinstance(products, list):
            raise ApiError(422, "validation", "'products' must be a list of strings")
        if not products or len(products) > MAX_PRODUCTS:
            raise ApiError(
                422, "validation",
                f"each system needs 1 to {MAX_PRODUCTS} products",
            )
        clean = []
        seen = set()
        for product in products:
            if not isinstance(product, str):
                raise ApiError(422, "validation", "'products' must be a list of strings")
            product = product.strip()
            if not product:
                raise ApiError(422, "validation", "'products' must not be empty")
            if product in seen:
                continue  # the same product twice adds nothing
            seen.add(product)
            clean.append(product)
        version = item.get("version")
        if version is not None and not isinstance(version, str):
            raise ApiError(422, "validation", "'version' must be a string or null")
        if version is not None and len(version.strip()) > MAX_VERSION_LEN:
            raise ApiError(
                422, "validation",
                f"'version' must be up to {MAX_VERSION_LEN} characters",
            )
        systems.append(
            {
                "ref": service.utf8_safe(ref),
                "products": [service.utf8_safe(product) for product in clean],
                "version": versions.normalize_version(version),
            }
        )
    return systems


class SiteFiles(StaticFiles):
    """Site files that refuse any path with a part starting with ".".

    The path arriving here has already been normalised by StaticFiles
    (os.path.normpath), so check both "/" and os.sep as separators.
    """

    async def get_response(self, path, scope):
        parts = [part for part in re.split(r"[/\\]+", path) if part]
        if any(part.startswith(".") for part in parts):
            raise ApiError(404, "not_found", "not found")
        return await super().get_response(path, scope)


class SiteMount(Mount):
    """Site mount that never matches /api paths.

    Without this, an unknown /api route would fall through to the site
    folder and answer a plain static-file 404 instead of the contract
    error shape.
    """

    def matches(self, scope):
        path = scope.get("path", "")
        if path == "/api" or path.startswith("/api/"):
            return Match.NONE, {}
        return super().matches(scope)


def _error_sentence(exc) -> str:
    """A fixed, safe sentence for /meta; details stay in the server log."""
    if isinstance(exc, RefreshLocked):
        return "Another refresh is running"
    if isinstance(exc, SourceError):
        return "Download failed"
    if isinstance(exc, RefreshError):
        return "Downloaded data failed checks"
    return "Refresh failed"


def _auto_refresh_loop(app, settings, *, sleep=time.sleep,
                       check=needs_refresh, do_refresh=refresh,
                       interval=REFRESH_CHECK_SECONDS):
    """Refresh at startup when data is missing or over 24 h old, then check
    every hour (needs_refresh decides whether work is due), or every five
    minutes while there is no data to serve at all. Runs on a
    background thread; requests keep working meanwhile because readers
    follow current.txt and the swap is atomic. The refresh log goes to the
    module logger, so with --auto-refresh the lines reach the server log
    instead of being dropped."""
    def log(message):
        logger.info(message)

    while True:
        try:
            if check(settings.data_dir):
                app.state.refreshing = True
                app.state.last_refresh_error = None
                try:
                    do_refresh(settings.data_dir, log=log)
                except Exception as exc:  # noqa: BLE001 - keep serving old data
                    logger.warning("refresh failed", exc_info=True)
                    app.state.last_refresh_error = _error_sentence(exc)
                finally:
                    app.state.refreshing = False
        except Exception as exc:  # noqa: BLE001
            logger.warning("refresh check failed", exc_info=True)
            app.state.last_refresh_error = _error_sentence(exc)
        no_data = read_pointer(settings.data_dir) is None
        sleep(min(interval, REFRESH_RETRY_SECONDS) if no_data else interval)


def create_app(settings=None) -> FastAPI:
    """Build the API app. settings defaults to load_settings()."""
    settings = settings if settings is not None else load_settings()
    # The environment data ships with the package. A mistake in a shipped
    # file stops the start here, with every problem in the message.
    environment.load_environment()
    if settings.site_dir is not None:
        site_dir = Path(settings.site_dir)
        if not site_dir.is_dir() or not (site_dir / "index.html").is_file():
            raise ValueError(
                f"site directory must exist and contain index.html: {site_dir}"
            )

    app = FastAPI(
        title="cve_prioritizer_serve",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.refreshing = False
    app.state.last_refresh_error = None

    # ---- data access -------------------------------------------------

    def db_file():
        """The current build path, via the shared pointer reader.

        The name counts only as a plain threat-*.db file name; a pointer
        that does not resolve yields None and the API answers no_data.
        """
        return read_pointer(settings.data_dir)

    # Built-in source row counts, worked out once per snapshot, not per
    # request. Keyed by the build path; a new build recomputes.
    counts_cache = {"path": None, "counts": None}

    def builtin_counts(conn):
        path = db_file()
        if counts_cache["path"] == path and counts_cache["counts"] is not None:
            return counts_cache["counts"]
        counts = (
            store.count_cves(conn),
            store.count_epss(conn),
            store.count_kev(conn),
        )
        counts_cache["path"] = path
        counts_cache["counts"] = counts
        return counts

    def open_db():
        path = db_file()
        if path is None:
            return None
        try:
            conn = store.open_read(path)
        except sqlite3.Error:
            return None
        try:
            # Probe the file now: a corrupt build raises here instead of
            # inside an endpoint, so callers answer 503 no_data, not 500.
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.Error:
            conn.close()
            return None
        return conn

    def require_db():
        conn = open_db()
        if conn is None:
            raise ApiError(503, "no_data", "no snapshot data available")
        return conn

    # ---- error handling ----------------------------------------------

    async def api_error_handler(request: Request, exc: ApiError):
        return JSONResponse(
            {"error": {"code": exc.code, "message": exc.message}},
            status_code=exc.status,
        )

    async def body_too_large_handler(request: Request, exc: BodyTooLargeError):
        return JSONResponse(
            {
                "error": {
                    "code": "body_too_large",
                    "message": "request body exceeds the 1 MiB limit",
                }
            },
            status_code=413,
        )

    async def internal_error_handler(request: Request, exc: Exception):
        # Never include exception text in the response. This handler runs
        # outside the security-headers middleware, so the headers are set
        # here explicitly.
        return JSONResponse(
            {"error": {"code": "internal", "message": "internal server error"}},
            status_code=500,
            headers={"cache-control": "no-store", **SECURITY_HEADERS},
        )

    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        # Routing-level failures (unknown paths, wrong methods) must use
        # the contract error shape, never {"detail": ...}.
        if exc.status_code == 404:
            code, message = "not_found", "not found"
        elif exc.status_code == 405:
            code, message = "method_not_allowed", "method not allowed"
        elif 400 <= exc.status_code < 500:
            code, message = "validation", "invalid request"
        else:
            code, message = "internal", "server error"
        response = JSONResponse(
            {"error": {"code": code, "message": message}},
            status_code=exc.status_code,
        )
        for key, value in (exc.headers or {}).items():
            response.headers[key] = value
        return response

    async def request_validation_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            {"error": {"code": "validation", "message": "request validation failed"}},
            status_code=422,
        )

    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(BodyTooLargeError, body_too_large_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, request_validation_handler)
    app.add_exception_handler(Exception, internal_error_handler)

    # ---- middleware (added innermost first: gzip, body limit, CORS,
    #      security headers outermost) ----
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MIN_SIZE)
    app.add_middleware(BodyLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )
    app.add_middleware(SecurityHeadersMiddleware)

    # ---- routes -------------------------------------------------------

    @app.api_route("/api/v1/health", methods=["GET", "HEAD"])
    def health():
        conn = open_db()
        available = conn is not None
        if conn is not None:
            conn.close()
        return JSONResponse(
            {"status": "ok" if available else "no_data",
             "refreshing": bool(app.state.refreshing)},
            status_code=200 if available else 503,
        )

    @app.api_route("/api/v1/meta", methods=["GET", "HEAD"])
    def meta():
        conn = require_db()
        try:
            snapshot = store.get_meta(conn)
        finally:
            conn.close()
        built_at = snapshot.get("built_at")
        built = parse_built_at(built_at)
        stale = True if built is None else (
            (datetime.now(timezone.utc) - built).total_seconds() > STALE_SECONDS
        )
        return {
            "built_at": built_at,
            "epss_date": snapshot.get("epss_date") or None,
            "kev_version": snapshot.get("kev_version") or None,
            "cve_count": int(snapshot.get("cve_count") or 0),
            "stale": stale,
            "refreshing": bool(app.state.refreshing),
            "last_refresh_error": app.state.last_refresh_error,
            "limits": {"max_cves": settings.max_cves},
            "defaults": {
                "cvss_threshold": settings.cvss_threshold,
                "epss_threshold": settings.epss_threshold,
                "cvss_version": settings.cvss_version,
            },
            "notice": NVD_NOTICE,
        }

    @app.api_route("/api/v1/environment", methods=["GET", "HEAD"])
    def environment_endpoint(request: Request):
        """The decision table, the building blocks and the parsers. Works
        without a snapshot; the ETag and the 304 live in the module."""
        return environment.environment_response(request.headers)

    @app.api_route("/api/v1/sources", methods=["GET", "HEAD"])
    def sources():
        """Where the data comes from and which metrics each source adds."""
        conn = require_db()
        try:
            snapshot = store.get_meta(conn)
            return service.sources_response(
                conn,
                built_at=snapshot.get("built_at"),
                counts=builtin_counts(conn),
            )
        finally:
            conn.close()

    @app.post("/api/v1/score")
    async def score(request: Request):
        payload = await _json_object(request)
        if "cves" not in payload:
            raise ApiError(422, "validation", "'cves' is required")
        submitted = payload["cves"]
        if not isinstance(submitted, list):
            raise ApiError(422, "validation", "'cves' must be a list of strings")
        if len(submitted) > settings.max_cves:
            raise ApiError(
                413, "too_many_cves",
                f"at most {settings.max_cves} CVE ids per request",
            )
        cvss_threshold, epss_threshold, cvss_version, metrics, facts = (
            _score_options(payload, settings)
        )

        def work():
            conn = require_db()
            try:
                valid, invalid = service.normalize_ids(submitted)
                _known_metrics(conn, metrics)
                results = service.score_ids(
                    conn, valid,
                    cvss_threshold=cvss_threshold,
                    epss_threshold=epss_threshold,
                    cvss_version=cvss_version,
                    metrics=metrics,
                    facts=facts,
                )
                snapshot = store.get_meta(conn)
            finally:
                conn.close()
            return {
                "meta": {
                    "built_at": snapshot.get("built_at"),
                    "epss_date": snapshot.get("epss_date") or None,
                    "cvss_threshold": cvss_threshold,
                    "epss_threshold": epss_threshold,
                    "cvss_version": cvss_version,
                },
                "summary": service.summarize(results),
                "invalid": invalid,
                "results": results,
            }

        # Database and scoring run in a worker thread so the event loop
        # keeps serving other requests meanwhile.
        return await run_in_threadpool(work)

    @app.api_route("/api/v1/products", methods=["GET", "HEAD"])
    def product_search(request: Request):
        """Find a product by name, for POST /lookup."""
        query = request.query_params
        if "q" not in query:
            raise ApiError(422, "validation", "'q' is required")
        text = query["q"].strip()
        if not 2 <= len(text) <= 64:
            raise ApiError(422, "validation", "'q' must be 2 to 64 characters")
        limit = _coerce_limit(query.get("limit"), lo=1, hi=50, default=20)
        conn = require_db()
        try:
            found = store.search_products(conn, text, limit=limit)
        finally:
            conn.close()
        return {"products": found}

    @app.post("/api/v1/lookup")
    async def lookup(request: Request):
        """Which CVEs affect the products and versions someone runs."""
        payload = await _json_object(request)
        if "systems" not in payload:
            raise ApiError(422, "validation", "'systems' is required")
        systems = _lookup_systems(payload["systems"])
        cvss_threshold, epss_threshold, cvss_version, metrics, facts = (
            _score_options(payload, settings)
        )

        def work():
            conn = require_db()
            try:
                _known_metrics(conn, metrics)
                try:
                    answer = service.lookup(
                        conn, systems,
                        cvss_threshold=cvss_threshold,
                        epss_threshold=epss_threshold,
                        cvss_version=cvss_version,
                        metrics=metrics,
                        facts=facts,
                    )
                except service.TooManyResults:
                    # never cut a list: ask for less instead
                    raise ApiError(
                        422, "too_many_results",
                        "too many CVEs: name a version or use fewer systems",
                    )
                except service.TooManyRows:
                    raise ApiError(
                        422, "too_many_results",
                        "too much product data for one request: "
                        "use fewer systems",
                    )
            finally:
                conn.close()
            return answer

        return await run_in_threadpool(work)

    @app.api_route("/api/v1/cves/{cve_id}", methods=["GET", "HEAD"])
    def cve_detail(cve_id: str, request: Request):
        candidate = cve_id.strip().upper()
        if not service.CVE_ID_RE.fullmatch(candidate):
            raise ApiError(422, "validation", "malformed CVE id")
        query = request.query_params
        cvss_threshold = (
            _coerce_option(query["cvss_threshold"], "cvss_threshold", lo=0.0, hi=10.0)
            if "cvss_threshold" in query else settings.cvss_threshold
        )
        epss_threshold = (
            _coerce_option(query["epss_threshold"], "epss_threshold", lo=0.0, hi=1.0)
            if "epss_threshold" in query else settings.epss_threshold
        )
        cvss_version = (
            _coerce_option(query["cvss_version"], "cvss_version", as_int=True,
                           allowed={3, 4})
            if "cvss_version" in query else settings.cvss_version
        )
        conn = require_db()
        try:
            detail = service.cve_detail(
                conn, candidate,
                cvss_threshold=cvss_threshold,
                epss_threshold=epss_threshold,
                cvss_version=cvss_version,
            )
        finally:
            conn.close()
        if detail is None:
            raise ApiError(404, "not_found", "unknown CVE")
        return detail

    # ---- optional web page (added last: API routes win) ----
    if settings.site_dir is not None:
        site_dir = Path(settings.site_dir).resolve()

        @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
        async def site_index():
            return FileResponse(site_dir / "index.html")

        app.router.routes.append(
            SiteMount("/", SiteFiles(directory=str(site_dir)), name="site")
        )

    # ---- optional background auto-refresh ----------------------------

    if settings.auto_refresh:
        import threading

        # Report refreshing at once so /health answers refreshing: true
        # while the first build is still in progress.
        try:
            app.state.refreshing = needs_refresh(settings.data_dir)
        except Exception:  # noqa: BLE001
            app.state.refreshing = True

        def _start():
            thread = threading.Thread(
                target=_auto_refresh_loop,
                args=(app, settings),
                name="auto-refresh",
                daemon=True,
            )
            app.state.auto_refresh_thread = thread
            thread.start()

        _start()

    return app
