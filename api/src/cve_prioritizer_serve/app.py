"""The thin HTTP API: a route table, a dispatcher and the error map.

The library does all the work. This turns a request into a library call
(``library.run(name, values)``), sends the library's answer and maps an
error code to a status. There is no ``if`` about a value, no database and no
loop over results here; the two exceptions the contract puts in HTTP are the
503 of ``/health`` and the ``ETag`` of ``/environment``. Request bodies and
CVE lists are never logged.
"""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from cve_prioritizer_lib import Library, LibraryError

from .settings import load_settings
from .data_files import (
    export_after_refresh, mount_data_files, start_export_if_missing,
)
from .web import (
    SECURITY_HEADERS, BodyTooLargeError, add_middleware, etag_matches,
    mount_site, not_modified_response,
)

# path and method to operation. GET also answers HEAD.
ROUTES = (
    (("GET", "HEAD"), "/api/v1/health", "health"),
    (("GET", "HEAD"), "/api/v1/meta", "meta"),
    (("GET", "HEAD"), "/api/v1/environment", "environment"),
    (("GET", "HEAD"), "/api/v1/sources", "sources"),
    (("GET", "HEAD"), "/api/v1/overview", "overview"),
    (("GET", "HEAD"), "/api/v1/products", "products"),
    (("GET", "HEAD"), "/api/v1/cves/{cve_id}", "cve"),
    (("POST",), "/api/v1/score", "score"),
    (("POST",), "/api/v1/lookup", "lookup"),
)

# One table from error code to status; the library never names a status.
ERROR_STATUS = {
    "validation": 422,
    "too_many_cves": 413,
    "too_many_results": 422,
    "not_found": 404,
    "no_data": 503,
    "internal": 500,
}

# These read the request body, so they are async and hand the blocking work
# to a worker thread; the rest are plain defs, which FastAPI runs in a worker.
_BODY_OPS = frozenset({"score", "lookup"})


async def _json_object(request: Request) -> dict:
    """The request body as a JSON object; a LibraryError for anything else."""
    try:
        payload = await request.json()
    except RecursionError:
        raise LibraryError("validation", "request body is too deeply nested")
    except ValueError:
        raise LibraryError("validation", "request body must be valid JSON")
    if not isinstance(payload, dict):
        raise LibraryError("validation", "request body must be a JSON object")
    return payload


def _environment(library: Library, request: Request):
    """GET /environment: 304 on a matching If-None-Match, else the data with
    its ETag. Cache-Control is set by the middleware."""
    etag = '"' + library.environment_version() + '"'
    if etag_matches(request.headers.get("if-none-match"), etag):
        return not_modified_response(etag)
    return JSONResponse(library.environment(), headers={"ETag": etag})


def _endpoint(library: Library, op_name: str):
    """Build the handler of one operation."""
    if op_name in _BODY_OPS:
        async def endpoint(request: Request):
            values = await _json_object(request)
            return await run_in_threadpool(library.run, op_name, values)
        return endpoint

    def endpoint(request: Request):
        if op_name == "environment":
            return _environment(library, request)
        values = {**dict(request.query_params), **request.path_params}
        result = library.run(op_name, values)
        if op_name == "health" and result.get("status") == "no_data":
            return JSONResponse(result, status_code=503)
        return result

    return endpoint


# ------------------------------------------------------------- error handling
# The contract's shape, {"error": {"code", "message"}}, never {"detail"}.

def _error_response(code, message, status, headers=None):
    response = JSONResponse(
        {"error": {"code": code, "message": message}}, status_code=status
    )
    for key, value in (headers or {}).items():
        response.headers[key] = value
    return response


async def library_error_handler(request: Request, exc: LibraryError):
    return _error_response(exc.code, exc.message, ERROR_STATUS.get(exc.code, 500))


async def body_too_large_handler(request: Request, exc: BodyTooLargeError):
    return _error_response("body_too_large",
                           "request body exceeds the 1 MiB limit", 413)


async def internal_error_handler(request: Request, exc: Exception):
    # Never include exception text. This runs outside the security-headers
    # middleware, so the headers are set here explicitly.
    return _error_response("internal", "internal server error", 500,
                           {"cache-control": "no-store", **SECURITY_HEADERS})


async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        code, message = "not_found", "not found"
    elif exc.status_code == 405:
        code, message = "method_not_allowed", "method not allowed"
    elif 400 <= exc.status_code < 500:
        code, message = "validation", "invalid request"
    else:
        code, message = "internal", "server error"
    return _error_response(code, message, exc.status_code, exc.headers)


async def request_validation_handler(request: Request, exc: RequestValidationError):
    return _error_response("validation", "request validation failed", 422)


def create_app(settings=None, library=None) -> FastAPI:
    """Build the API app. The library defaults to one from settings.lib."""
    settings = settings if settings is not None else load_settings()
    library = library if library is not None else Library(settings.lib)
    # The environment data ships with the library. A mistake in a shipped
    # file stops the start here, with every problem in the message.
    library.environment()
    if settings.site_dir is not None:
        site_dir = Path(settings.site_dir)
        if not site_dir.is_dir() or not (site_dir / "index.html").is_file():
            raise ValueError(
                f"site directory must exist and contain index.html: {site_dir}"
            )

    app = FastAPI(
        title="cve_prioritizer_serve", version="0.1.0",
        docs_url=None, redoc_url=None, openapi_url=None,
    )
    app.state.settings = settings
    app.state.library = library

    app.add_exception_handler(LibraryError, library_error_handler)
    app.add_exception_handler(BodyTooLargeError, body_too_large_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, request_validation_handler)
    app.add_exception_handler(Exception, internal_error_handler)

    add_middleware(app, settings)

    for methods, path, op_name in ROUTES:
        app.add_api_route(path, _endpoint(library, op_name), methods=list(methods))

    # the data files at /data/ (task 24): the export the server writes
    # after every refresh; added before the site, so /data/ never falls
    # through to it. A snapshot without an export at the start is
    # exported in the background, the page answers meanwhile - with or
    # without the auto-refresh loop.
    export_dir = None
    if settings.export:
        export_dir = Path(settings.lib.data_dir) / "files"
        mount_data_files(app, export_dir)
        start_export_if_missing(library, export_dir)

    if settings.site_dir is not None:
        mount_site(app, settings.site_dir)

    if library.settings.auto_refresh:
        if export_dir is not None:
            library.start_auto_refresh(
                do_refresh=export_after_refresh(library, export_dir)
            )
        else:
            library.start_auto_refresh()

    return app