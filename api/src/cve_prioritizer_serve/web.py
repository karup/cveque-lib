"""The HTTP-only pieces: the middleware stack (security headers, body
limit, gzip, CORS), the static site and the ETag matching. Nothing here
knows about CVEs or the database."""

import re
from pathlib import Path

from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse, Response
from starlette.routing import Match, Mount
from starlette.staticfiles import StaticFiles

from cve_prioritizer_lib import LibraryError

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


class SiteFiles(StaticFiles):
    """Site files that refuse any path with a part starting with ".".

    The path arriving here has already been normalised by StaticFiles
    (os.path.normpath), so check both "/" and os.sep as separators.
    """

    async def get_response(self, path, scope):
        parts = [part for part in re.split(r"[/\\]+", path) if part]
        if any(part.startswith(".") for part in parts):
            raise LibraryError("not_found", "not found")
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


def etag_matches(header, etag):
    """If-None-Match: "*" or a list of etags, one of them ours."""
    if not isinstance(header, str):
        return False
    for candidate in header.split(","):
        candidate = candidate.strip()
        if candidate.startswith(("W/", "w/")):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def not_modified_response(etag):
    """The 304 of a revalidated GET /environment."""
    return Response(status_code=304, headers={"ETag": etag})


def add_middleware(app, settings):
    """The HTTP middleware stack, innermost first: gzip, body limit, CORS,
    security headers."""
    app.add_middleware(GZipMiddleware, minimum_size=GZIP_MIN_SIZE)
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )
    app.add_middleware(SecurityHeadersMiddleware)


def mount_site(app, site_dir):
    """Serve a static folder at /; added last, so the API routes win."""
    site_dir = Path(site_dir).resolve()

    @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    async def site_index():
        return FileResponse(site_dir / "index.html")

    app.router.routes.append(
        SiteMount("/", SiteFiles(directory=str(site_dir)), name="site")
    )