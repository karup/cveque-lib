"""The HTTP-only pieces: the middleware stack (security headers, body
limit, gzip, CORS, the Host check), the static site and the ETag
matching. Nothing here knows about CVEs or the database."""

import re
import socket
from pathlib import Path

from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import FileResponse, Response
from starlette.routing import Match, Mount
from starlette.staticfiles import StaticFiles

from cveque_lib import LibraryError

GZIP_MIN_SIZE = 1024  # compress responses over 1 KB

# The Host names the server always answers: the local loopback addresses
# and "localhost", with any port. The bind address and the names of
# THREAT_ALLOWED_HOSTS join them (allowed_host_set).
DEFAULT_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# A Host name as a browser writes it: letters, digits, dots and hyphens,
# not starting or ending with a dot or a hyphen.
_HOST_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

# The other hosts the page may ask: only its "Check repos" does, after a press
# of its button, straight from the browser. This server never asks them.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self' data:; connect-src 'self' https://api.github.com "
    "https://raw.githubusercontent.com https://api.osv.dev; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
}


def host_warning(host):
    """One sentence when the bind address is not the local default, else
    None: there is no login, everyone who can reach the address can use
    the server. The one function both ``python -m cveque_api`` and
    ``start.py`` (which starts this same server) print it from, so both
    say the same thing."""
    if host != "127.0.0.1":
        return (
            f"warning: there is no login; everyone who can reach this "
            f"address can use the server ({host})."
        )
    return None


class SecurityHeadersMiddleware:
    """Security headers on every response.

    API responses get Cache-Control: no-store; site responses get
    Cache-Control: no-cache. Any Cache-Control set further in is replaced.
    The one exception is GET /environment: it serves shipped static data and
    is revalidated with an ETag, so it gets no-cache like the site.
    The /data/ route sets its own Cache-Control (immutable for the hashed
    files, no-cache for the index, no-store for a 404) and is left alone.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        is_api = path == "/api" or path.startswith("/api/")
        is_data = path == "/data" or path.startswith("/data/")
        cacheable = not is_api or path == "/api/v1/environment"
        cache_control = b"no-cache" if cacheable else b"no-store"

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() != b"cache-control" or is_data
                ]
                headers.extend(
                    [(key.encode(), value.encode()) for key, value in SECURITY_HEADERS.items()]
                )
                if not is_data:
                    headers.append((b"cache-control", cache_control))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodyTooLargeError(Exception):
    """Request body exceeded the size limit."""


class DataFilesGZip(GZipMiddleware):
    """GZipMiddleware that leaves /data/ alone.

    The export writes a .gz sidecar beside every file over 1 KB and the
    /data/ route sends that as it is, so there is nothing here for the
    middleware to compress: every file it would compress has a sidecar
    (sent with Content-Encoding, which the middleware passes through)
    and every file it would not is under its own minimum size. Left in,
    it would only add a second Vary header to the /data/ responses it
    does not compress.
    """

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] == "http" and (
            path == "/data" or path.startswith("/data/")
        ):
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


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


# ---------------------------------------------------------------- the Host check

HOST_FORBIDDEN_BODY = (
    b'{"error": {"code": "invalid_host", "message": "host not allowed"}}'
)


def split_host_header(value):
    """(name, port) of a Host header value, or None when it is missing or
    malformed. The three forms a browser sends: name, name:port and
    [ipv6]:port. A missing or malformed Host is refused like a stranger's."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if not text or not text.isascii():
        return None
    if text[0] == "[":
        closing = text.find("]")
        if closing < 0:
            return None
        name = text[1:closing]
        rest = text[closing + 1:]
        if rest and (rest[0] != ":" or not rest[1:].isdigit()):
            return None
        port = rest[1:] if rest else ""
        try:
            socket.inet_pton(socket.AF_INET6, name)
        except OSError:
            return None
    else:
        if ":" in text:
            name, _, port = text.partition(":")
            if not port.isdigit():
                return None
        else:
            name, port = text, ""
        if not _HOST_NAME_RE.fullmatch(name):
            return None
    if len(port) > 5 or (port and int(port) > 65535):
        return None
    return name, port


def _plain_host(value):
    """A Host name from a setting or the bind address: stripped, lower
    case, brackets around an IPv6 literal removed."""
    text = (value or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text


def allowed_host_set(settings):
    """Every Host name this server answers: the local defaults, the bind
    address and the THREAT_ALLOWED_HOSTS names."""
    hosts = set(DEFAULT_ALLOWED_HOSTS)
    hosts.add(_plain_host(settings.host))
    hosts.update(_plain_host(name) for name in settings.allowed_hosts)
    return frozenset(hosts)


class HostCheckMiddleware:
    """Refuse any request whose Host name this server does not serve.

    Without it, a website open in the user's browser can read the local
    API: it lets its own name point to 127.0.0.1, so the browser takes the
    two for one site. The Host header then still carries the website's
    name, and that is what is refused here. A missing or malformed Host is refused too.
    The refusal is the contract's error shape (403 invalid_host) and never
    echoes the Host value back.
    """

    def __init__(self, app, allowed_hosts):
        self.app = app
        self.allowed_hosts = allowed_hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            value = None
            for key, header in scope.get("headers", []):
                if key == b"host":
                    value = header.decode("latin-1")
                    break
            parsed = split_host_header(value)
            if parsed is None or parsed[0] not in self.allowed_hosts:
                response = Response(
                    content=HOST_FORBIDDEN_BODY,
                    status_code=403,
                    media_type="application/json",
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def add_middleware(app, settings):
    """The HTTP middleware stack, innermost first: gzip (not for the
    data files, which carry their own sidecars), body limit, CORS,
    security headers; the Host check sits inside the security headers, so
    its 403 carries them, and outside CORS, so no request reaches the
    app under a Host the server does not serve."""
    app.add_middleware(DataFilesGZip, minimum_size=GZIP_MIN_SIZE)
    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
        )
    app.add_middleware(
        HostCheckMiddleware, allowed_hosts=allowed_host_set(settings)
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