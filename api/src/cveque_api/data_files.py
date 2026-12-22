"""The data files at /data/ (task 24): the export the server writes after
every refresh, served read-only.

The rules, from the task: index.json with no-cache and an ETag; every
file with a hash in its name with public, max-age=31536000, immutable;
everything else 404; no listing and no way out of the folder (a name is
served only when an index of today or of before names it). A file over
1 KB is sent pre-compressed from its .gz sidecar when the browser
accepts it, with Content-Encoding: gzip and Vary; compressing a big
file on every request is not acceptable.

The module also schedules the export: after every good refresh, and at
the start when a snapshot has no export yet or the exported index is
stale (its built_at or environment version differs from today's). An
export that fails leaves the old set in place and is only logged; it
never fails a refresh.
"""

import hashlib
import json
import logging
import re
import threading
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from cveque_lib import LibraryError

from .web import etag_matches

logger = logging.getLogger(__name__)

INDEX_NAME = "index.json"
PREV_NAME = "index.prev.json"

_CONTENT_TYPES = {
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
    ".bin": "application/octet-stream",
}
_DEFAULT_TYPE = "application/octet-stream"

_IMMUTABLE = "public, max-age=31536000, immutable"
_NO_CACHE = "no-cache"
_NO_STORE = "no-store"

# a file of the set with a hash in its name: <stem>.<16 hex>.<ending>,
# the p/ and c/ folders keeping their prefix. The plain names (the index
# itself, the previous index, cases.json) are not files of that kind,
# and the task serves them nowhere else: everything else is 404.
_HASHED_RE = re.compile(r"\.[0-9a-f]{16}\.[A-Za-z0-9]+$")


def _is_hashed(name):
    return bool(_HASHED_RE.search(name))


def _content_type(name):
    """The media type of an exported file, by its ending."""
    for suffix, media in _CONTENT_TYPES.items():
        if name.endswith(suffix):
            return media
    return _DEFAULT_TYPE


def _accepts_gzip(request):
    return "gzip" in request.headers.get("accept-encoding", "").lower()


# ---------------------------------------------------------------- the index

class _IndexCache:
    """The two indexes of the folder, read and cached by their mtime:
    the names a page may ask for are the ones they list, the index of
    today and the index of before. The whole state is one tuple (key,
    names, bytes, etag), built to completion and assigned in a single
    step, last: a second thread that asks while the first reads never
    sees half of it, so the first parallel requests get no false 404
    (task 34)."""

    def __init__(self, folder):
        self._folder = Path(folder)
        self._state = None  # (key, names, index bytes, etag), or None

    def _stat_key(self):
        parts = []
        for name in (INDEX_NAME, PREV_NAME):
            try:
                stat = (self._folder / name).stat()
                parts.append((stat.st_mtime_ns, stat.st_size))
            except OSError:
                parts.append(None)
        return tuple(parts)

    def _read_bytes(self, name):
        try:
            return (self._folder / name).read_bytes()
        except OSError:
            return None

    def _read_names(self, name):
        raw = self._read_bytes(name)
        if raw is None:
            return frozenset()
        try:
            index = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return frozenset()
        files = index.get("files")
        return frozenset(files) if isinstance(files, dict) else frozenset()

    def current(self):
        """(the servable names, the index bytes, the ETag of the index)."""
        key = self._stat_key()
        state = self._state
        if state is None or state[0] != key:
            names = self._read_names(PREV_NAME) | self._read_names(INDEX_NAME)
            index_bytes = self._read_bytes(INDEX_NAME)
            if index_bytes is None:
                etag = None
            else:
                digest = hashlib.sha256(index_bytes).hexdigest()
                etag = '"' + digest + '"'
            state = (key, names, index_bytes, etag)
            self._state = state  # one assignment, and it is complete
        return state[1], state[2], state[3]


# ---------------------------------------------------------------- the route

def _not_found():
    """The contract's 404, with no-store: nothing here is worth caching
    that is not a file of the set."""
    return JSONResponse(
        {"error": {"code": "not_found", "message": "not found"}},
        status_code=404,
        headers={"Cache-Control": _NO_STORE},
    )


def _inside(folder, name):
    """The file of a listed name, or None when it is not a plain file
    inside the folder: a symlink out of it, a name that does not exist.
    The name was already checked against the indexes; this is the belt
    and the braces for a folder someone else can write to."""
    try:
        root = folder.resolve()
        target = (folder / name).resolve()
        target.relative_to(root)
    except (OSError, ValueError):
        return None
    return target if target.is_file() else None


def _send(request, target, cache_control, etag=None):
    """The file as the browser should get it: the .gz sidecar when the
    browser accepts gzip and there is one, else the file itself. The
    sidecar was written by the export (level 6); compressing here on
    every request is what the task rules out."""
    headers = {"Cache-Control": cache_control, "Vary": "Accept-Encoding"}
    if etag:
        headers["ETag"] = etag
    media = _content_type(target.name)
    if _accepts_gzip(request):
        sidecar = Path(str(target) + ".gz")
        if sidecar.is_file():
            headers["Content-Encoding"] = "gzip"
            target = sidecar
    return FileResponse(target, media_type=media, headers=headers)


def _serve_index(request, folder, cache):
    """GET /data/index.json: the map of the set, no-cache, revalidated
    with its ETag; its sidecar when the browser accepts gzip."""
    _names, _index_bytes, etag = cache.current()
    if etag is None:
        return _not_found()
    target = _inside(folder, INDEX_NAME)
    if target is None:
        return _not_found()
    if etag_matches(request.headers.get("if-none-match"), etag):
        return Response(
            status_code=304,
            headers={
                "ETag": etag,
                "Cache-Control": _NO_CACHE,
                "Vary": "Accept-Encoding",
            },
        )
    return _send(request, target, _NO_CACHE, etag=etag)


def _data_endpoint(request, folder, cache):
    name = request.path_params.get("name") or ""
    if name == INDEX_NAME:
        return _serve_index(request, folder, cache)
    names = cache.current()[0]
    if name not in names or not _is_hashed(name):
        # only the files of the set with a hash in their name are served;
        # the plain names (cases.json, the previous index) are not
        return _not_found()
    target = _inside(folder, name)
    if target is None:
        return _not_found()
    return _send(request, target, _IMMUTABLE)


def mount_data_files(app, export_dir):
    """Serve the export folder read-only at /data/. Added before the
    site mount, so /data/ never falls through to the site."""
    folder = Path(export_dir)
    cache = _IndexCache(folder)

    @app.api_route("/data/{name:path}", methods=["GET", "HEAD"],
                   include_in_schema=False)
    @app.api_route("/data", methods=["GET", "HEAD"], include_in_schema=False)
    async def data_files(request: Request):
        return await run_in_threadpool(_data_endpoint, request, folder, cache)


# ---------------------------------------------------------------- scheduling

_EXPORT_LOCK = threading.Lock()


def _export_quietly(library, export_dir, log=None):
    """One export, under the lock: a failure leaves the old set in place
    and is only logged (task 24), it never fails the refresh."""
    with _EXPORT_LOCK:
        try:
            library.export_in_place(export_dir, log=log)
        except LibraryError as exc:
            logger.warning("export failed: %s", exc.message)
        except Exception as exc:  # noqa: BLE001 - the log names the type only
            logger.warning("export failed: %s", type(exc).__name__)


def export_after_refresh(library, export_dir):
    """The do_refresh of the auto-refresh loop: the refresh, then the
    export of the new snapshot."""

    def do_refresh(data_dir, log=None):
        summary = library.refresh(log=log)
        _export_quietly(library, export_dir, log)
        return summary

    return do_refresh


def _export_is_current(library, export_dir):
    """True when the exported index carries today's two stamps: the same
    built_at and the same environment version as the library's. An index
    that is missing, unreadable, older than today or written before the
    stamps existed is not current, and the export runs again: /data/ must
    never answer older data than the API after a start (task 34)."""
    try:
        raw = (Path(export_dir) / INDEX_NAME).read_bytes()
    except OSError:
        return False
    try:
        index = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(index, dict):
        return False
    try:
        state = library.export_state()
    except LibraryError:
        return False  # no snapshot: the thread below finds that out
    return (index.get("built_at") == state.get("built_at")
            and index.get("environment_version")
            == state.get("environment_version"))


def start_export_if_missing(library, export_dir):
    """A snapshot whose export is missing or stale at the start: the
    export runs in the background; the page answers meanwhile and /data/
    has the fresh set as soon as it is written. An export counts as stale
    when its index's built_at or environment version differs from today's
    (task 34). Returns the thread, or None when there is nothing to do."""
    if _export_is_current(library, export_dir):
        return None

    def run():
        if library.refreshing:
            return  # a refresh is running; it exports when it is done
        if library.health().get("status") != "ok":
            return  # no snapshot yet; the first refresh exports after it
        _export_quietly(library, export_dir)

    thread = threading.Thread(target=run, name="startup-export", daemon=True)
    thread.start()
    return thread
