"""The data files at /data/ and the export scheduling (task 24). No
network: the small snapshot is built with the store, and the export is
the library's own, written in place as the server writes it after a
refresh. The route tests read a real export; the scheduling tests use a
fake library, so they never touch a snapshot."""

import gzip
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cveque_lib import Library, LibraryError
from cveque_lib import store
from cveque_lib.config import Settings as LibSettings

from cveque_api import app as api
from cveque_api import data_files
from cveque_api.settings import Settings as ApiSettings
from cveque_api.settings import load_settings as load_api_settings

LOG4J_METRICS = {
    "cvssMetricV31": [
        {
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore": 9.8, "baseSeverity": "CRITICAL",
            },
        }
    ]
}

IMMUTABLE = "public, max-age=31536000, immutable"


def build_snapshot(data_dir):
    """A small snapshot with one CVE, the way the other suites build."""
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "threat-20261222T000000Z.db"
    conn = store.connect_new(db)
    store.insert_cves(conn, [{
        "id": "CVE-2021-44228", "feed_year": 2021, "status": "ok",
        "published": "2021-12-10T06:45Z", "modified": None,
        "vendor": "apache", "product": "log4j",
        "description": "Apache Log4j2 JNDI features do not validate...",
        "metrics": json.dumps(LOG4J_METRICS), "kev_added": None,
    }])
    store.replace_epss(conn, [("CVE-2021-44228", 0.97322, 0.99871)])
    store.set_meta_many(conn, {
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "epss_date": "2026-12-21", "kev_version": "2026.12.18",
        "cve_count": "1", "schema_version": store.SCHEMA_VERSION,
        "partial": "false",
    })
    conn.close()
    (data_dir / "current.txt").write_text(db.name, encoding="utf-8")
    return data_dir


def api_settings(data_dir, *, export=True, auto_refresh=False, site_dir=None):
    return ApiSettings(
        host="127.0.0.1", port=0, cors_origins=(),
        export=export, site_dir=site_dir,
        lib=LibSettings(data_dir=data_dir, auto_refresh=auto_refresh),
    )


@pytest.fixture(scope="module")
def shared_data(tmp_path_factory):
    """One small snapshot for the read-only route tests, built once."""
    return build_snapshot(tmp_path_factory.mktemp("shared-data"))


@pytest.fixture(scope="module")
def shared_export(shared_data):
    """The export of the shared snapshot, written once, as the server
    writes it after a refresh."""
    lib = Library(LibSettings(data_dir=shared_data, auto_refresh=False))
    lib.export_in_place(shared_data / "files")
    return shared_data / "files"


@pytest.fixture
def served(shared_data, shared_export):
    """The app with the export already written, as the server writes it."""
    app = api.create_app(api_settings(shared_data))
    with TestClient(app) as client:
        yield client


def index_of(client):
    response = client.get("/data/index.json")
    assert response.status_code == 200
    return response.json()


def scores_name(index):
    return next(n for n in index["files"] if n.startswith("scores."))


# ---------------------------------------------------------------- the index

def test_index_is_served_no_cache_with_etag(served, shared_export):
    response = served.get("/data/index.json")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["content-type"] == "application/json"
    etag = response.headers["etag"]
    assert etag.startswith('"') and etag.endswith('"')
    body = (shared_export / "index.json").read_bytes()
    assert response.content == body
    assert json.loads(body)["format"] == 1


def test_index_revalidates_with_its_etag(served):
    first = served.get("/data/index.json")
    etag = first.headers["etag"]
    again = served.get("/data/index.json", headers={"If-None-Match": etag})
    assert again.status_code == 304
    assert again.headers["cache-control"] == "no-cache"
    star = served.get("/data/index.json", headers={"If-None-Match": "*"})
    assert star.status_code == 304


def test_index_compressed_from_its_sidecar(served):
    response = served.get("/data/index.json",
                          headers={"Accept-Encoding": "gzip"})
    assert response.headers["content-encoding"] == "gzip"
    assert response.headers["vary"] == "Accept-Encoding"
    # the client decoded it: the same index as the raw file
    assert response.json()["format"] == 1


def test_index_raw_without_gzip(served):
    response = served.get("/data/index.json",
                          headers={"Accept-Encoding": "identity"})
    assert "content-encoding" not in response.headers
    # exactly one Vary: the route's, not the route's plus the gzip
    # middleware's
    assert response.headers["vary"] == "Accept-Encoding"


# ---------------------------------------------------------- the set's files

def test_hashed_file_is_immutable(served, shared_export):
    index = index_of(served)
    name = scores_name(index)
    response = served.get(f"/data/{name}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == IMMUTABLE
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.content == (shared_export / name).read_bytes()


def test_hashed_file_compressed_from_its_sidecar(served, shared_export):
    index = index_of(served)
    # the fixture's scores.bin is under 1 KB and has no sidecar; the
    # environment file ships with the library and is over 1 KB
    name = next(n for n in index["files"] if n.startswith("environment."))
    response = served.get(f"/data/{name}",
                          headers={"Accept-Encoding": "gzip, deflate"})
    assert response.headers["content-encoding"] == "gzip"
    assert response.headers["vary"] == "Accept-Encoding"
    # the client decoded the sidecar: the bytes of the file
    assert response.content == (shared_export / name).read_bytes()
    # and the sidecar really is gzip of that file
    sidecar = (shared_export / (name + ".gz")).read_bytes()
    assert gzip.decompress(sidecar) == (shared_export / name).read_bytes()


def test_cases_json_is_not_served(served):
    # cases.json has no hash in its name: it is a development file, and
    # the task serves only the index and the hashed files
    assert served.get("/data/cases.json").status_code == 404


def test_the_gz_sidecar_is_not_served_by_name(served):
    index = index_of(served)
    name = next(n for n in index["files"] if n.startswith("environment."))
    assert served.get(f"/data/{name}.gz").status_code == 404


def test_products_txt_type(served):
    index = index_of(served)
    name = next(n for n in index["files"] if n.startswith("products."))
    response = served.get(f"/data/{name}")
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.headers["cache-control"] == IMMUTABLE


def test_head_on_a_hashed_file(served):
    index = index_of(served)
    name = scores_name(index)
    response = served.head(f"/data/{name}")
    assert response.status_code == 200
    assert response.content == b""
    assert response.headers["cache-control"] == IMMUTABLE


# ------------------------------------------------------------------- the 404s

def test_unknown_name_is_404(served):
    response = served.get("/data/nope.0123456789abcdef.json")
    assert response.status_code == 404
    assert response.json() == {"error": {"code": "not_found",
                                         "message": "not found"}}
    assert response.headers["cache-control"] == "no-store"


def test_a_file_no_index_names_is_404(served, shared_export):
    stray = shared_export / "stray.0123456789abcdef.json"
    stray.write_text("{}", encoding="utf-8")
    try:
        assert served.get("/data/stray.0123456789abcdef.json").status_code \
            == 404
    finally:
        stray.unlink()


def test_no_listing(served):
    assert served.get("/data").status_code == 404
    assert served.get("/data/").status_code == 404


def test_the_previous_index_is_not_served(served):
    # index.prev.json is a management file of the export, not of the page
    assert served.get("/data/index.prev.json").status_code == 404


@pytest.mark.parametrize("path", [
    "/data/%2e%2e%2findex.json",          # encoded ..
    "/data/..%2findex.json",
    "/data/..\\index.json",               # a Windows separator
    "/data/C:/Windows/win.ini",           # a drive letter
    "/data//etc/passwd",                  # an absolute path
    "/data/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
])
def test_no_way_out_of_the_folder(served, path):
    assert served.get(path).status_code == 404


def test_a_symlink_out_of_the_folder_is_404(tmp_path):
    # a folder someone else can write to: the resolve check is the belt
    folder = tmp_path / "files"
    folder.mkdir()
    name = "fake.0123456789abcdef.json"
    (folder / "index.json").write_text(json.dumps({
        "format": 1, "files": {name: {"bytes": 2, "sha256": "x" * 64}},
    }), encoding="utf-8")
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    try:
        os.symlink(outside, folder / name)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need a right this machine has not")
    app = api.create_app(api_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get(f"/data/{name}").status_code == 404


def test_the_first_parallel_requests_never_404(tmp_path):
    # the cache is filled while a second thread asks: the state is one
    # tuple, assigned whole and last, so the second thread never sees
    # half of it (empty names, bytes without an etag) and the first
    # parallel requests to /data/ get no false 404 (task 34)
    folder = tmp_path / "files"
    folder.mkdir()
    name = "fake.0123456789abcdef.json"
    (folder / name).write_text("{}", encoding="utf-8")
    (folder / "index.json").write_text(json.dumps({
        "format": 1, "files": {name: {"bytes": 2, "sha256": "x" * 64}},
    }), encoding="utf-8")
    cache = data_files._IndexCache(folder)
    real_read = cache._read_bytes
    slow = threading.Event()
    inside = threading.Event()
    release = threading.Event()

    def slow_read(file_name):
        raw = real_read(file_name)
        if file_name == "index.json" and not slow.is_set():
            slow.set()
            inside.set()
            release.wait(5)  # hold the first reader inside the read
        return raw

    cache._read_bytes = slow_read
    results = []

    def worker():
        results.append(cache.current())

    first = threading.Thread(target=worker)
    first.start()
    assert inside.wait(5)  # the first thread is inside the read
    second = threading.Thread(target=worker)
    second.start()
    second.join(5)  # it must answer on its own, whole or not at all
    release.set()
    first.join(5)
    assert len(results) == 2
    for names, index_bytes, etag in results:
        assert name in names  # the listed file is servable, never 404
        assert index_bytes is not None
        assert etag is not None


def test_data_without_an_export_yet(tmp_path):
    app = api.create_app(api_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/data/index.json").status_code == 404
        assert client.get("/api/v1/health").status_code == 503


def test_export_off_serves_no_data_files(tmp_path):
    data_dir = build_snapshot(tmp_path / "data")
    app = api.create_app(api_settings(data_dir, export=False))
    with TestClient(app) as client:
        assert client.get("/data/index.json").status_code == 404


def test_data_wins_over_the_site(shared_data, shared_export, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html></html>", encoding="utf-8")
    app = api.create_app(
        api_settings(shared_data, site_dir=site)
    )
    with TestClient(app) as client:
        assert client.get("/").status_code == 200  # the site is served
        assert client.get("/data/index.json").status_code == 200  # and so is /data/


# ------------------------------------------------------- the second generation

def test_the_previous_set_stays_served(tmp_path):
    data_dir = build_snapshot(tmp_path / "data")
    export_dir = data_dir / "files"
    lib = Library(LibSettings(data_dir=data_dir, auto_refresh=False))
    lib.export_in_place(export_dir)
    index = json.loads((export_dir / "index.json").read_text("utf-8"))
    old_scores = scores_name(index)
    old_bytes = (export_dir / old_scores).read_bytes()

    # a new CVE: a new set under new names
    conn = sqlite3.connect(data_dir / "threat-20261222T000000Z.db")
    try:
        store.insert_cves(conn, [{
            "id": "CVE-2026-0009", "feed_year": 2026, "status": "ok",
            "published": "2026-12-21T10:00:00Z", "modified": None,
            "vendor": "new", "product": "thing", "description": "One more.",
            "metrics": None, "kev_added": None,
        }])
        conn.commit()
    finally:
        conn.close()
    lib.export_in_place(export_dir)

    app = api.create_app(api_settings(data_dir))
    with TestClient(app) as client:
        # the page that opened before the change still gets its files
        response = client.get(f"/data/{old_scores}")
        assert response.status_code == 200
        assert response.content == old_bytes
        # and the new index names the new set
        new_index = client.get("/data/index.json").json()
        assert new_index["counts"]["cves"] == 2
        assert old_scores not in new_index["files"]


# ---------------------------------------------------------------- THREAT_EXPORT

@pytest.mark.parametrize("raw,expected", [
    (None, False), ("", False), ("on", True), ("ON", True), (" on ", True),
    ("1", True), ("true", True), ("yes", True),
    ("off", False), ("0", False), ("false", False), ("maybe", False),
])
def test_threat_export_setting(raw, expected):
    env = {} if raw is None else {"THREAT_EXPORT": raw}
    assert load_api_settings(env).export is expected


# ---------------------------------------------------------------- scheduling

class FakeLibrary:
    """The library's face the scheduling uses: refresh, export, health and
    export_state (the two stamps a fresh export's index carries)."""

    BUILT_AT = "2026-12-22T00:00:00Z"
    ENV_VERSION = "a" * 64

    def __init__(self, *, status="ok", refreshing=False, export_error=None):
        self.calls = []
        self.status = status
        self.refreshing = refreshing
        self.export_error = export_error

    def refresh(self, log=None):
        self.calls.append("refresh")
        return {"cve_count": 1}

    def export_in_place(self, folder, log=None):
        self.calls.append("export")
        if self.export_error is not None:
            raise self.export_error

    def health(self):
        return {"status": self.status, "refreshing": self.refreshing}

    def export_state(self):
        return {
            "built_at": self.BUILT_AT,
            "environment_version": self.ENV_VERSION,
        }


def test_export_after_refresh_exports(tmp_path):
    fake = FakeLibrary()
    do_refresh = data_files.export_after_refresh(fake, tmp_path / "files")
    summary = do_refresh(tmp_path, log=None)
    assert fake.calls == ["refresh", "export"]
    assert summary == {"cve_count": 1}


def test_a_failed_export_never_fails_the_refresh(tmp_path):
    for error in (LibraryError("no_data", "no snapshot data available"),
                  RuntimeError("disk full")):
        fake = FakeLibrary(export_error=error)
        do_refresh = data_files.export_after_refresh(fake, tmp_path / "files")
        summary = do_refresh(tmp_path, log=None)  # must not raise
        assert summary == {"cve_count": 1}
        assert fake.calls == ["refresh", "export"]


def test_start_export_when_missing_or_stale(tmp_path):
    export_dir = tmp_path / "files"
    fake = FakeLibrary()
    thread = data_files.start_export_if_missing(fake, export_dir)
    thread.join(timeout=10)
    assert fake.calls == ["export"]  # nothing there: it exports

    # a fresh export: the index carries today's two stamps, nothing more
    export_dir.mkdir()
    (export_dir / "index.json").write_text(
        json.dumps(fake.export_state()), encoding="utf-8"
    )
    assert data_files.start_export_if_missing(fake, export_dir) is None
    assert fake.calls == ["export"]

    # an older built_at than the snapshot's: the export runs again
    (export_dir / "index.json").write_text(json.dumps({
        "built_at": "2020-01-01T00:00:00Z",
        "environment_version": FakeLibrary.ENV_VERSION,
    }), encoding="utf-8")
    thread = data_files.start_export_if_missing(fake, export_dir)
    assert thread is not None
    thread.join(timeout=10)
    assert fake.calls == ["export", "export"]

    # an older environment version: the export runs again
    fake.calls.clear()
    (export_dir / "index.json").write_text(json.dumps({
        "built_at": FakeLibrary.BUILT_AT,
        "environment_version": "b" * 64,
    }), encoding="utf-8")
    thread = data_files.start_export_if_missing(fake, export_dir)
    assert thread is not None
    thread.join(timeout=10)
    assert fake.calls == ["export"]


def test_start_export_runs_in_the_background(tmp_path):
    fake = FakeLibrary()
    thread = data_files.start_export_if_missing(fake, tmp_path / "files")
    assert thread is not None
    thread.join(timeout=10)
    assert fake.calls == ["export"]


def test_start_export_waits_for_nothing_when_refreshing(tmp_path):
    fake = FakeLibrary(refreshing=True)
    thread = data_files.start_export_if_missing(fake, tmp_path / "files")
    thread.join(timeout=10)
    assert fake.calls == []  # the refresh exports when it is done


def test_start_export_skips_without_a_snapshot(tmp_path):
    fake = FakeLibrary(status="no_data")
    thread = data_files.start_export_if_missing(fake, tmp_path / "files")
    thread.join(timeout=10)
    assert fake.calls == []


def test_a_stale_export_is_redone_at_the_start(tmp_path):
    # the whole path: a snapshot whose export carries an older built_at
    # than the snapshot; /data/ must not answer older data than the API,
    # so the start exports again, in the background
    data_dir = build_snapshot(tmp_path / "stale-data")
    lib = Library(LibSettings(data_dir=data_dir, auto_refresh=False))
    lib.export_in_place(data_dir / "files")
    index = json.loads((data_dir / "files" / "index.json").read_text("utf-8"))
    old_built_at = index["built_at"]

    # a newer snapshot: built_at moves on, the export does not follow
    db_file = data_dir / "threat-20261222T000000Z.db"
    newer = "2027-01-01T00:00:00Z"
    conn = sqlite3.connect(db_file)
    try:
        conn.execute(
            "UPDATE meta SET value = ? WHERE key = 'built_at'", (newer,)
        )
        conn.commit()
    finally:
        conn.close()

    app = api.create_app(api_settings(data_dir))
    client = TestClient(app)
    started = time.monotonic()
    while time.monotonic() - started < 30:
        index = client.get("/data/index.json").json()
        if index["built_at"] == newer:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the stale export was never redone")
    assert index["built_at"] == newer
    assert old_built_at != newer


def test_the_startup_export_makes_the_files_answer(tmp_path):
    # the whole path: export on, auto-refresh on, a snapshot with no
    # export; the server answers at once and /data/ has the set a moment
    # later, written in the background
    data_dir = build_snapshot(tmp_path / "startup-data")
    app = api.create_app(api_settings(data_dir, auto_refresh=True))
    client = TestClient(app)
    started = time.monotonic()
    while time.monotonic() - started < 30:
        if client.get("/data/index.json").status_code == 200:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the startup export never answered")
    assert client.get("/data/index.json").json()["counts"]["cves"] == 1
    assert client.get("/api/v1/health").status_code == 200


def test_the_startup_export_runs_without_auto_refresh(tmp_path):
    # task 24 words the startup export without a condition: a snapshot
    # without an export is exported at the start, the plain server too
    data_dir = build_snapshot(tmp_path / "startup-plain")
    app = api.create_app(api_settings(data_dir, auto_refresh=False))
    client = TestClient(app)
    started = time.monotonic()
    while time.monotonic() - started < 30:
        if client.get("/data/index.json").status_code == 200:
            break
        time.sleep(0.05)
    else:
        pytest.fail("the startup export never answered")
    assert client.get("/data/index.json").json()["counts"]["cves"] == 1
