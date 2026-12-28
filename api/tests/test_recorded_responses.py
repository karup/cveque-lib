"""The recorded answers must not change across the library/API split.

Reads ``api/tests/fixtures/recorded_responses.json`` (recorded by
``tools/record_responses.py`` before the split), rebuilds the same snapshot,
sends the same requests and checks every status, header (without the date)
and body is identical. If one differs, the split is wrong, not the fixture.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cveque_api import app as api
from cveque_api.settings import Settings as ApiSettings
from cveque_lib import store
from cveque_lib.config import Settings as LibSettings

FIXTURE = (
    Path(__file__).resolve().parent / "fixtures" / "recorded_responses.json"
)


def build_snapshot(data_dir, data):
    """Build the fixture snapshot; the data comes from the recorded file."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "threat-20200101T000000Z.db"
    conn = store.connect_new(db)
    numbers = {}
    for row in data["cves"]:
        store.insert_cves(conn, [row])
    for row in data["affects"]:
        vendor, _, product = row["product"].partition(":")
        num = store.product_number(conn, numbers, vendor, product)
        store.insert_affects(conn, [
            (num, row["cve"], row["version"], row["version_update"],
             row["start"], row["start_incl"], row["end"], row["end_incl"],
             row["platform"])
        ])
    store.replace_epss(conn, [tuple(x) for x in data["epss"]])
    store.replace_kev(conn, data["kev"])
    meta = dict(data["meta"])
    meta["schema_version"] = str(store.SCHEMA_VERSION)
    store.set_meta_many(conn, meta)
    store.finish_products(conn)
    conn.close()
    (data_dir / "current.txt").write_text(db.name, encoding="utf-8")


def body_of(response):
    if "application/json" in response.headers.get("content-type", ""):
        try:
            return response.json()
        except ValueError:
            return response.text
    return response.text if response.text else None


def headers_of(response):
    headers = {k.lower(): v for k, v in response.headers.items() if k.lower() != "date"}
    # the methods are a set: some versions of the framework join them in any order
    if "allow" in headers:
        headers["allow"] = ", ".join(sorted(headers["allow"].split(", ")))
    return headers


@pytest.fixture
def fixture():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_recorded_responses_are_unchanged(tmp_path, fixture):
    build_snapshot(tmp_path, fixture["snapshot"])
    settings = ApiSettings(
        lib=LibSettings(
            data_dir=tmp_path, max_cves=10000, cvss_threshold=6.0,
            epss_threshold=0.2, cvss_version=3,
        ),
        host="127.0.0.1", port=0, cors_origins=(),
    )
    app = api.create_app(settings)
    recorded = {item["name"]: item for item in fixture["recorded"]}
    env_etag = recorded["environment"]["headers"]["etag"]
    differences = []
    with TestClient(app) as client:
        for spec in fixture["requests"]:
            headers = {"Accept-Encoding": "identity"}
            headers.update(spec.get("headers") or {})
            if headers.get("If-None-Match") == "$ETAG":
                headers["If-None-Match"] = env_etag
            kwargs = {"headers": headers}
            if spec.get("query"):
                kwargs["params"] = spec["query"]
            if spec.get("json") is not None:
                kwargs["json"] = spec["json"]
            if spec.get("raw") is not None:
                kwargs["content"] = spec["raw"].encode("utf-8")
                headers["Content-Type"] = spec.get("content_type", "text/plain")
            if spec.get("oversize"):
                kwargs["content"] = b"x" * (1024 * 1024 + 100)
                headers["Content-Type"] = "application/json"
            response = client.request(spec["method"], spec["path"], **kwargs)
            want = recorded[spec["name"]]
            got_headers = headers_of(response)
            if response.status_code != want["status"]:
                differences.append(
                    f"{spec['name']}: status {response.status_code} "
                    f"!= {want['status']}"
                )
            elif got_headers != want["headers"]:
                differences.append(
                    f"{spec['name']}: headers differ "
                    f"({got_headers} != {want['headers']})"
                )
            elif body_of(response) != want["body"]:
                differences.append(f"{spec['name']}: body differs")
    assert not differences, "\n".join(differences)