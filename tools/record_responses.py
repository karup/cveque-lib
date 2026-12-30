"""Record the API's answers once, so the library/API split can prove it
changed nothing.

Rebuilds the fixture snapshot, sends the requests below and writes
``api/tests/fixtures/recorded_responses.json``: the snapshot recipe, the
requests, and each answer's status, headers (without the date) and body.
The replay test (``api/tests/test_recorded_responses.py``) rebuilds the
same snapshot, sends the same requests and checks every answer is
identical. If one differs, the code is wrong, not the fixture.

The snapshot's ``built_at`` is a fixed past date, so ``meta.stale`` is always
``true`` and no answer depends on the clock. Run with the repo's venv:

    .venv\\Scripts\\python tools\\record_responses.py
"""

import json
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient  # noqa: E402

from cveque_api import app as api  # noqa: E402
from cveque_api.settings import Settings as ApiSettings  # noqa: E402
from cveque_lib import store  # noqa: E402
from cveque_lib.config import Settings as LibSettings  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
FIXTURE = REPO / "api" / "tests" / "fixtures" / "recorded_responses.json"

BUILT_AT = "2020-01-01T00:00:00Z"  # fixed and in the past: meta.stale is true
DB_NAME = "threat-20200101T000000Z.db"


def metrics(score, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    return {
        "cvssMetricV31": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": vector,
                    "baseScore": score,
                    "baseSeverity": "HIGH" if score < 9.0 else "CRITICAL",
                },
            }
        ]
    }


def cve(cve_id, *, status="ok", score=None, vendor=None, product=None,
        vector=None):
    return {
        "id": cve_id,
        "feed_year": 2025,
        "status": status,
        "published": "2025-01-01T00:00:00Z",
        "modified": "2025-02-01T00:00:00Z",
        "vendor": vendor,
        "product": product,
        "description": f"about {cve_id}",
        "metrics": json.dumps(metrics(score, vector) if score is not None else {}),
        "kev_added": None,
    }


def affects(cve_id, product_id, **over):
    row = {
        "version": "", "version_update": "", "start": "", "start_incl": 0,
        "end": "", "end_incl": 0, "platform": 0,
    }
    row.update(over)
    return {"cve": cve_id, "product": product_id, **row}


SNAPSHOT = {
    "cves": [
        cve("CVE-2021-44228", score=10.0, vendor="apache", product="log4j"),
        cve("CVE-2025-23419", score=9.8, vendor="f5", product="nginx"),
        cve("CVE-2016-7798", vendor="f5", product="nginx"),
        cve("CVE-2022-0778", score=9.8, vendor="openssl", product="openssl"),
        cve("CVE-2024-0002"),
        cve("CVE-2024-0004", status="rejected"),
        cve("CVE-2024-0007", score=9.0),
        cve("CVE-2024-0009", status="rejected"),
        cve("CVE-2025-99999"),
    ],
    "affects": [
        affects("CVE-2021-44228", "apache:log4j", start="2.13.0", start_incl=1,
                end="2.15.0", end_incl=0),
        affects("CVE-2025-23419", "f5:nginx", start="1.11.4", start_incl=1,
                end="1.26.3", end_incl=0),
        affects("CVE-2016-7798", "f5:nginx", version="1.9.5"),
        affects("CVE-2022-0778", "openssl:openssl", start="1.1.0", start_incl=1,
                end="1.1.1n", end_incl=0),
        affects("CVE-2024-0002", "f5:nginx", version="*", platform=1),
        affects("CVE-2024-0004", "f5:nginx", version="1.25.3"),
        affects("CVE-2024-0007", "f5:nginx", version="*"),
        affects("CVE-2025-99999", "nginx:nginx", version="*"),
    ],
    "epss": [
        ["CVE-2025-23419", 0.5, 0.9],
        ["CVE-2024-0007", 0.3, 0.6],
        ["CVE-2021-44228", 0.97, 0.99],
        ["CVE-2022-0778", 0.4, 0.7],
    ],
    "kev": [
        {"id": "CVE-2025-23419", "added": "2025-03-01", "due": "2025-03-15",
         "ransomware": 0, "name": "nginx thing"},
        {"id": "CVE-2021-44228", "added": "2021-12-10", "due": "2021-12-24",
         "ransomware": 1, "name": "Apache Log4j2 RCE"},
    ],
    "meta": {
        "built_at": BUILT_AT,
        "epss_date": "2026-12-21",
        "kev_version": "2026.12.18",
        "cve_count": "9",
        "schema_version": None,  # filled in from the store at build time
        "partial": "false",
    },
}

# The requests to record. "$ETAG" in a header is replaced with the ETag of the
# first GET /environment answer, so the 304 case works. "oversize" marks the
# one body that is too big to store (built at run time, over the 1 MiB limit).
REQUESTS = [
    {"name": "health", "method": "GET", "path": "/api/v1/health"},
    {"name": "health_head", "method": "HEAD", "path": "/api/v1/health"},
    {"name": "meta", "method": "GET", "path": "/api/v1/meta"},
    {"name": "meta_head", "method": "HEAD", "path": "/api/v1/meta"},
    {"name": "environment", "method": "GET", "path": "/api/v1/environment"},
    {"name": "environment_head", "method": "HEAD", "path": "/api/v1/environment"},
    {"name": "environment_304", "method": "GET", "path": "/api/v1/environment",
     "headers": {"If-None-Match": "$ETAG"}},
    {"name": "environment_bad_etag", "method": "GET", "path": "/api/v1/environment",
     "headers": {"If-None-Match": '"bogus"'}},
    {"name": "sources", "method": "GET", "path": "/api/v1/sources"},
    {"name": "sources_head", "method": "HEAD", "path": "/api/v1/sources"},

    {"name": "score_log4j", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"]}},
    {"name": "score_facts", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228", "CVE-2025-23419"], "facts": True}},
    {"name": "score_empty", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": []}},
    {"name": "score_mixed_invalid", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228", "not-a-cve", 123]}},
    {"name": "score_missing_cves", "method": "POST", "path": "/api/v1/score",
     "json": {}},
    {"name": "score_cves_not_list", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": "no"}},
    {"name": "score_too_many_cves", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": [f"CVE-2020-{i:07d}" for i in range(10001)]}},
    {"name": "score_threshold_high", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "cvss_threshold": 99}},
    {"name": "score_threshold_neg", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "epss_threshold": -1}},
    {"name": "score_cvss_version_bad", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "cvss_version": 5}},
    {"name": "score_cvss_version_float", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "cvss_version": "3.5"}},
    {"name": "score_facts_not_bool", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "facts": "yes"}},
    {"name": "score_metrics_not_list", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "metrics": "x"}},
    {"name": "score_unknown_metric", "method": "POST", "path": "/api/v1/score",
     "json": {"cves": ["CVE-2021-44228"], "metrics": ["nvd_extra.automatable"]}},
    {"name": "score_bad_json", "method": "POST", "path": "/api/v1/score",
     "raw": "{not json", "content_type": "application/json"},
    {"name": "score_array_body", "method": "POST", "path": "/api/v1/score",
     "json": [1, 2, 3]},
    {"name": "score_deep", "method": "POST", "path": "/api/v1/score",
     "raw": "[" * 200 + "]" * 200, "content_type": "application/json"},

    {"name": "products_nginx", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "ngin"}},
    {"name": "products_f5", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "f5"}},
    {"name": "products_missing_q", "method": "GET", "path": "/api/v1/products"},
    {"name": "products_q_short", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "x"}},
    {"name": "products_q_long", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "x" * 65}},
    {"name": "products_limit_zero", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "nginx", "limit": "0"}},
    {"name": "products_limit_high", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "nginx", "limit": "51"}},
    {"name": "products_limit_text", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "nginx", "limit": "abc"}},
    {"name": "products_limit_huge", "method": "GET", "path": "/api/v1/products",
     "query": {"q": "nginx", "limit": "9" * 4300}},

    {"name": "lookup_nginx", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": ["f5:nginx"],
                           "version": "1.25.3"}]}},
    {"name": "lookup_log4j_facts", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": ["apache:log4j"]}],
              "facts": True}},
    {"name": "lookup_unknown_product", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": ["nope:nope"]}]}},
    {"name": "lookup_missing_systems", "method": "POST", "path": "/api/v1/lookup",
     "json": {}},
    {"name": "lookup_systems_not_list", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": "x"}},
    {"name": "lookup_systems_empty", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": []}},
    {"name": "lookup_too_many_systems", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": f"t{i}", "products": ["f5:nginx"]}
                          for i in range(101)]}},
    {"name": "lookup_ref_empty", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "", "products": ["f5:nginx"]}]}},
    {"name": "lookup_ref_dupe", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t", "products": ["f5:nginx"]},
                          {"ref": "t", "products": ["nginx:nginx"]}]}},
    {"name": "lookup_products_empty", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": []}]}},
    {"name": "lookup_version_not_string", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": ["f5:nginx"], "version": 123}]}},
    {"name": "lookup_unknown_metric", "method": "POST", "path": "/api/v1/lookup",
     "json": {"systems": [{"ref": "t1", "products": ["f5:nginx"]}],
              "metrics": ["nvd_extra.impact"]}},

    {"name": "cve_log4j", "method": "GET", "path": "/api/v1/cves/CVE-2021-44228"},
    {"name": "cve_lower", "method": "GET", "path": "/api/v1/cves/cve-2021-44228"},
    {"name": "cve_unknown", "method": "GET", "path": "/api/v1/cves/CVE-9999-9999"},
    {"name": "cve_malformed", "method": "GET", "path": "/api/v1/cves/not-a-cve"},
    {"name": "cve_threshold", "method": "GET", "path": "/api/v1/cves/CVE-2021-44228",
     "query": {"cvss_threshold": "9"}},
    {"name": "cve_cvss_version", "method": "GET", "path": "/api/v1/cves/CVE-2021-44228",
     "query": {"cvss_version": "4"}},
    {"name": "cve_threshold_bad", "method": "GET", "path": "/api/v1/cves/CVE-2021-44228",
     "query": {"cvss_threshold": "abc"}},
    {"name": "cve_head", "method": "HEAD", "path": "/api/v1/cves/CVE-2021-44228"},

    {"name": "unknown_path", "method": "GET", "path": "/api/v1/nonexistent"},
    {"name": "root", "method": "GET", "path": "/"},
    {"name": "health_wrong_method", "method": "POST", "path": "/api/v1/health"},
    {"name": "score_wrong_method", "method": "GET", "path": "/api/v1/score"},
    {"name": "oversize_body", "method": "POST", "path": "/api/v1/score",
     "oversize": True},
]


def build_snapshot(store_module, data_dir, data):
    """Build the fixture snapshot with this side's store module."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / DB_NAME
    conn = store_module.connect_new(db)
    numbers = {}
    for row in data["cves"]:
        store_module.insert_cves(conn, [row])
    for row in data["affects"]:
        vendor, _, product = row["product"].partition(":")
        num = store_module.product_number(conn, numbers, vendor, product)
        store_module.insert_affects(conn, [
            (num, row["cve"], row["version"], row["version_update"],
             row["start"], row["start_incl"], row["end"], row["end_incl"],
             row["platform"])
        ])
    store_module.replace_epss(conn, [tuple(x) for x in data["epss"]])
    store_module.replace_kev(conn, data["kev"])
    meta = dict(data["meta"])
    meta["schema_version"] = str(store_module.SCHEMA_VERSION)
    store_module.set_meta_many(conn, meta)
    store_module.finish_products(conn)
    conn.close()
    (data_dir / "current.txt").write_text(DB_NAME, encoding="utf-8")
    return data_dir


def _body_of(response):
    if "application/json" in response.headers.get("content-type", ""):
        try:
            return response.json()
        except ValueError:
            return response.text
    return response.text if response.text else None


def _headers_of(response):
    return {k.lower(): v for k, v in response.headers.items() if k.lower() != "date"}


def main():
    tmp = Path(tempfile.mkdtemp())
    build_snapshot(store, tmp, SNAPSHOT)
    settings = ApiSettings(
        lib=LibSettings(
            data_dir=tmp, max_cves=10000, cvss_threshold=6.0,
            epss_threshold=0.2, cvss_version=3,
        ),
        host="127.0.0.1", port=0, cors_origins=(),
        # TestClient sends Host: testserver and the host check
        # refuses any name the server does not serve; the API test conftest
        # allows the test host the same way, so the recording can run.
        allowed_hosts=("testserver",),
    )
    app = api.create_app(settings)
    recorded = []
    resolved_requests = []
    etag = None
    with TestClient(app) as client:
        for spec in REQUESTS:
            # identity encoding: the fixture must not depend on the gzip
            # implementation, which differs between platforms
            headers = {"Accept-Encoding": "identity"}
            headers.update(spec.get("headers") or {})
            if headers.get("If-None-Match") == "$ETAG":
                if etag is None:
                    warm = client.get(
                        "/api/v1/environment",
                        headers={"Accept-Encoding": "identity"},
                    )
                    etag = warm.headers["etag"]
                headers["If-None-Match"] = etag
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
            recorded.append({
                "name": spec["name"],
                "status": response.status_code,
                "headers": _headers_of(response),
                "body": _body_of(response),
            })
            resolved_requests.append(spec)

    fixture = {
        "note": "Recorded before the library/API split and re-recorded for "
                "task 25 (GET /environment gained layouts and its ETag "
                "changed with it), task 30 (the environment data gained "
                "tags, entities and products, so the ETag changed again), "
                "the near-field round (POST /lookup gained the near field, "
                "so every system answer changed, and GET /environment and "
                "the exported environment file gained the does table, so "
                "its ETag changed again), and task 38 (the lookup answers "
                "gained version_used and every Windows release and Java "
                "gained a version form in the environment data, so every "
                "system answer and the environment ETag changed again). "
                "Task 57 re-recorded it again: the update and near answers "
                "gained the own and own_urgent fields, the walk, the next "
                "real version of a later-than candidate and the "
                "another-product's-numbering rule, so the recorded lookup "
                "answers that carry an update gained the two fields. "
                "Task 59 re-recorded it again: every answer gained the "
                "cross-origin-resource-policy and "
                "cross-origin-opener-policy headers, so every recorded "
                "answer's headers gained the two. "
                "Task 66 re-recorded it again: GET /environment gained "
                "the places key (the served map of entity id to the "
                "kinds and jobs that fit its box), so the environment "
                "answer and its ETag changed, and the 304 revalidation "
                "with it. "
                "Task 67 re-recorded it again: the reporter's reading of "
                "the affected field changed (round 2), so the product "
                "data and the environment data it feeds changed, and the "
                "environment answer and its ETag changed with them. "
                "Task 68 re-recorded it again: the facts gained the "
                "exploit key (true when CISA or an NVD reference says an "
                "exploit is public, else null), so the recorded score, "
                "lookup and cve-detail answers that carry facts gained "
                "the one key; no other answer changed. "
                "The knowledge products gained their aliases (apple ios, "
                "oracle java, java se, oracle java se, splunk enterprise, "
                "mongodb server), so the environment answer and its ETag "
                "changed again; the product search reads a maker and a "
                "product together now, but the recorded /products answers "
                "did not change. "
                "Task 120 re-recorded it again: the environment data "
                "gained the short names administrators write (aliases on "
                "existing products and four new Cisco products) and "
                "joined.json the leftover short NVD names, so the "
                "environment answer and its ETag changed again; the "
                "recorded /products answers did not change. "
                "Task 126 re-recorded it again: the iPhone product is "
                "named \"iPhone (iOS)\" and gained the aliases \"ios\" "
                "and \"iphone os\", so the environment answer and its "
                "ETag changed again; the recorded lookup answers did not "
                "change, no recorded version carries a package part. "
                "Task 133 re-recorded it again: the Cisco IOS XE product "
                "gained the aliases \"cisco catalyst\" and \"cisco "
                "catalyst switch\" and Apache HTTP the alias \"apache "
                "httpd\", so the environment answer and its ETag changed "
                "again; the recorded lookup answers did not change, no "
                "recorded version is a model number. "
                "built_at is fixed in the past so meta.stale is always "
                "true.",
        "snapshot": SNAPSHOT,
        "requests": resolved_requests,
        "recorded": recorded,
    }
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(
        json.dumps(fixture, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    print(f"wrote {FIXTURE} with {len(recorded)} recorded requests")
    statuses = {}
    for item in recorded:
        statuses[item["status"]] = statuses.get(item["status"], 0) + 1
    print("status counts:", dict(sorted(statuses.items())))


if __name__ == "__main__":
    main()
