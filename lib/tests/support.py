"""Shared test helpers for the library suite: a fake HTTP session and the
feed/KEV payload builders. No network."""

import gzip
import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone


class FakeResponse:
    def __init__(self, chunks, status_code=200):
        if isinstance(chunks, (bytes, bytearray)):
            chunks = [bytes(chunks)]
        self.chunks = list(chunks)
        self.status_code = status_code
        self.headers = {}  # the ETag download option reads this
        self.closed = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=None):
        data = b"".join(self.chunks)
        for i in range(0, len(data), 7):  # odd chunks exercise streaming
            yield data[i : i + 7]

    def close(self):
        self.closed = True


class FakeSession:
    """Routes URL -> bytes | Exception | [Exception..., final bytes].

    .calls records (url, stream, timeout) per request.
    """

    def __init__(self, routes):
        self.routes = dict(routes)
        self.calls = []

    def url_calls(self, suffix):
        return [c for c in self.calls if c[0].endswith(suffix)]

    def get(self, url, stream=False, timeout=None, headers=None):
        self.calls.append((url, stream, timeout))
        item = self.routes.get(url)
        if item is None:
            raise KeyError(f"no route for {url}")
        if isinstance(item, FakeResponse):
            return item
        if isinstance(item, Exception):
            raise item
        if isinstance(item, list):
            if isinstance(item[0], Exception):
                raise item[0]
            item = item[-1]
        return FakeResponse(item)


def make_gz(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as handle:
        handle.write(payload)
    return buf.getvalue()


def cve_payload(*cves) -> bytes:
    return json.dumps({"vulnerabilities": [{"cve": c} for c in cves]}).encode()


def simple_cve(cve_id: str, year: int) -> dict:
    return {
        "id": cve_id,
        "vulnStatus": "Modified",
        "published": f"{year}-01-01T00:00:00Z",
        "lastModified": f"{year}-01-02T00:00:00Z",
        "descriptions": [{"lang": "en", "value": f"description of {cve_id}"}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }
            ]
        },
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "criteria": f"cpe:2.3:a:vendor{year}:product{year}:1.0:*:*:*:*:*:*:*:*"
                        }
                    ]
                }
            ]
        },
    }


def kev_bytes() -> bytes:
    return json.dumps(
        {
            "catalogVersion": "2026.12.18",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2021-44228",
                    "vulnerabilityName": "Apache Log4j2 RCE",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                }
            ],
        }
    ).encode()


class FakeFeeds:
    """Holds year -> cve id lists and builds a matching FakeSession."""

    def __init__(self):
        self.years = {}
        self.epss_ids = ["CVE-2021-44228"]

    def build(self) -> FakeSession:
        from cve_prioritizer_lib import sources

        routes = {}
        years = dict(self.years)
        if years:  # cover every year up to the current one with empty feeds
            current_year = datetime.now(timezone.utc).year
            for year in range(min(years), current_year + 1):
                years.setdefault(year, [])
        for year, ids in years.items():
            payload = cve_payload(*[simple_cve(i, year) for i in ids])
            digest = hashlib.sha256(payload).hexdigest()
            routes[sources.NVD_META_URL.format(year=year)] = f"sha256:{digest}\n".encode()
            routes[sources.NVD_FEED_URL.format(year=year)] = make_gz(payload)
        epss_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=epss_buf, mode="wb") as handle:
            handle.write(b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n")
            for cve_id in self.epss_ids:
                handle.write(f"{cve_id},0.5,0.5\n".encode())
        routes[sources.EPSS_URL] = epss_buf.getvalue()
        routes[sources.KEV_URL] = kev_bytes()
        return FakeSession(routes)


class EtagResponse:
    """A response with headers, for the ETag download options."""

    def __init__(self, body=b"", status_code=200, etag=None):
        self.body = body
        self.status_code = status_code
        self.headers = {"ETag": etag} if etag is not None else {}
        self.closed = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=None):
        yield self.body

    def close(self):
        self.closed = True


class EtagSession:
    """One response per call, in order; records the request headers."""

    def __init__(self, routes):
        self.routes = {
            url: list(responses) for url, responses in routes.items()
        }
        self.calls = []

    def get(self, url, stream=True, timeout=None, headers=None):
        self.calls.append(dict(headers or {}))
        return self.routes[url].pop(0)


def osv_zip(*entries) -> bytes:
    """A small OSV-style zip: each entry is (filename, json text)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, text in entries:
            archive.writestr(name, text)
    return buf.getvalue()


def empty_zip() -> bytes:
    """A valid zip with no entries."""
    return osv_zip()