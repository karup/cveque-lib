"""Tests for sources.py: downloads, NVD/EPSS/KEV parsing. No network."""

import gzip
import hashlib
import io
import json
import re
import zlib

import pytest

from cveque_lib import sources


# ---------------------------------------------------------------- helpers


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
    """Routes URL -> bytes | Exception | list-of-failures-then-bytes."""

    def __init__(self, routes):
        self.routes = dict(routes)
        self.calls = []

    def get(self, url, stream=False, timeout=None, headers=None):
        self.calls.append((url, stream, timeout))
        item = self.routes.get(url)
        if item is None:
            raise KeyError(f"no route for {url}")
        if isinstance(item, FakeResponse):
            return item
        if isinstance(item, Exception):
            raise item
        if isinstance(item, list):  # first entries fail, last one succeeds
            first = item[0]
            if isinstance(first, Exception):
                raise first
            item = item[-1]
        return FakeResponse(item if isinstance(item, bytes) else [item])

    def url_calls(self, suffix):
        return [c for c in self.calls if c[0].endswith(suffix)]


def make_gz(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as handle:
        handle.write(payload)
    return buf.getvalue()


def nvd_payload(*cves) -> bytes:
    return json.dumps({"vulnerabilities": [{"cve": c} for c in cves]}).encode()


SAMPLE_CVE = {
    "id": "CVE-2020-1472",
    "published": "2020-08-14T13:15Z",
    "lastModified": "2020-08-20T21:15Z",
    "vulnStatus": "Modified",
    "descriptions": [{"lang": "en", "value": "A description of Zerologon."}],
    "metrics": {
        "cvssMetricV31": [
            {
                "source": "nvd@nist.gov",
                "type": "Secondary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                },
                "exploitabilityScore": 3.9,  # must be dropped
            }
        ]
    },
    "configurations": {
        "nodes": [
            {"cpeMatch": [{"criteria": "cpe:2.3:a:microsoft:windows_10:1607:*:*:*:*:*:*:*:*"}]}
        ]
    },
}


# ---------------------------------------------------------------- download


def test_download_streams_to_cache_and_renames(tmp_path):
    session = FakeSession({"https://example.test/file.gz": [b"abcdef"]})
    path = sources.download("https://example.test/file.gz", tmp_path, session=session)
    assert path.read_bytes() == b"abcdef"
    assert path.parent == tmp_path
    assert not list(tmp_path.glob("*.part"))


def test_download_rejects_non_https(tmp_path):
    with pytest.raises(sources.SourceError):
        sources.download("http://example.test/file.gz", tmp_path, session=FakeSession({}))


def test_download_retries_three_times_then_fails(tmp_path):
    session = FakeSession({"https://example.test/f": [ConnectionError("down")]})
    with pytest.raises(sources.SourceError):
        sources.download("https://example.test/f", tmp_path, session=session)
    assert len(session.calls) == sources.DOWNLOAD_RETRIES
    assert not list(tmp_path.glob("*.part"))  # temp files cleaned up


def test_download_404_raises_without_retry(tmp_path):
    session = FakeSession(
        {"https://example.test/gone": FakeResponse(b"nope", status_code=404)}
    )
    with pytest.raises(sources.NotFoundError):
        sources.download("https://example.test/gone", tmp_path, session=session)
    assert len(session.calls) == 1  # a 404 is final, never retried
    assert not list(tmp_path.glob("*.part"))  # and no temp file is left


def test_download_interrupted_leaves_no_half_built_file(tmp_path):
    # Ctrl+C during the download: the temp file goes, the interruption
    # passes on, and nothing half-built stays
    class InterruptingResponse(FakeResponse):
        def iter_content(self, chunk_size=None):
            yield b"abc"  # part of the file is written
            raise KeyboardInterrupt

    session = FakeSession(
        {"https://example.test/file.gz": InterruptingResponse(b"abcdef")}
    )
    with pytest.raises(KeyboardInterrupt):
        sources.download("https://example.test/file.gz", tmp_path,
                         session=session)
    assert len(session.calls) == 1  # an interruption is never retried
    assert not list(tmp_path.glob("*.part"))
    assert list(tmp_path.iterdir()) == []  # and no destination either


def test_download_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, "MAX_DOWNLOAD_BYTES", 10)
    session = FakeSession({"https://example.test/big": b"x" * 100})
    with pytest.raises(sources.SourceError):
        sources.download("https://example.test/big", tmp_path, session=session)
    assert not (tmp_path / "big").exists()


# ---------------------------------------------------------------- redirects

class RedirectStep:
    """One step of a redirect chain as requests records it: the url the
    step was requested from."""

    def __init__(self, url):
        self.url = url


class ChainResponse(FakeResponse):
    """A FakeResponse that carries the url chain the session followed:
    ``url`` is the final address and ``history`` the steps before it.
    ``readable=False`` marks a response whose content must never be read
    (a refused download); iter_content then fails the test."""

    def __init__(self, chunks, url, history=(), status_code=200,
                 readable=True):
        super().__init__(chunks, status_code=status_code)
        self.url = url
        self.history = list(history)
        self._readable = readable

    def iter_content(self, chunk_size=None):
        if not self._readable:
            raise AssertionError(
                "the content of a refused download must not be read"
            )
        return super().iter_content(chunk_size=None)


def test_download_refuses_a_redirect_off_https(tmp_path):
    # a download redirected to an address without https is
    # refused before its content is read, and nothing is saved
    chain = ChainResponse(
        b"secret bytes", url="http://mirror.example/file",
        history=[RedirectStep("https://example.test/file")], readable=False,
    )
    session = FakeSession({"https://example.test/file": chain})
    with pytest.raises(sources.SourceError) as exc_info:
        sources.download("https://example.test/file", tmp_path, session=session)
    assert "redirect" in str(exc_info.value)
    assert not (tmp_path / "file").exists()  # nothing saved
    assert not list(tmp_path.glob("*.part"))  # no half-built file either


def test_download_refuses_a_chain_with_an_http_step(tmp_path):
    # every step is checked: an http step in the middle is refused even
    # when the final address is https again
    chain = ChainResponse(
        b"bytes", url="https://final.example/file",
        history=[RedirectStep("https://example.test/file"),
                 RedirectStep("http://middle.example/file")],
        readable=False,
    )
    session = FakeSession({"https://example.test/file": chain})
    with pytest.raises(sources.SourceError):
        sources.download("https://example.test/file", tmp_path, session=session)
    assert not (tmp_path / "file").exists()


def test_download_refuses_a_redirect_the_session_did_not_follow(tmp_path):
    # a 3xx the session left for us is refused too: its body must never
    # be saved, whatever the Location says
    chain = ChainResponse(b"", url="https://example.test/file", status_code=302)
    session = FakeSession({"https://example.test/file": chain})
    with pytest.raises(sources.SourceError):
        sources.download("https://example.test/file", tmp_path, session=session)
    assert not (tmp_path / "file").exists()


def test_download_follows_an_all_https_chain(tmp_path):
    # a chain that stays on https is downloaded as usual
    chain = ChainResponse(
        b"abcdef", url="https://cdn.example/file",
        history=[RedirectStep("https://example.test/file")],
    )
    session = FakeSession({"https://example.test/file": chain})
    path = sources.download("https://example.test/file", tmp_path, session=session)
    assert path.read_bytes() == b"abcdef"


def test_keep_on_error_does_not_keep_over_a_refused_redirect(tmp_path):
    # the refusal is final: it is never retried and keep_on_error does not
    # keep over it, though the last good file stays on disk for the next
    # refresh
    sources.download(
        "https://example.test/file", tmp_path,
        session=FakeSession({"https://example.test/file": b"good"}),
    )
    chain = ChainResponse(
        b"x", url="http://evil.example/file",
        history=[RedirectStep("https://example.test/file")], readable=False,
    )
    session = FakeSession({"https://example.test/file": chain})
    with pytest.raises(sources.SourceError):
        sources.download("https://example.test/file", tmp_path, session=session,
                         keep_on_error=True)
    assert (tmp_path / "file").read_bytes() == b"good"  # the old file stays


# ---------------------------------------------------------------- NVD meta / cache


def test_fetch_nvd_meta_sha256(tmp_path):
    digest = hashlib.sha256(b"payload").hexdigest()
    session = FakeSession(
        {
            sources.NVD_META_URL.format(year=2024): (
                f"LastModified: Thu, 01 Jan 2026\nsha256:{digest}\nsize: 10\n").encode()
        }
    )
    assert sources.fetch_nvd_meta_sha256(2024, tmp_path, session=session) == digest
    # meta is always re-downloaded
    sources.fetch_nvd_meta_sha256(2024, tmp_path, session=session)
    assert len(session.calls) == 2


def test_ensure_nvd_feed_gz_downloads_then_uses_verified_cache(tmp_path):
    payload = nvd_payload(SAMPLE_CVE)
    digest = hashlib.sha256(payload).hexdigest()
    session = FakeSession({sources.NVD_FEED_URL.format(year=2020): make_gz(payload)})
    cache = tmp_path / "cache"
    path = sources.ensure_nvd_feed_gz(2020, digest, cache, session=session)
    assert path.read_bytes() == make_gz(payload)
    # second call: the cache content verifies against the .meta hash,
    # so nothing is downloaded again
    calls_before = len(session.calls)
    path2 = sources.ensure_nvd_feed_gz(2020, digest, cache, session=session)
    assert path2 == path
    assert len(session.calls) - calls_before == 0


def test_ensure_nvd_feed_gz_redownloads_wrong_content(tmp_path):
    # A cached gz whose content does not match the .meta hash is
    # downloaded once more, even when the sidecar file still matches
    good = nvd_payload(SAMPLE_CVE)
    wrong = nvd_payload({"id": "CVE-2020-0002"})
    good_digest = hashlib.sha256(good).hexdigest()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "nvdcve-2.0-2020.json.gz").write_bytes(make_gz(wrong))
    (cache / "nvdcve-2.0-2020.json.gz.sha256").write_text(good_digest)
    session = FakeSession({sources.NVD_FEED_URL.format(year=2020): make_gz(good)})
    path = sources.ensure_nvd_feed_gz(2020, good_digest, cache, session=session)
    assert path.read_bytes() == make_gz(good)  # correct content now
    assert len(session.url_calls(".json.gz")) == 1  # downloaded once more


def test_ensure_nvd_feed_gz_redownloads_unreadable_cache(tmp_path):
    payload = nvd_payload(SAMPLE_CVE)
    digest = hashlib.sha256(payload).hexdigest()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "nvdcve-2.0-2020.json.gz").write_bytes(b"not a gzip at all")
    session = FakeSession({sources.NVD_FEED_URL.format(year=2020): make_gz(payload)})
    path = sources.ensure_nvd_feed_gz(2020, digest, cache, session=session)
    assert path.read_bytes() == make_gz(payload)


def test_ensure_nvd_feed_gz_fails_when_redownload_mismatches(tmp_path):
    payload = nvd_payload(SAMPLE_CVE)
    session = FakeSession({sources.NVD_FEED_URL.format(year=2020): make_gz(payload)})
    cache = tmp_path / "cache"
    with pytest.raises(sources.SourceError):
        sources.ensure_nvd_feed_gz(2020, "0" * 64, cache, session=session)


# ---------------------------------------------------------------- NVD parsing


def test_cve_row_full():
    row = sources.cve_row(SAMPLE_CVE, 2020)
    assert row["id"] == "CVE-2020-1472"
    assert row["feed_year"] == 2020
    assert row["status"] == "ok"
    assert row["published"] == "2020-08-14T13:15Z"
    assert row["modified"] == "2020-08-20T21:15Z"
    assert row["vendor"] == "microsoft"
    assert row["product"] == "windows_10"
    assert row["description"] == "A description of Zerologon."
    metrics = json.loads(row["metrics"])
    entry = metrics["cvssMetricV31"][0]
    assert set(entry) == {"source", "type", "cvssData"}
    assert set(entry["cvssData"]) == {"version", "vectorString", "baseScore", "baseSeverity"}


def test_cve_row_missing_cpe_gives_null_vendor_product():
    cve = {"id": "CVE-2021-44228", "configurations": {"nodes": [{"cpeMatch": []}]}}
    row = sources.cve_row(cve, 2021)
    assert row["vendor"] is None
    assert row["product"] is None
    assert sources.cve_row({"id": "CVE-2021-44228"}, 2021)["vendor"] is None


def test_cve_row_placeholder_and_escaped_cpe():
    cve = {
        "id": "CVE-2020-0001",
        "configurations": {
            "nodes": [
                {"cpeMatch": [{"criteria": "cpe:2.3:a:acme\\:inc:prod-uct:*:*:*:*:*:*:*:*"}]}
            ]
        },
    }
    row = sources.cve_row(cve, 2020)
    assert row["vendor"] == "acme:inc"
    assert row["product"] == "prod-uct"

    # the id must be a CVE id; the point here is the "*" CPE
    star = {"id": "CVE-2020-9998", "configurations": {"nodes": [{"cpeMatch": [
        {"criteria": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"}]}]}}
    row = sources.cve_row(star, 2020)
    assert row["vendor"] is None and row["product"] is None


def test_cve_row_description_truncated_and_english():
    cve = {
        "id": "CVE-2020-0002",
        "descriptions": [
            {"lang": "es", "value": "no"},
            {"lang": "en", "value": "y" * 1500},
        ],
    }
    row = sources.cve_row(cve, 2020)
    assert row["description"] == "y" * 1000


def test_map_vuln_status():
    assert sources.map_vuln_status("Rejected") == "rejected"
    assert sources.map_vuln_status("Awaiting Analysis") == "awaiting analysis"
    assert sources.map_vuln_status("Received") == "awaiting analysis"
    assert sources.map_vuln_status("Undergoing Analysis") == "awaiting analysis"
    assert sources.map_vuln_status("Modified") == "ok"
    assert sources.map_vuln_status("Analyzed") == "ok"
    assert sources.map_vuln_status(None) == "ok"


def test_iter_nvd_rows_streams(tmp_path):
    payload = nvd_payload(SAMPLE_CVE, {"id": "CVE-2020-9999", "vulnStatus": "Rejected"})
    gz = tmp_path / "feed.json.gz"
    gz.write_bytes(make_gz(payload))
    rows = list(sources.iter_nvd_rows(gz, 2020))
    assert [r["id"] for r in rows] == ["CVE-2020-1472", "CVE-2020-9999"]
    assert rows[1]["status"] == "rejected"


# ---------------------------------------------------------------- EPSS / KEV


def test_iter_epss_parses_comment_date_and_rows(tmp_path):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as handle:
        handle.write(b"#This file represents EPSS scores generated 2026-12-21\n")
        handle.write(b"cve,epss,percentile\n")
        handle.write(b"CVE-2021-44228,0.97322,0.99871\n")
        handle.write(b"BROKEN,row\n")
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(buf.getvalue())
    score_date, rows, skipped = sources.iter_epss(path)
    assert score_date == "2026-12-21"
    assert rows == [("CVE-2021-44228", 0.97322, 0.99871)]
    assert skipped == 0


def test_iter_epss_real_header_format(tmp_path):
    # real EPSS header: the date is in the second comma-separated field
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as handle:
        handle.write(b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n")
        handle.write(b"cve,epss,percentile\n")
        handle.write(b"CVE-2021-44228,0.97322,0.99871\n")
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(buf.getvalue())
    score_date, rows, skipped = sources.iter_epss(path)
    assert score_date == "2026-12-21"
    assert rows == [("CVE-2021-44228", 0.97322, 0.99871)]
    assert skipped == 0


def test_iter_epss_skips_invalid_scores(tmp_path):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as handle:
        handle.write(b"#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z\n")
        handle.write(b"CVE-2021-44228,0.5,0.5\n")     # good
        handle.write(b"CVE-A,inf,0.5\n")              # inf score
        handle.write(b"CVE-B,nan,0.5\n")              # nan score
        handle.write(b"CVE-C,0.5,1.5\n")              # percentile out of range
        handle.write(b"CVE-D,-0.1,0.5\n")             # negative score
        handle.write(b"CVE-E,0.5,inf\n")              # inf percentile
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(buf.getvalue())
    score_date, rows, skipped = sources.iter_epss(path)
    assert rows == [("CVE-2021-44228", 0.5, 0.5)]
    assert skipped == 5


def test_parse_kev(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(
        json.dumps(
            {
                "catalogVersion": "2026.12.18",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vulnerabilityName": "Apache Log4j2 RCE",
                        "dateAdded": "2021-12-10",
                        "dueDate": "2021-12-24",
                        "knownRansomwareCampaignUse": "Known",
                        "shortDescription": "Log4j2 runs code.",
                        "vendorProject": "Apache",
                        "product": "Log4J",
                    },
                    {
                        "cveID": "CVE-2024-3094",
                        "dateAdded": "2024-04-01",
                        "knownRansomwareCampaignUse": "Unknown",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    version, rows = sources.parse_kev(path)
    assert version == "2026.12.18"
    assert rows[0] == {
        "id": "CVE-2021-44228",
        "added": "2021-12-10",
        "due": "2021-12-24",
        "ransomware": 1,
        "name": "Apache Log4j2 RCE",
        "vendor_project": "Apache",
        "product": "Log4J",
        "description": "Log4j2 runs code.",
    }
    assert rows[1]["ransomware"] == 0
    assert rows[1]["vendor_project"] is None
    assert rows[1]["product"] is None


# ---------------------------------------------------------------- vendor/product


def _cpe(*criteria_pairs):
    return {
        "id": "x",
        "configurations": {
            "nodes": [
                {
                    "cpeMatch": [
                        {"criteria": c, **({"vulnerable": v} if v is not None else {})}
                        for c, v in criteria_pairs
                    ]
                }
            ]
        },
    }


def test_vendor_product_prefers_product_mentioned_in_description():
    cve = _cpe(
        (
            "cpe:2.3:a:siemens:6bk1602-0aa12-0tp0_firmware:1.0:*:*:*:*:*:*:*:*",
            None,
        ),
        ("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*:*", None),
    )
    cve["descriptions"] = [
        {"lang": "en", "value": "Siemens firmware used in devices. Apache Log4j core also affected."}
    ]
    # first CPE would give siemens/...; the description names log4j
    assert sources.vendor_product(cve) == ("apache", "log4j")


def test_vendor_product_vendor_match_when_no_product_match():
    cve = _cpe(
        ("cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*:*", None),
        ("cpe:2.3:a:apache:struts:2.0:*:*:*:*:*:*:*:*", None),
    )
    cve["descriptions"] = [
        {"lang": "en", "value": "The Apache Software Foundation product is affected."}
    ]
    assert sources.vendor_product(cve) == ("apache", "struts")


def test_vendor_product_skips_non_vulnerable_matches():
    cve = _cpe(
        ("cpe:2.3:a:bad:thing:1.0:*:*:*:*:*:*:*:*", False),
        ("cpe:2.3:a:good:widget:1.0:*:*:*:*:*:*:*:*", None),
    )
    cve["descriptions"] = [{"lang": "en", "value": "broken thing report"}]
    # "thing" occurs in the description but that match is not vulnerable
    assert sources.vendor_product(cve) == ("good", "widget")


def test_vendor_product_underscore_counts_as_space():
    cve = _cpe(("cpe:2.3:a:microsoft:windows_10:1607:*:*:*:*:*:*:*:*", None))
    cve["descriptions"] = [{"lang": "en", "value": "Windows 10 1607 is affected"}]
    assert sources.vendor_product(cve) == ("microsoft", "windows_10")


def test_vendor_product_first_vulnerable_when_no_description_match():
    cve = _cpe(
        ("cpe:2.3:a:first:one:1.0:*:*:*:*:*:*:*:*", None),
        ("cpe:2.3:a:second:two:1.0:*:*:*:*:*:*:*:*", None),
    )
    cve["descriptions"] = [{"lang": "en", "value": "no names here"}]
    assert sources.vendor_product(cve) == ("first", "one")


def test_vendor_product_first_criteria_of_any_kind():
    cve = _cpe(
        ("cpe:2.3:a:first:one:1.0:*:*:*:*:*:*:*:*", False),
        ("cpe:2.3:a:second:two:1.0:*:*:*:*:*:*:*:*", False),
    )
    cve["descriptions"] = [{"lang": "en", "value": "no names here"}]
    assert sources.vendor_product(cve) == ("first", "one")


def test_vendor_product_missing_configurations():
    assert sources.vendor_product({"id": "x"}) == (None, None)
    assert sources.vendor_product({"configurations": {"nodes": []}}) == (None, None)


# ---------------------------------------------------------------- product rows


def _match(criteria, vulnerable=True, **over):
    entry = {"criteria": criteria, "vulnerable": vulnerable}
    entry.update(over)
    return entry


def _node(*matches, operator="OR"):
    return {"operator": operator, "cpeMatch": list(matches)}


def _and_group(*children):
    return {"operator": "AND", "nodes": list(children)}


def _cve(*nodes, cve_id="CVE-2024-0001"):
    return {"id": cve_id, "configurations": {"nodes": list(nodes)}}


def test_affects_rows_one_row_per_vulnerable_software_match():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert [(row["vendor"], row["product"]) for row in rows] == [
        ("f5", "nginx"), ("debian", "debian_linux")
    ]
    assert rows[0]["version"] == "1.25.3"
    assert rows[0]["platform"] == 0
    assert rows[0]["start"] == "" and rows[0]["end"] == ""


def test_affects_rows_unescape_product_and_version():
    rows, broken = sources.affects_rows(_cve(_node(
        _match(r"cpe:2.3:a:siemens:logo\!_soft:10.3\(3.4\):sp1:*:*:*:*:*:*"),
        _match(r"cpe:2.3:a:ruby\-lang:net\:\:imap:1.0:*:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert (rows[0]["vendor"], rows[0]["product"]) == ("siemens", "logo!_soft")
    assert rows[0]["version"] == "10.3(3.4)"
    assert rows[0]["version_update"] == "sp1"
    # an escaped colon stays inside the name, and the two stay apart
    assert (rows[1]["vendor"], rows[1]["product"]) == ("ruby-lang", "net::imap")


def test_affects_rows_skip_hardware_and_not_vulnerable():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:h:f5:big_ip:-:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:microsoft:windows:10:*:*:*:*:*:*:*",
               vulnerable=False),
        _match("cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert [(row["vendor"], row["product"]) for row in rows] == [("f5", "nginx")]


def test_affects_rows_count_unreadable_cpes():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("not a cpe"),
        _match("cpe:2.3:a:f5"),
        _match(""),
        _match("cpe:2.3:a:*:*:*:*:*:*:*:*:*"),
        _match("cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"),
    )))
    assert broken == 4
    assert [(row["vendor"], row["product"]) for row in rows] == [("f5", "nginx")]


def test_affects_rows_carry_the_range():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
               versionStartIncluding="1.11.4", versionEndExcluding="1.26.3"),
        _match("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
               versionStartExcluding="2.0", versionEndIncluding="2.15.0"),
    )))
    assert broken == 0
    assert (rows[0]["start"], rows[0]["start_incl"]) == ("1.11.4", 1)
    assert (rows[0]["end"], rows[0]["end_incl"]) == ("1.26.3", 0)
    assert (rows[1]["start"], rows[1]["start_incl"]) == ("2.0", 0)
    assert (rows[1]["end"], rows[1]["end_incl"]) == ("2.15.0", 1)


def test_affects_rows_version_dash_stays_and_star_goes():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:intel:thing:-:*:*:*:*:*:*:*"),
        _match("cpe:2.3:a:intel:other:*:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    # "-" says the data names no version; "*" says every version
    assert rows[0]["version"] == "-"
    assert rows[1]["version"] == ""


def test_affects_rows_old_record_without_versions_becomes_a_dash_row():
    # task 109: an old record (a CVE id below 2018) that names no
    # versions - "*" and no range - is "check by hand", not "affected":
    # the row's version becomes "-", the text versions.py reads as "no
    # version information"
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"),
    ), cve_id="CVE-2004-0399"))
    assert broken == 0
    assert rows[0]["version"] == "-"
    assert rows[0]["version_update"] == ""
    assert rows[0]["start"] == "" and rows[0]["end"] == ""


def test_affects_rows_new_records_keep_every_version():
    # task 109: the same record with a CVE id of 2018 and of 2024 keeps
    # "every version", as today
    for cve_id in ("CVE-2018-0001", "CVE-2024-0001"):
        rows, broken = sources.affects_rows(_cve(_node(
            _match("cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"),
        ), cve_id=cve_id))
        assert broken == 0
        assert rows[0]["version"] == "", cve_id


def test_affects_rows_old_record_with_a_range_is_unchanged():
    # task 109: a range decides, whatever the year; 2017 with
    # versionEndExcluding keeps its row as it is
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*",
               versionEndExcluding="4.0"),
    ), cve_id="CVE-2017-0001"))
    assert broken == 0
    assert rows[0]["version"] == ""
    assert (rows[0]["end"], rows[0]["end_incl"]) == ("4.0", 0)


def test_affects_rows_old_record_with_an_update_is_unchanged():
    # task 109: an update names something, so "*" with an update (sp1)
    # stays as it is
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:exim:exim:*:sp1:*:*:*:*:*:*"),
    ), cve_id="CVE-2004-0399"))
    assert broken == 0
    assert rows[0]["version"] == ""
    assert rows[0]["version_update"] == "sp1"


def test_affects_rows_id_with_no_readable_year_is_unchanged():
    # task 109: an id whose year cannot be read is treated as new, the
    # row stays as it is
    for cve_id in ("not-a-cve", "CVE-24-0399", "", None):
        rows, broken = sources.affects_rows(_cve(_node(
            _match("cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"),
        ), cve_id=cve_id))
        assert broken == 0
        assert rows[0]["version"] == "", cve_id


def test_affects_rows_old_record_star_beside_an_exact_row():
    # task 109: "*" becomes "-" and the exact row (3.35) stays; the two
    # rows are different
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"),
        _match("cpe:2.3:a:exim:exim:3.35:*:*:*:*:*:*:*:*"),
    ), cve_id="CVE-2004-0399"))
    assert broken == 0
    assert [row["version"] for row in rows] == ["-", "3.35"]


def test_affects_rows_release_line_n_zero_becomes_the_line():
    # task 121: a "7.0" on redhat:enterprise_linux (and a "12.0" on
    # debian:debian_linux) is the release line, not one minor release, so
    # the row's version becomes "7" and "12"; an enterprise_linux_* kind
    # is a release line too
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:redhat:enterprise_linux_server:8.0:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert [(row["vendor"], row["product"], row["version"]) for row in rows] == [
        ("redhat", "enterprise_linux", "7"),
        ("redhat", "enterprise_linux_server", "8"),
        ("debian", "debian_linux", "12"),
    ]


def test_affects_rows_release_line_other_versions_and_products_stay():
    # task 121: "7.6" is not N.0, and every other product keeps its N.0
    # (oracle:solaris, microsoft:*, vmware:esxi: there N.0 is a release)
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:o:redhat:enterprise_linux:7.6:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:oracle:solaris:10.0:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:microsoft:windows_10:10.0:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:vmware:esxi:7.0:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert [row["version"] for row in rows] == ["7.6", "10.0", "10.0", "7.0"]


def test_affects_rows_release_line_range_and_update_stay():
    # task 121: a range and an update each keep the row as it is, even
    # when the version field is N.0
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
               versionEndExcluding="7.9"),
        _match("cpe:2.3:o:redhat:enterprise_linux:7.0:u1:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert rows[0]["version"] == "7.0"
    assert (rows[0]["end"], rows[0]["end_incl"]) == ("7.9", 0)
    assert rows[1]["version"] == "7.0"
    assert rows[1]["version_update"] == "u1"


def test_affects_rows_long_support_kinds_keep_n_zero():
    # task 121: the long-support kinds name a minor release on purpose, so
    # their "N.0" stays: _eus, _aus, _tus, _els and _e4s anywhere in the
    # name
    for product in (
        "enterprise_linux_eus",
        "enterprise_linux_server_aus",
        "enterprise_linux_server_tus",
        "enterprise_linux_els",
        "enterprise_linux_e4s",
    ):
        rows, broken = sources.affects_rows(_cve(_node(
            _match(f"cpe:2.3:o:redhat:{product}:8.0:*:*:*:*:*:*:*"),
        )))
        assert broken == 0
        assert rows[0]["version"] == "8.0", product


def test_affects_rows_update_field():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:f5:nginx_plus:r32:p1:*:*:*:*:*:*"),
        _match("cpe:2.3:a:f5:nginx_plus:r32:-:*:*:*:*:*:*"),
        _match("cpe:2.3:a:f5:nginx_plus:r32:*:*:*:*:*:*:*"),
    )))
    assert broken == 0
    assert [row["version_update"] for row in rows] == ["p1", "", ""]


def test_affects_rows_platform_with_software_and_with_hardware():
    # software next to firmware is a condition
    rows, broken = sources.affects_rows({"configurations": {"nodes": [
        _and_group(
            _node(_match("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*")),
            _node(_match("cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*",
                         vulnerable=False)),
        )
    ]}})
    assert broken == 0
    assert rows[0]["platform"] == 1

    # hardware next to firmware is no condition
    rows, broken = sources.affects_rows({"configurations": {"nodes": [
        _and_group(
            _node(_match("cpe:2.3:o:siemens:thing_firmware:*:*:*:*:*:*:*:*",
                         versionEndExcluding="2.7.0")),
            _node(_match("cpe:2.3:h:siemens:thing:-:*:*:*:*:*:*:*",
                         vulnerable=False)),
        )
    ]}})
    assert broken == 0
    assert rows[0]["platform"] == 0
    assert (rows[0]["end"], rows[0]["end_incl"]) == ("2.7.0", 0)


def test_affects_rows_an_or_group_is_no_condition():
    rows, broken = sources.affects_rows(_cve(_node(
        _match("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"),
        _match("cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*",
               vulnerable=False),
        operator="OR",
    )))
    assert broken == 0
    # OR is no condition, and the entry that is not vulnerable is no row
    assert [(row["vendor"], row["product"]) for row in rows] == [("f5", "nginx")]
    assert rows[0]["platform"] == 0


def test_affects_rows_negate_marks_every_row_of_the_cve():
    rows, broken = sources.affects_rows(_cve(
        _node(_match("cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*")),
        _node(_match("cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*", negate=True)),
    ))
    assert broken == 0
    assert [row["platform"] for row in rows] == [1, 1]


def test_affects_rows_without_configurations():
    assert sources.affects_rows({"id": "CVE-2024-0001"}) == ([], 0)
    assert sources.affects_rows({}) == ([], 0)


def test_iter_nvd_products_streams(tmp_path):
    gz = tmp_path / "feed.json.gz"
    gz.write_bytes(make_gz(nvd_payload(
        SAMPLE_CVE,
        {"id": "CVE-2024-0002", "vulnStatus": "Analyzed",
         "configurations": {"nodes": [_node(
             _match("cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*:*"))]}},
        {"vulnStatus": "Analyzed"},  # no id: skipped whole
    )))
    items = list(sources.iter_nvd_products(gz, 2024))
    assert [item.row["id"] for item in items] == ["CVE-2020-1472", "CVE-2024-0002"]
    assert items[0].broken == 0
    assert items[0].products[0]["vendor"] == "microsoft"
    assert items[0].products[0]["product"] == "windows_10"
    assert items[0].products[0]["version"] == "1607"
    assert (items[1].products[0]["vendor"], items[1].products[0]["product"]) == (
        "f5", "nginx"
    )


# ---------------------------------------------------------------- import checks
#
# One odd record must never stop a later export: the id is checked at the
# contract's form (a wrong id skips the whole record), a CVSS score must be
# a finite number from 0 to 10 and a date must be a date (a wrong score or
# date becomes null and the CVE stays).


def test_cve_row_skips_a_wrong_id():
    for bad_id in [
        "not-a-cve",
        "CVE-24-1234",        # a two digit year
        "CVE-2024-12",        # a two digit number
        "CVE-2024-12345678901234567890",  # twenty digits
        "cve-2024-0001",      # not upper case
        "",
        "x",
        None,
        5,
    ]:
        assert sources.cve_row({"id": bad_id}, 2024) is None, bad_id


def test_cve_row_keeps_a_valid_id():
    assert sources.cve_row({"id": "CVE-2024-0001"}, 2024)["id"] == "CVE-2024-0001"
    assert sources.cve_row({"id": "CVE-2024-1234567890123"}, 2024) is not None
    assert sources.cve_row({"id": "CVE-9999-9999"}, 9999) is not None


def _scored_cve(score):
    return {
        "id": "CVE-2024-0002",
        "metrics": {"cvssMetricV31": [{
            "source": "nvd@nist.gov",
            "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore": score,
                "baseSeverity": "HIGH",
            },
        }]},
    }


def test_cve_row_nulls_a_wrong_score_and_keeps_the_cve():
    for bad_score in [11.0, -0.1, float("nan"), float("inf"), "9.8", True]:
        row = sources.cve_row(_scored_cve(bad_score), 2024)
        assert row is not None, bad_score  # the CVE stays
        cvss_data = json.loads(row["metrics"])["cvssMetricV31"][0]["cvssData"]
        assert "baseScore" not in cvss_data, bad_score
        assert cvss_data["vectorString"]  # the rest of the entry stays


def test_cve_row_keeps_a_score_from_0_to_10():
    for score in [0.0, 10, 9.8, 0]:
        row = sources.cve_row(_scored_cve(score), 2024)
        cvss_data = json.loads(row["metrics"])["cvssMetricV31"][0]["cvssData"]
        assert cvss_data["baseScore"] == score


def test_cve_row_nulls_a_wrong_date_and_keeps_the_cve():
    cve = {
        "id": "CVE-2024-0003",
        "published": "not-a-date",
        "lastModified": "2024-02-30T00:00Z",  # February has no 30th
    }
    row = sources.cve_row(cve, 2024)
    assert row is not None  # the CVE stays
    assert row["published"] is None
    assert row["modified"] is None
    # a real date stays exactly as it is, a missing date is not a wrong one
    cve["published"] = "2024-01-02T03:04Z"
    cve["lastModified"] = "2024-01-03"
    row = sources.cve_row(cve, 2024)
    assert row["published"] == "2024-01-02T03:04Z"
    assert row["modified"] == "2024-01-03"
    row = sources.cve_row({"id": "CVE-2024-0004"}, 2024)
    assert row["published"] is None and row["modified"] is None


def test_iter_nvd_products_counts_skips_and_nulls(tmp_path):
    gz = tmp_path / "feed.json.gz"
    gz.write_bytes(make_gz(nvd_payload(
        {"id": "not-a-cve", "vulnStatus": "Analyzed"},   # skipped whole
        _scored_cve(11.0),                               # kept, score nulled
        {"id": "CVE-2024-0005", "vulnStatus": "Analyzed",
         "published": "yesterday"},                      # kept, date nulled
        SAMPLE_CVE,                                      # kept, clean
    )))
    skipped = [0]
    items = list(sources.iter_nvd_products(gz, 2024, skipped=skipped))
    assert [item.row["id"] for item in items] == [
        "CVE-2024-0002", "CVE-2024-0005", "CVE-2020-1472",
    ]
    assert skipped == [1]
    assert [item.nulled for item in items] == [1, 1, 0]


# ---------------------------------------------------------------- the download check
#
# download() gets an optional check(path), run on the temp file before it
# replaces the good one and before the ETag is stored. A failed check
# keeps the old file and the old ETag, raises (never retried, never kept
# over by keep_on_error) and says so through the caller's status.


def test_download_check_runs_on_the_temp_file_before_the_replace(tmp_path):
    session = FakeSession({"https://example.test/f": b"new bytes"})
    seen = []

    def check(path):
        with open(path, "rb") as handle:
            seen.append(handle.read())

    path = sources.download(
        "https://example.test/f", tmp_path, session=session, check=check
    )
    assert path.read_bytes() == b"new bytes"
    assert seen == [b"new bytes"]
    assert not list(tmp_path.glob("*.part"))


def test_download_failed_check_keeps_the_old_file_and_the_old_etag(tmp_path):
    (tmp_path / "f").write_bytes(b"old good bytes")
    (tmp_path / "f.etag").write_text('"old-etag"')
    session = FakeSession({"https://example.test/f": b"damaged bytes"})

    def check(path):
        raise ValueError("not what it should be")

    with pytest.raises(sources.SourceError):
        sources.download(
            "https://example.test/f", tmp_path, session=session,
            check=check, etag=True, keep_on_error=True,
        )
    # the old file and the old ETag stay, the failure is not retried and
    # keep_on_error does not keep over it, and no temp file is left
    assert (tmp_path / "f").read_bytes() == b"old good bytes"
    assert (tmp_path / "f.etag").read_text() == '"old-etag"'
    assert len(session.calls) == 1
    assert not list(tmp_path.glob("*.part"))


def test_check_kev(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({
        "catalogVersion": "1",
        "vulnerabilities": [{"cveID": "CVE-2021-44228"}],
    }))
    sources.check_kev(path)  # a list that names a CVE: no raise
    for broken in ["<html>error page</html>", "[1, 2]", '"text"', "{",
                   '{"error": "try later"}', '{"vulnerabilities": []}']:
        path.write_text(broken)
        with pytest.raises(sources.SourceError):
            sources.check_kev(path)


def test_check_epss(tmp_path):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as handle:
        handle.write(b"#comment\nCVE-2021-44228,0.5,0.5\n")
    path = tmp_path / "epss.csv.gz"
    path.write_bytes(buf.getvalue())
    sources.check_epss(path)  # a readable gzip: no raise
    # another text, a truncated gz and an error page all fail
    path.write_bytes(gzip.compress(b"try again later"))
    with pytest.raises(sources.SourceError):
        sources.check_epss(path)
    path.write_bytes(buf.getvalue()[: len(buf.getvalue()) // 2])
    with pytest.raises(sources.SourceError):
        sources.check_epss(path)
    path.write_bytes(b"<html>error page</html>")
    with pytest.raises(sources.SourceError):
        sources.check_epss(path)


def test_ensure_nvd_feed_gz_failed_check_keeps_the_cached_feed(tmp_path):
    # The .meta hash check runs during the download: the new
    # version's download is damaged, so the cached file (the previous
    # good version) stays instead of being replaced by the damaged bytes
    old = nvd_payload({"id": "CVE-2019-0001"})
    good_digest = hashlib.sha256(nvd_payload(SAMPLE_CVE)).hexdigest()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "nvdcve-2.0-2020.json.gz").write_bytes(make_gz(old))
    session = FakeSession(
        {sources.NVD_FEED_URL.format(year=2020): b"not a gzip at all"}
    )
    with pytest.raises(sources.SourceError):
        sources.ensure_nvd_feed_gz(2020, good_digest, cache, session=session)
    assert (cache / "nvdcve-2.0-2020.json.gz").read_bytes() == make_gz(old)
