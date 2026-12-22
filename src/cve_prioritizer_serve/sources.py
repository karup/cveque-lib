"""Download and parsing of the bulk data sources (NVD feeds, EPSS, KEV).

Downloads are https-only, streamed to a temp file with a size cap, then renamed
into the cache directory. Parsing streams the (possibly huge) NVD feeds with
ijson; nothing here ever json.loads a whole NVD feed.
"""

import csv
import gzip
import hashlib
import json
import math
import os
import re
import tempfile
from pathlib import Path

import ijson
import requests

DOWNLOAD_TIMEOUT = 60  # seconds
DOWNLOAD_RETRIES = 3
MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024  # 500 MB cap on downloaded bytes
DESCRIPTION_MAX_CHARS = 1000

NVD_FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# NVD vulnStatus -> snapshot status (everything else is "ok").
_VULN_STATUS_MAP = {
    "rejected": "rejected",
    "awaiting analysis": "awaiting analysis",
    "received": "awaiting analysis",
    "undergoing analysis": "awaiting analysis",
}

# Keys of a metrics entry kept for select_cvss, and of its cvssData.
_METRIC_KEYS = ("source", "type", "baseSeverity")
_CVSS_DATA_KEYS = ("version", "vectorString", "baseScore", "baseSeverity")

# Vendor/product values that mean "no information" become NULL.
_PLACEHOLDERS = {"*", "-", ""}


class SourceError(Exception):
    """A download or parse failure."""


class NotFoundError(SourceError):
    """The server answered 404. Never retried."""


def map_vuln_status(vuln_status):
    """Map an NVD vulnStatus string to the snapshot status."""
    if isinstance(vuln_status, str):
        return _VULN_STATUS_MAP.get(vuln_status.strip().lower(), "ok")
    return "ok"


def _cache_name(url: str) -> str:
    name = url.rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download"


def download(url: str, cache_dir, *, session=None, use_cache: bool = True) -> Path:
    """Download url into cache_dir, returning the cached file path.

    Streams to a temp file (capped at MAX_DOWNLOAD_BYTES), then renames it into
    place. Retries up to DOWNLOAD_RETRIES times.
    """
    if not url.startswith("https://"):
        raise SourceError(f"refusing non-https URL: {url!r}")
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / _cache_name(url)
    if use_cache and dest.exists():
        return dest

    http = session if session is not None else requests
    last_error = None
    for _attempt in range(DOWNLOAD_RETRIES):
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(dir=str(cache_dir), suffix=".part")
            os.close(fd)
            response = http.get(url, stream=True, timeout=DOWNLOAD_TIMEOUT)
            try:
                if response.status_code == 404:
                    raise NotFoundError(f"404 not found: {url}")
                response.raise_for_status()
                total = 0
                with open(tmp_path, "wb") as out:
                    for chunk in response.iter_content(chunk_size=1024 * 1024):
                        total += len(chunk)
                        if total > MAX_DOWNLOAD_BYTES:
                            raise SourceError(
                                f"download exceeds {MAX_DOWNLOAD_BYTES} bytes: {url}"
                            )
                        out.write(chunk)
            finally:
                response.close()
            os.replace(tmp_path, dest)
            return dest
        except Exception as exc:  # noqa: BLE001 - retry any failure, then report
            if isinstance(exc, NotFoundError):
                # clean up the temp file on every path, then fail without retry
                if tmp_path is not None:
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
                raise
            last_error = exc
            if tmp_path is not None:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
    raise SourceError(
        f"download failed after {DOWNLOAD_RETRIES} attempts: {url}: {last_error}"
    ) from last_error


def fetch_nvd_meta_sha256(year: int, cache_dir, *, session=None):
    """Fetch a feed's .meta file and return its sha256 (uncompressed json hash).

    The .meta file is small and always re-downloaded so changes are noticed.
    Returns None when the file has no sha256 line.
    """
    path = download(
        NVD_META_URL.format(year=year), cache_dir, session=session, use_cache=False
    )
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith("sha256:"):
            digest = line.split(":", 1)[1].strip().lower()
            return digest or None
    return None


def uncompressed_sha256(gz_path) -> str:
    """sha256 of the decompressed contents of a gzipped file."""
    digest = hashlib.sha256()
    with gzip.open(gz_path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def ensure_nvd_feed_gz(year: int, meta_sha, cache_dir, *, session=None):
    """Return the verified gz path for a feed year.

    A cached gz is used only when its uncompressed sha256 equals the .meta
    hash. If it does not match, or the file cannot be read, the feed is
    downloaded once more and the fresh download is verified against the
    .meta hash. Without a .meta hash the cached file is used as is.
    """
    cache_dir = Path(cache_dir)
    gz_path = cache_dir / f"nvdcve-2.0-{year}.json.gz"
    sidecar = Path(str(gz_path) + ".sha256")
    if gz_path.exists():
        if meta_sha is None:
            return gz_path
        try:
            actual = uncompressed_sha256(gz_path)
        except Exception:  # noqa: BLE001 - unreadable cache: download again
            actual = None
        if actual == meta_sha:
            return gz_path
        # content does not match the .meta hash: download once more
    gz_path = download(
        NVD_FEED_URL.format(year=year), cache_dir, session=session, use_cache=False
    )
    if meta_sha is not None:
        actual = uncompressed_sha256(gz_path)
        if actual != meta_sha:
            raise SourceError(
                f"nvdcve-2.0-{year}: downloaded feed hash {actual} does not match .meta {meta_sha}"
            )
        sidecar.write_text(meta_sha, encoding="utf-8")
    return gz_path


def reduce_metrics(metrics) -> dict:
    """Keep only the keys select_cvss needs from an NVD metrics object."""
    reduced = {}
    if not isinstance(metrics, dict):
        return reduced
    for key, entries in metrics.items():
        if not isinstance(entries, list):
            continue
        kept = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            item = {k: entry[k] for k in _METRIC_KEYS if k in entry}
            cvss_data = entry.get("cvssData")
            if isinstance(cvss_data, dict):
                item["cvssData"] = {
                    k: cvss_data[k] for k in _CVSS_DATA_KEYS if k in cvss_data
                }
            kept.append(item)
        reduced[key] = kept
    return reduced


def iter_cpe_matches(cve: dict):
    """Yield (criteria, vulnerable) for every cpeMatch in document order.

    NVD 2.0 gives "configurations" as an object with "nodes"; tolerate a list
    of such objects too. Missing keys and empty lists yield nothing.
    "vulnerable" is True when the key is missing or not False.
    """
    configurations = cve.get("configurations")
    if isinstance(configurations, dict):
        configurations = [configurations]
    if not isinstance(configurations, list):
        return
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            cpe_match = node.get("cpeMatch")
            if not isinstance(cpe_match, list):
                continue
            for match in cpe_match:
                if not isinstance(match, dict):
                    continue
                criteria = match.get("criteria")
                if not isinstance(criteria, str):
                    continue
                vulnerable = match.get("vulnerable", True) is not False
                yield criteria, vulnerable


def split_cpe(criteria: str):
    """Split a CPE 2.3 name-value pair string on unescaped colons, unescaping."""
    fields = []
    current = []
    i = 0
    length = len(criteria)
    while i < length:
        char = criteria[i]
        if char == "\\" and i + 1 < length:
            current.append(criteria[i + 1])
            i += 2
            continue
        if char == ":":
            fields.append("".join(current))
            current = []
            i += 1
            continue
        current.append(char)
        i += 1
    fields.append("".join(current))
    return fields


def _named_field(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    return None if value in _PLACEHOLDERS else value


def _normalize_name(value: str) -> str:
    """Lowercase with "_" as space, for description matching."""
    return value.lower().replace("_", " ")


def _occurs_as_words(name: str, text: str) -> bool:
    """True when name occurs in text as whole words (case-insensitive)."""
    if not name or not text:
        return False
    pattern = r"(?<!\w)" + re.escape(name) + r"(?!\w)"
    return re.search(pattern, text, re.IGNORECASE) is not None


def vendor_product(cve: dict):
    """(vendor, product) chosen from the CVE's cpeMatch entries.

    Order of preference:
    a. handled in service.py for KEV entries (vendorProject/product);
    b. among matches with vulnerable != false, the first whose product
       (lowercased, "_" as space) occurs as whole words in the English
       description; if none, the first whose vendor does;
    c. else the first vulnerable match collected;
    d. else the first criteria of any kind.
    """
    description = english_description(cve) or ""
    vulnerable_matches = []
    first_any = None
    for criteria, vulnerable in iter_cpe_matches(cve):
        fields = split_cpe(criteria)
        if len(fields) < 5:
            continue
        entry = (_named_field(fields[3]), _named_field(fields[4]))
        if first_any is None:
            first_any = entry
        if vulnerable:
            vulnerable_matches.append(entry)

    for vendor, product in vulnerable_matches:
        if product and _occurs_as_words(_normalize_name(product), description):
            return vendor, product
    for vendor, product in vulnerable_matches:
        if vendor and _occurs_as_words(_normalize_name(vendor), description):
            return vendor, product
    if vulnerable_matches:
        return vulnerable_matches[0]
    return first_any if first_any is not None else (None, None)


def english_description(cve: dict):
    """The English description, truncated to DESCRIPTION_MAX_CHARS."""
    descriptions = cve.get("descriptions")
    if isinstance(descriptions, list):
        for entry in descriptions:
            if (
                isinstance(entry, dict)
                and entry.get("lang") == "en"
                and isinstance(entry.get("value"), str)
            ):
                return entry["value"][:DESCRIPTION_MAX_CHARS]
    return None


def cve_row(cve: dict, feed_year: int):
    """Turn one NVD 2.0 CVE object into a cves-table row dict, or None."""
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not cve_id:
        return None
    vendor, product = vendor_product(cve)
    return {
        "id": cve_id,
        "feed_year": feed_year,
        "status": map_vuln_status(cve.get("vulnStatus")),
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "vendor": vendor,
        "product": product,
        "description": english_description(cve),
        "metrics": json.dumps(reduce_metrics(cve.get("metrics")), separators=(",", ":")),
        "kev_added": None,
    }


def iter_nvd_rows(gz_path, feed_year: int):
    """Stream a feed gz and yield cve_row dicts (never loads the whole feed)."""
    with gzip.open(gz_path, "rb") as handle:
        for cve in ijson.items(handle, "vulnerabilities.item.cve", use_float=True):
            row = cve_row(cve, feed_year)
            if row is not None:
                yield row


def iter_epss(path):
    """Parse an EPSS csv.gz. Returns (score_date, rows, skipped).

    rows is a list of (id, score, percentile) tuples. The first line is a '#'
    comment carrying the score date. Rows whose scores are not finite or not
    in 0..1 are skipped and counted in skipped.
    """
    score_date = None
    rows = []
    skipped = 0
    with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
        for record in csv.reader(handle):
            if not record:
                continue
            first = record[0]
            if first.startswith("#"):
                if score_date is None:
                    # the comment may carry the date in any field, e.g.
                    # "#model_version:v2026.06.15,score_date:2026-12-21T12:00:20Z"
                    match = re.search(r"\d{4}-\d{2}-\d{2}", ",".join(record))
                    if match:
                        score_date = match.group(0)
                continue
            if first.strip().lower() == "cve":
                continue  # header row, if present
            if len(record) < 3:
                continue
            try:
                score = float(record[1])
                percentile = float(record[2])
            except ValueError:
                continue
            if not (
                math.isfinite(score)
                and math.isfinite(percentile)
                and 0.0 <= score <= 1.0
                and 0.0 <= percentile <= 1.0
            ):
                skipped += 1
                continue
            rows.append((first.strip(), score, percentile))
    return score_date, rows, skipped


def parse_kev(path):
    """Parse the KEV json. Returns (catalog_version, rows)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    version = data.get("catalogVersion")
    rows = []
    for entry in data.get("vulnerabilities") or []:
        if not isinstance(entry, dict):
            continue
        cve_id = entry.get("cveID")
        if not isinstance(cve_id, str) or not cve_id:
            continue
        rows.append(
            {
                "id": cve_id,
                "added": entry.get("dateAdded"),
                "due": entry.get("dueDate"),
                "ransomware": (
                    1
                    if str(entry.get("knownRansomwareCampaignUse", "")).lower()
                    == "known"
                    else 0
                ),
                "name": entry.get("vulnerabilityName"),
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
            }
        )
    return version, rows
