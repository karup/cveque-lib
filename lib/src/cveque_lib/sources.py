"""Download and parsing of the bulk data sources (NVD feeds, EPSS, KEV).

Downloads are https-only at every step of any redirect, streamed
to a temp file with a size cap, then renamed into the cache directory.
Parsing streams the (possibly huge) NVD feeds with ijson; nothing here
ever json.loads a whole NVD feed.
"""

import csv
import gzip
import hashlib
import json
import math
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

import ijson
import requests

from . import reported

DOWNLOAD_TIMEOUT = 60  # seconds
DOWNLOAD_RETRIES = 3
MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024  # 500 MB cap on downloaded bytes
DESCRIPTION_MAX_CHARS = 1000

NVD_FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# The CVE id form of the contract (^CVE-\d{4}-\d{4,19}$, ASCII): a record
# whose id does not match it is skipped at import, so no later step ever
# meets an odd id.
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.ASCII)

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


class _CheckFailed(Exception):
    """The download failed its check: final, never retried,
    never kept over by keep_on_error."""


class _RedirectRefused(Exception):
    """A download was redirected to an address without https, or the
    session left a redirect for us: final, never retried,
    never kept over by keep_on_error, and the content is never read."""


# The status codes a redirect can carry; 304 is not one of them (it is
# the "not modified" of the ETag option, handled on its own).
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _https_only_chain(response, url):
    """True when every step of a download's redirect chain and the final
    address are https. The session follows the redirects, so
    every step it followed is in ``response.history`` and the final one
    in ``response.url``; a session that did not follow leaves the 3xx
    here and is refused too, its body must never be saved. A response
    that carries no url (a test's fake) is judged on the url we asked
    for, which the caller has checked."""
    if response.status_code in _REDIRECT_CODES:
        return False
    final = getattr(response, "url", None)
    if final is None:
        final = url
    if not str(final).startswith("https://"):
        return False
    for step in getattr(response, "history", None) or []:
        step_url = getattr(step, "url", None)
        if not isinstance(step_url, str) or not step_url.startswith("https://"):
            return False
    return True


def map_vuln_status(vuln_status):
    """Map an NVD vulnStatus string to the snapshot status."""
    if isinstance(vuln_status, str):
        return _VULN_STATUS_MAP.get(vuln_status.strip().lower(), "ok")
    return "ok"


def _cache_name(url: str) -> str:
    name = url.rsplit("/", 1)[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download"


def download(url: str, cache_dir, *, session=None,
             name: str | None = None, max_bytes: int | None = None,
             etag: bool = False, keep_on_error: bool = False,
             check=None) -> Path:
    """Download url into cache_dir, returning the cached file path.

    Streams to a temp file (capped at MAX_DOWNLOAD_BYTES, or ``max_bytes``),
    then renames it into place. Retries up to DOWNLOAD_RETRIES times.

    A download that is redirected to an address without https is refused
    before its content is read, and so is a redirect the session did not
    follow; every step of the chain is checked, and the plugins
    that download through this function are covered by it.

    General options a plugin may need (``PluginContext.download`` passes
    them through):

    - ``name``: the cache filename; URL basenames can collide.
    - ``max_bytes``: the size cap for this download.
    - ``etag``: keep the server's ETag in a sidecar file and send it as
      If-None-Match next time; a 304 keeps the cached file.
    - ``keep_on_error``: when the download fails, return the last good
      file instead of raising (there must be one).
    - ``check``: a callable run on the temp file before it replaces the
      good one and before the ETag is stored. A failed check
      keeps the old file and the old ETag and raises a SourceError; it
      is never retried and ``keep_on_error`` does not keep over it, so
      the caller's status can say the update failed.
    """
    if not url.startswith("https://"):
        raise SourceError(f"refusing non-https URL: {url!r}")
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    if name is None:
        dest = cache_dir / _cache_name(url)
    else:
        dest = cache_dir / re.sub(r"[^A-Za-z0-9._-]", "_", str(name))
    sidecar = cache_dir / (dest.name + ".etag")
    limit = MAX_DOWNLOAD_BYTES if max_bytes is None else max_bytes

    http = session if session is not None else requests
    last_error = None
    for _attempt in range(DOWNLOAD_RETRIES):
        tmp_path = None
        try:
            headers = {}
            if etag and sidecar.exists() and dest.exists():
                headers["If-None-Match"] = sidecar.read_text(encoding="utf-8")
            response = http.get(url, stream=True, timeout=DOWNLOAD_TIMEOUT,
                                headers=headers)
            try:
                if not _https_only_chain(response, url):
                    # refused before any content is read
                    raise _RedirectRefused()
                if response.status_code == 404:
                    raise NotFoundError(f"404 not found: {url}")
                if response.status_code == 304 and dest.exists():
                    return dest  # unchanged since the ETag was stored
                response.raise_for_status()
                fd, tmp_path = tempfile.mkstemp(dir=str(cache_dir), suffix=".part")
                os.close(fd)
                total = 0
                with open(tmp_path, "wb") as out:
                    for chunk in response.iter_content(chunk_size=1024 * 1024):
                        total += len(chunk)
                        if total > limit:
                            raise SourceError(
                                f"download exceeds {limit} bytes: {url}"
                            )
                        out.write(chunk)
                server_etag = response.headers.get("ETag") if etag else None
            finally:
                response.close()
            if check is not None:
                try:
                    check(tmp_path)
                except Exception as exc:  # noqa: BLE001 - any failure is
                    # a failed check: the old file and the old ETag stay
                    raise _CheckFailed() from exc
            os.replace(tmp_path, dest)
            if etag:
                if server_etag:
                    sidecar.write_text(server_etag, encoding="utf-8")
                elif sidecar.exists():
                    sidecar.unlink()  # no ETag any more: never send a stale one
            return dest
        except BaseException as exc:  # noqa: BLE001 - clean up on any path
            # the temp file goes on every path, an interruption included
            if tmp_path is not None:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            if not isinstance(exc, Exception):
                raise  # KeyboardInterrupt and friends: clean, then pass on
            if isinstance(exc, _RedirectRefused):
                # a redirect off https is final: never retried, never
                # kept over
                raise SourceError(
                    f"download refused: a redirect did not stay on "
                    f"https: {url}"
                ) from exc
            if isinstance(exc, _CheckFailed):
                # a failed check is final: never retried, never kept over
                raise SourceError(
                    f"download failed its check: {url}"
                ) from exc.__cause__
            if isinstance(exc, NotFoundError):
                if keep_on_error and dest.exists():
                    return dest  # the last good file stays
                raise
            last_error = exc
    if keep_on_error and dest.exists():
        return dest  # the last good file stays
    raise SourceError(
        f"download failed after {DOWNLOAD_RETRIES} attempts: {url}: {last_error}"
    ) from last_error


def fetch_nvd_meta_sha256(year: int, cache_dir, *, session=None):
    """Fetch a feed's .meta file and return its sha256 (uncompressed json hash).

    The .meta file is small and always re-downloaded so changes are noticed.
    Returns None when the file has no sha256 line.
    """
    path = download(
        NVD_META_URL.format(year=year), cache_dir, session=session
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
    downloaded once more; that download is checked against the .meta hash
    during the download, so a damaged or wrong download never
    replaces the cached file. Without a .meta hash the cached file is
    used as is.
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

    def check_feed_hash(path):
        actual = uncompressed_sha256(path)
        if actual != meta_sha:
            raise SourceError(
                f"nvdcve-2.0-{year}: downloaded feed hash {actual} does not match .meta {meta_sha}"
            )

    gz_path = download(
        NVD_FEED_URL.format(year=year), cache_dir, session=session,
        check=check_feed_hash if meta_sha is not None else None,
    )
    if meta_sha is not None:
        sidecar.write_text(meta_sha, encoding="utf-8")
    return gz_path


def valid_cvss_score(value) -> bool:
    """True when a CVSS base score is usable: a finite number (not a
    bool) from 0 to 10. A NaN or an infinite score, a score outside the
    range and anything else is not."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        if not math.isfinite(value):
            return False
    except (OverflowError, ValueError):
        return False
    return 0.0 <= value <= 10.0


def _valid_date(value) -> bool:
    """True when a date field holds a real date: text that parses as an
    ISO date or datetime (the NVD dates carry a time and sometimes a
    "Z"). Anything else, a number included, is not."""
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.strip())
    except ValueError:
        return False
    return True


def reduce_metrics(metrics, nulled=None) -> dict:
    """Keep only the keys select_cvss needs from an NVD metrics object.

    A base score that is not usable (see valid_cvss_score) leaves the
    entry without it, so the CVE keeps the rest of its record and the
    score is null; when ``nulled`` (a one-element list) is given, every
    dropped score is counted in it.
    """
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
                if "baseScore" in item["cvssData"] and not valid_cvss_score(
                    item["cvssData"]["baseScore"]
                ):
                    del item["cvssData"]["baseScore"]
                    if nulled is not None:
                        nulled[0] += 1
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


# --------------------------------------------------------------------------
# Product matches: which vendor:product a vulnerable CPE names, and which
# versions of it. One pass over a feed fills the cves and the affects tables
# together, so no feed is ever read twice.
# --------------------------------------------------------------------------

# Positions in the CPE 2.3 name, counted after "cpe" and "2.3".
_CPE_PART = 2
_CPE_VENDOR = 3
_CPE_PRODUCT = 4
_CPE_VERSION = 5
_CPE_UPDATE = 6
# A CPE this short cannot name a version or an update: it is unreadable here.
_CPE_MIN_FIELDS = 7

# The parts that are software: applications and operating systems. Hardware
# (h) is no product someone runs, so it never becomes a row.
_CPE_SOFTWARE_PARTS = ("a", "o")

# The version field that means every version, and the one that means none.
_CPE_ANY = ("", "*")
# An update field of "*", "-" or "" names no update.
_CPE_NO_UPDATE = ("", "*", "-")

# A CVE id below this year is an old record: a cpeMatch with "*" as its
# version and no range there mostly means that nobody wrote down which
# versions are affected ("Exim before 4"), so its row becomes "-" (the text
# versions.py reads as "no version information"), a "check by hand", never
# an "affected". Later records mostly mean it ("all versions, no repair")
# and stay "every version". The year is our choice, not a rule of NVD: from
# about then on half of the CVEs carry a range.
_OLD_RECORD_YEAR = 2018

# The version text of a row that names no version: the one versions.py
# knows as `_NO_VERSION`, so judge answers maybe ("check by hand").
_NO_VERSION = "-"

# A version of the form N.0 (one whole number, a dot, zero, nothing else)
# on a release-line product is the release line itself, not one minor
# release: NVD writes "redhat:enterprise_linux:7.0" to mean RHEL 7,
# whatever the minor release, and "debian:debian_linux:12.0" to mean
# Debian 12. Reading "7.0" as the one release 7.0 tells a person on 7.9
# "not affected" for CVEs that may be theirs. So such a row's version
# becomes N, which judge already answers maybe ("check by hand") for a
# version above the line and affected for the line itself. Every other
# product keeps its N.0 (oracle:solaris, microsoft:*, vmware:esxi: there
# N.0 is a real release), and so do the long-support kinds below, whose
# N.0 is a real minor release they name on purpose.
_N_ZERO_RE = re.compile(r"^(\d+)\.0$")

# The product kinds that name a minor release on purpose: a "N.0" version
# on them is a real minor release, not a release line, so it stays.
_LONG_SUPPORT_MARKERS = ("_eus", "_aus", "_tus", "_els", "_e4s")


class FeedItem(NamedTuple):
    """One CVE of a feed: its cves row, its product rows, unreadable CPEs
    and the number of its values that became null (a wrong score or
    date)."""

    row: dict
    products: list
    broken: int
    nulled: int


def _configurations(cve: dict):
    """The configuration objects of one CVE as a list; [] when there are none."""
    configurations = cve.get("configurations")
    if isinstance(configurations, dict):
        configurations = [configurations]
    if not isinstance(configurations, list):
        return []
    return [item for item in configurations if isinstance(item, dict)]


def _node_matches(node: dict):
    """The cpeMatch dicts of one node, in document order."""
    matches = node.get("cpeMatch")
    if not isinstance(matches, list):
        return []
    return [item for item in matches if isinstance(item, dict)]


def _node_children(node: dict):
    """The child nodes of one node."""
    children = node.get("nodes")
    if not isinstance(children, list):
        return []
    return [item for item in children if isinstance(item, dict)]


def _criteria_part(criteria):
    """The part letter of a CPE name, or None when it cannot be read."""
    if not isinstance(criteria, str):
        return None
    fields = split_cpe(criteria)
    if len(fields) <= _CPE_PART:
        return None
    return fields[_CPE_PART]


def _holds_not_vulnerable_software(node) -> bool:
    """True when this node or a child names software that is not vulnerable.

    Such an entry is a condition: the CVE applies only together with that
    software. Hardware next to firmware is no condition, so only the parts
    a and o count here.
    """
    for match in _node_matches(node):
        if match.get("vulnerable") is False:
            if _criteria_part(match.get("criteria")) in _CPE_SOFTWARE_PARTS:
                return True
    return any(
        _holds_not_vulnerable_software(child) for child in _node_children(node)
    )


def _has_negate(node) -> bool:
    """True when any cpeMatch of this node or below says negate."""
    for match in _node_matches(node):
        if match.get("negate") is True:
            return True
    return any(_has_negate(child) for child in _node_children(node))


def _version_field(value) -> str:
    """A CPE version field: "*" and "" name no version, "-" stays as it is."""
    text = value.strip() if isinstance(value, str) else ""
    return "" if text in _CPE_ANY else text


def _update_field(value) -> str:
    """A CPE update field: "*", "-" and "" name no update."""
    text = value.strip() if isinstance(value, str) else ""
    return "" if text in _CPE_NO_UPDATE else text


def _range_limit(match: dict, incl_key: str, excl_key: str):
    """One range limit as (text, inclusive); ("", 0) when there is none."""
    for key, inclusive in ((incl_key, 1), (excl_key, 0)):
        value = match.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip(), inclusive
    return "", 0


def _match_fields(match: dict):
    """The CPE fields of a vulnerable match, or None when unreadable.

    A match without a vendor or a product names no product, so it cannot
    become a row either; both are counted as unreadable by the caller. The
    vendor and the product stay apart: either may hold a colon.
    """
    criteria = match.get("criteria")
    if not isinstance(criteria, str):
        return None
    fields = split_cpe(criteria)
    if len(fields) < _CPE_MIN_FIELDS:
        return None
    vendor = _named_field(fields[_CPE_VENDOR])
    product = _named_field(fields[_CPE_PRODUCT])
    if not vendor or not product:
        return None
    return (
        fields[_CPE_PART],
        vendor,
        product,
        _version_field(fields[_CPE_VERSION]),
        _update_field(fields[_CPE_UPDATE]),
    )


def _record_year(cve_id):
    """The year of a CVE id, or None when the id is no CVE id of the
    contract (CVE_ID_RE) and its year cannot be read. A record whose year
    cannot be read is treated as new: its rows stay as they are."""
    if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id):
        return None
    return int(cve_id[4:8])


def _release_line_product(vendor, product):
    """True for the products whose "N.0" version names a whole release
    line: redhat:enterprise_linux (and its enterprise_linux_* kinds) and
    debian:debian_linux. The long-support kinds (_eus, _aus, _tus, _els,
    _e4s anywhere in the name) name a minor release on purpose, so they
    are no release line and their "N.0" stays."""
    if vendor == "redhat":
        is_kind = (
            product == "enterprise_linux"
            or product.startswith("enterprise_linux_")
        )
    elif vendor == "debian":
        is_kind = product == "debian_linux"
    else:
        return False
    if not is_kind:
        return False
    return not any(marker in product for marker in _LONG_SUPPORT_MARKERS)


def _collect_node(node, platform, rows, broken, old_record):
    """Append one row per vulnerable software match of this node and below.

    `old_record` is True when the CVE id names a year below
    `_OLD_RECORD_YEAR`: there a match with "*" as its version, no range
    limit and no update names no versions (nobody wrote them down), so
    its row becomes "-" instead of "every version" (task 109).

    A match of a release-line product (redhat:enterprise_linux and its
    kinds, debian:debian_linux) with the exact version "N.0", no update
    and no range becomes version "N": "7.0" there is the release line 7,
    not the one release 7.0 (task 121)."""
    if str(node.get("operator") or "").upper() == "AND":
        # everything under an AND group that also names software which is
        # not vulnerable applies only together with it
        if _holds_not_vulnerable_software(node):
            platform = True
    for match in _node_matches(node):
        if match.get("vulnerable") is False:
            continue  # only entries that are vulnerable become rows
        fields = _match_fields(match)
        if fields is None:
            broken[0] += 1
            continue
        part, vendor, product, version, update = fields
        if part not in _CPE_SOFTWARE_PARTS:
            continue  # hardware is no product
        start, start_incl = _range_limit(
            match, "versionStartIncluding", "versionStartExcluding"
        )
        end, end_incl = _range_limit(
            match, "versionEndIncluding", "versionEndExcluding"
        )
        if (
            old_record
            and version == ""
            and not update
            and not start
            and not end
        ):
            # an old record that names no versions is "check by hand",
            # not "affected" (task 109)
            version = _NO_VERSION
        elif (
            not update
            and not start
            and not end
            and _release_line_product(vendor, product)
        ):
            # "7.0" on a release line is the line itself, not one minor
            # release, so the row reads "7" (task 121)
            zero = _N_ZERO_RE.match(version)
            if zero:
                version = zero.group(1)
        rows.append(
            {
                "vendor": vendor,
                "product": product,
                "version": version,
                "version_update": update,
                "start": start,
                "start_incl": start_incl,
                "end": end,
                "end_incl": end_incl,
                "platform": 1 if platform else 0,
            }
        )
    for child in _node_children(node):
        _collect_node(child, platform, rows, broken, old_record)


def _any_cpe_match(configurations) -> bool:
    """True when any configuration node, or a node below it, holds a
    cpeMatch list with an entry in it. Such a CVE has NVD's CPE data, and
    the reporter's `affected` field is then never read: NVD's
    data always wins, the two are never mixed in one CVE)."""
    for configuration in configurations:
        stack = [configuration]
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            matches = node.get("cpeMatch")
            if isinstance(matches, list) and matches:
                return True
            stack.extend(_node_children(node))
    return False


def affects_rows(cve: dict):
    """(product rows, unreadable CPEs) for one NVD 2.0 CVE object.

    One row per vulnerable match of part a or o. A row is a dict with the
    columns of the affects table, minus the product number and the CVE id,
    which the store adds. `negate: true` anywhere in the CVE makes every
    row of it a platform condition, as the task asks.

    A match of an old record (a CVE id below `_OLD_RECORD_YEAR`) with "*"
    as its version, no range limit and no update names no versions, so
    its row becomes "-" ("check by hand"), not "every version"; a match
    with a range, an exact version or of a record from 2018 on stays as
    it is, and the reporter's rows are never touched by it.

    A match of a release-line product (redhat:enterprise_linux and its
    kinds, debian:debian_linux) with the exact version "N.0", no update
    and no range becomes version "N": "7.0" there is the release line 7,
    not the one release 7.0, so a person on 7.9 is a maybe, not a wrong
    "not affected". The long-support kinds and every other product keep
    their "N.0".

    A CVE whose configurations hold no cpeMatch at all takes its rows from
    the reporter's `affected` field instead (the `reported`
    module); a rejected CVE gets none of those."""
    configurations = _configurations(cve)
    platform = any(_has_negate(item) for item in configurations)
    year = _record_year(cve.get("id"))
    old_record = year is not None and year < _OLD_RECORD_YEAR
    rows = []
    broken = [0]
    for configuration in configurations:
        _collect_node(configuration, platform, rows, broken, old_record)
    if (
        not _any_cpe_match(configurations)
        and map_vuln_status(cve.get("vulnStatus")) != "rejected"
    ):
        rows.extend(reported.reported_rows(cve))
    return rows, broken[0]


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

    A CVE whose configurations hold no cpeMatch at all has no CPE name:
    the first product of the reporter's `affected` rows is given instead
    and a rejected CVE, which gets no rows, none of those;
    else null as before."""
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
    if first_any is not None:
        return first_any
    configurations = _configurations(cve)
    if (
        not _any_cpe_match(configurations)
        and map_vuln_status(cve.get("vulnStatus")) != "rejected"
    ):
        rows = reported.reported_rows(cve)
        if rows:
            return rows[0]["vendor"], rows[0]["product"]
    return None, None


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
    """Turn one NVD 2.0 CVE object into a cves-table row dict, or None
    when its id is missing or not a CVE id (such a record is skipped).

    A wrong score or date becomes null and the CVE stays; the number of
    them is counted by the caller through ``_cve_row``.
    """
    return _cve_row(cve, feed_year)[0]


def _cve_row(cve: dict, feed_year: int):
    """(row or None, the number of values of this record that became
    null): a score outside 0 to 10 or not finite, a date that is not a
    date. None when the id is missing or does not match CVE_ID_RE."""
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id):
        return None, 0
    nulled = [0]
    published = cve.get("published")
    if published is not None and not _valid_date(published):
        published = None
        nulled[0] += 1
    modified = cve.get("lastModified")
    if modified is not None and not _valid_date(modified):
        modified = None
        nulled[0] += 1
    vendor, product = vendor_product(cve)
    row = {
        "id": cve_id,
        "feed_year": feed_year,
        "status": map_vuln_status(cve.get("vulnStatus")),
        "published": published,
        "modified": modified,
        "vendor": vendor,
        "product": product,
        "description": english_description(cve),
        "metrics": json.dumps(
            reduce_metrics(cve.get("metrics"), nulled),
            separators=(",", ":"),
        ),
        "kev_added": None,
    }
    return row, nulled[0]


def _cisa_row(cve):
    """The CISA fields of one NVD record as a KEV-shaped row, or None when
    the record names no exploitation date (``cisaExploitAdd``). The original
    CVE_Prioritizer calls such a CVE attacked; the refresh uses this to add
    to the KEV table the CVEs CISA's own file does not list. `added`, `due`
    and `name` come from NVD's fields and there is no word on ransomware."""
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id):
        return None
    added = cve.get("cisaExploitAdd")
    if not _valid_date(added):
        return None
    due = cve.get("cisaActionDue")
    if not _valid_date(due):
        due = None
    name = cve.get("cisaVulnerabilityName")
    return {
        "id": cve_id,
        "added": added,
        "due": due,
        "ransomware": 0,
        "name": name if isinstance(name, str) and name else None,
        "vendor_project": None,
        "product": None,
    }


def _iter_cve_objects(gz_path):
    """Stream the CVE objects of a feed gz, one at a time."""
    with gzip.open(gz_path, "rb") as handle:
        yield from ijson.items(handle, "vulnerabilities.item.cve", use_float=True)


def iter_nvd_rows(gz_path, feed_year: int):
    """Stream a feed gz and yield cve_row dicts (never loads the whole feed)."""
    for cve in _iter_cve_objects(gz_path):
        row = cve_row(cve, feed_year)
        if row is not None:
            yield row


def iter_nvd_products(gz_path, feed_year: int, skipped=None, cisa_out=None):
    """Stream a feed gz and yield one FeedItem per CVE.

    The items carry the cves row, the product rows of that CVE, the
    number of CPEs that could not be read and the number of values that
    became null, so one pass over the file fills both tables and no feed
    is read twice. ``skipped`` is an optional one-element list that
    receives the number of records skipped for a wrong id. ``cisa_out`` is
    an optional list that receives the KEV-shaped row of every CVE whose
    record carries CISA's exploitation date, in the same single pass."""
    for cve in _iter_cve_objects(gz_path):
        row, nulled = _cve_row(cve, feed_year)
        if row is None:
            if skipped is not None:
                skipped[0] += 1
            continue
        if cisa_out is not None:
            cisa = _cisa_row(cve)
            if cisa is not None:
                cisa_out.append(cisa)
        products, broken = affects_rows(cve)
        yield FeedItem(row, products, broken, nulled)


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


def check_kev(path):
    """The download check for the KEV file: the list can be read
    and names at least one CVE. An error page served with 200, a cut
    transfer or another json fails, before the file replaces the good one."""
    try:
        _version, rows = parse_kev(path)
    except (ValueError, OSError, AttributeError, TypeError, KeyError) as exc:
        raise SourceError("the KEV file cannot be read") from exc
    if not rows:
        raise SourceError("the KEV file names no CVE")


def check_epss(path):
    """The download check for the EPSS file: the scores can be
    read to the end and there is at least one."""
    try:
        _date, rows, _skipped = iter_epss(path)
    except (OSError, EOFError, ValueError) as exc:
        raise SourceError("the EPSS file cannot be read") from exc
    if not rows:
        raise SourceError("the EPSS file holds no score")


def parse_kev(path):
    """Parse the KEV json. Returns (catalog_version, rows)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    version = data.get("catalogVersion")
    rows = []
    for entry in data.get("vulnerabilities") or []:
        if not isinstance(entry, dict):
            continue
        cve_id = entry.get("cveID")
        if not isinstance(cve_id, str) or not CVE_ID_RE.fullmatch(cve_id):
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
                "description": entry.get("shortDescription"),
            }
        )
    return version, rows
