"""The export: the snapshot and the environment as plain files (task 27).

A web page must be able to rank a list and look up products without asking
a server, so the library writes everything it needs as static files:

    out/index.json           the map of the set: format, dates, counts, the
                             fixed defaults, and every file with its size
                             and sha256
    out/scores.<hash>.bin    every CVE, one row each, by columns
    out/weakness.<hash>.bin  the CWE number per CVE, in the same order
    out/names.<hash>.txt     the different vendor/product pairs, one per
                             line, sorted
    out/names.<hash>.bin     the pair of every CVE, by its line number in
                             names.txt, in the same order
    out/kev.<hash>.json      CISA's list: one entry per KEV CVE
    out/products.<hash>.txt  product id and number of CVEs, one per line
    out/p/<00 to ff>.<hash>.json  version ranges by product, in buckets of
                             the first two hex characters of the product's
                             sha1
    out/c/<part>.<hash>.json details of about 1,000 CVEs each
    out/overview-<period>.<hash>.json, out/environment.<hash>.json,
    out/sources.<hash>.json the answers of those operations, unchanged
    out/cases.json           test cases for other implementations

The binary layout, every JSON shape and the rules a page must follow are
described in ``docs/data-files.md``, which is complete on its own.

Rules kept here:

- Every file starts with a format number (the binary ones) and is written
  little endian, without compression of our own; the web server compresses.
- File names carry a hash of the content (the first 16 hex characters of
  the sha256); ``index.json`` does not, and lists every other file.
- The export is written to a temporary folder beside the target and then
  swapped; an old set is kept for one day, so open pages go on working.
- The files always hold the default thresholds and version, whatever the
  operator's THREAT_* settings are; the page works out others itself.
- Before a set goes out, 2,000 random rows are read back from the written
  files and must give the same fields as the library scores for those
  ids; the export stops with an error when they do not (task 44).
- Only public data: no path, no setting, no name of the machine, and never
  anything a user asked. The records and the values come from the snapshot
  by kind and by metric id; nothing here names a plugin.
"""

import array
import gzip
import hashlib
import json
import os
import random
import re
import shutil
import stat
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import environment as environment_module
from . import export_cases
from . import facts as facts_module
from . import overview as overview_module
from . import service, sources, store
from .config import (
    DEFAULT_CVSS_THRESHOLD,
    DEFAULT_CVSS_VERSION,
    DEFAULT_EPSS_THRESHOLD,
    DEFAULT_MAX_CVES,
)
from .errors import LibraryError
from .rules import is_attacked, prioritize
from .service import NVD_NOTICE, selected_cvss

FORMAT = 2          # the format number every binary file starts with
HASH_CHARS = 16     # the hash in a file name: first 16 hex of the sha256
CVE_CHUNK = 1000    # CVEs per c/ part file
READ_CHUNK = 5000   # CVEs per batch of lookups
OLD_SET_SECONDS = 24 * 3600  # an old set is kept for one day
SIDE_CAR_MIN_BYTES = 1024    # a file over 1 KB gets a .gz beside it
GZIP_LEVEL = 6               # the .gz sidecars are level 6
INDEX_RETRY_ATTEMPTS = 10    # the index.json replace, while readers hold it
INDEX_RETRY_DELAY = 0.5
READBACK_ROWS = 2000  # rows the read-back check samples from the files
READBACK_SEED = 44    # the fixed seed of that sample

# The priority codes of scores.bin; "Unscored" is not one of the five.
PRIORITY_CODES = {"P1+": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
UNSCORED_CODE = 255

# The flag bits of scores.bin, two bytes per CVE. The status of a row:
# "rejected" (bit 64), else "awaiting analysis" (bit 256), else "ok".
FLAG_KEV = 1 << 0
FLAG_AUTOMATABLE = 1 << 1
FLAG_IMPACT_TOTAL = 1 << 2
FLAG_NETWORK = 1 << 3
FLAG_EST_AUTOMATABLE = 1 << 4
FLAG_EST_IMPACT = 1 << 5
FLAG_REJECTED = 1 << 6
FLAG_NO_SCORE = 1 << 7
FLAG_AWAITING = 1 << 8
FLAG_EXPLOIT = 1 << 9  # task 68: the exploit fact is true (512)

EPSS100000_MISSING = 0xFFFFFFFF  # epss100000: no EPSS score
PERCENTILE_MISSING = 0xFFFF      # percentile10000: no percentile
NAME_MISSING = 0xFFFFFFFF        # names.bin: neither vendor nor product

# The export writes only into a folder that is its own (task 59): a new
# one, an empty one, or one that holds nothing but its own set. Any other
# folder is refused before anything is written or renamed.
OTHER_FILES_MESSAGE = "This folder holds other files. Name an empty or a new one."
EXPORT_TMP_MARK = ".cveque-tmp"  # the mark of a .tmp-* folder we made

# The names the export writes. A file with a content hash or a temporary is
# ours by its name alone: a run that was stopped, or a file that was open
# when it should have gone, leaves files no index names, and they must not
# lock the folder. The plain names count only beside an index or a hash.
_STEM = (
    r"(?:scores|weakness|names|kev|products|environment|sources|cases"
    r"|overview-[a-z]+|c/\d{3,}|p/[0-9a-f]{2})"
)
_OURS_BY_NAME_RE = re.compile(
    rf"^(?:{_STEM}\.[0-9a-f]{{{HASH_CHARS}}}\.(?:bin|json|txt)"
    rf"|(?:{_STEM}|index\.json|index\.prev)\.part)(?:\.gz)?$"
)
_OURS_PLAIN_RE = re.compile(
    r"^(?:index\.json|index\.prev\.json|cases\.json)(?:\.gz)?$"
)

_CVE_ID_RE = re.compile(r"^CVE-(\d{4})-(\d{4,19})$")
_CWE_NUMBER_RE = re.compile(r"\d+")
_INT32_MAX = 2**31 - 1

# The version codes of scores.bin: 0 no CVSS, then the version times 10
# with the minor, so 3.0 and 3.1 stay apart.
_VERSION_CODES = {"2.0": 2, "3.0": 30, "3.1": 31, "4.0": 40}

# The names of the codes, for the read-back check that reads the files
# the way a page does (docs/data-files.md, "A Result from the files").
_PRIORITY_NAMES = {code: name for name, code in PRIORITY_CODES.items()}
_PRIORITY_NAMES[UNSCORED_CODE] = "Unscored"
_VERSION_NAMES = {2: "2.0", 30: "3.0", 31: "3.1", 40: "4.0"}


def _severity_of(version_code, score):
    """The severity band of one CVSS score, as docs/data-files.md pins it
    for a Result built from the files: version 3 and 4: 0 NONE, below 4
    LOW, below 7 MEDIUM, below 9 HIGH, else CRITICAL; version 2: below 4
    LOW, below 7 MEDIUM, else HIGH. On the real snapshot (451,456 CVEs,
    2026) this band is the stored severity of every CVE to the letter."""
    if version_code == 2:
        if score < 4:
            return "LOW"
        if score < 7:
            return "MEDIUM"
        return "HIGH"
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def _safe_name(part):
    """One half of a names.txt line: UTF-8 safe, tabs and line ends inside
    a name become a space; None (an unknown side) is the empty text."""
    if part is None:
        return ""
    text = service.utf8_safe(part)
    for bad in ("\t", "\r", "\n"):
        text = text.replace(bad, " ")
    return text


class ExportError(Exception):
    """The export cannot go on; the message is safe to show and names
    nothing the snapshot holds."""


def _is_link(path):
    """True for a symbolic link and for a Windows junction."""
    if path.is_symlink():
        return True
    try:
        tag = getattr(path.lstat(), "st_reparse_tag", 0)
    except OSError:
        return False
    return tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def _is_our_index(folder):
    """True when `folder` holds an index.json of our format: a JSON object
    with a format number and a files map, any format we ever wrote (task
    59). It is what tells our own folders from ones that hold other
    files; nothing here writes through it."""
    try:
        raw = (Path(folder) / "index.json").read_bytes()
    except OSError:
        return False
    try:
        index = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return (
        isinstance(index, dict)
        and "format" in index
        and isinstance(index.get("files"), dict)
    )


def _names_of(folder, name):
    """The file names one index.json of `folder` lists; empty when the
    file is missing or unreadable."""
    try:
        raw = (Path(folder) / name).read_bytes()
    except OSError:
        return set()
    return _index_names(raw)


def check_folder(folder):
    """Refuse an export target the library must not write in (task 59),
    before anything is written or renamed. Refused: a file, a drive root,
    the current folder and its parents, the home folder, a link to a
    folder, a folder that is not empty and holds neither an index.json of
    our format nor a file with one of our hashed names, and a folder of
    ours that also holds entries we did not write (up to three of them
    are named in the message). Raises LibraryError with a message that is safe to show."""
    path = Path(folder)
    if _is_link(path):
        raise LibraryError(
            "validation", "the export folder must not be a link"
        )
    resolved = path.resolve()
    if str(resolved) in (resolved.anchor, resolved.anchor + os.sep):
        raise LibraryError(
            "validation", "the export folder cannot be a drive root"
        )
    if resolved == Path.home().resolve():
        raise LibraryError(
            "validation", "the export folder cannot be the home folder"
        )
    cwd = Path.cwd().resolve()
    if resolved == cwd or resolved in cwd.parents:
        raise LibraryError(
            "validation",
            "the export folder cannot be the current folder or a parent "
            "of it",
        )
    if not path.exists():
        return  # a new folder: nothing to refuse
    if not path.is_dir():
        raise LibraryError(
            "validation", "the export folder is a file, not a folder"
        )
    try:
        empty = not any(path.iterdir())
    except OSError:
        raise LibraryError("validation", OTHER_FILES_MESSAGE) from None
    if empty:
        return  # an empty folder is ours to fill
    # every entry must be one we wrote: named by today's or before's index,
    # or by its name one of ours (left by a run that was stopped)
    keep = set()
    for name in ("index.json", "index.prev.json"):
        for listed in _names_of(path, name):
            keep.add(listed)
            keep.add(listed + ".gz")
    ours = _is_our_index(path)
    foreign = []
    for candidate in sorted(path.rglob("*"), key=str):
        if not (candidate.is_file() or _is_link(candidate)):
            continue
        rel = candidate.relative_to(path).as_posix()
        if _OURS_BY_NAME_RE.match(rel):
            ours = True
        elif not (
            rel in keep or rel == EXPORT_TMP_MARK or _OURS_PLAIN_RE.match(rel)
        ):
            foreign.append(rel)
    if not ours:
        raise LibraryError("validation", OTHER_FILES_MESSAGE)
    if foreign:
        named = ", ".join(foreign[:3])
        more = f" and {len(foreign) - 3} more" if len(foreign) > 3 else ""
        raise LibraryError(
            "validation",
            f"This folder holds other files: {named}{more}. "
            "Name an empty or a new one.",
        )


def _place(temp, final):
    """Move a temporary into place, or drop it when the name is already
    taken: for a content-hashed name the bytes under it are this content,
    the hash says so. A temporary that cannot be dropped leaves the
    export's sweep to delete."""
    try:
        os.replace(temp, final)
    except OSError:
        if final.exists():
            return  # the name is taken; its bytes are this content
        raise
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------- the files

class _Writer:
    """One output file: written while its bytes are hashed, then renamed
    to its content-hashed name. ``hashed=False`` keeps the plain name
    (index.json, cases.json). The stem may hold a subfolder ("p/00",
    "c/000"); the returned name is relative to the folder.

    A file over SIDE_CAR_MIN_BYTES also gets a gzip sidecar beside it
    (level 6, ``<name>.gz``), so a server can send it pre-compressed;
    the sidecar is not part of the format and is not listed in
    index.json. The rename never fails on a file that is open (a page
    reading the set): when the target name is taken, the bytes under it
    are already this content, for a hashed name the hash says so, and
    the temporary files are dropped.
    """

    def __init__(self, tmp_dir, stem, suffix="", hashed=True):
        self._tmp_dir = Path(tmp_dir)
        self._stem = stem
        self._suffix = suffix
        self._hashed = hashed
        self._tmp = self._tmp_dir / f"{stem}.part"
        self._hasher = hashlib.sha256()
        self._bytes = 0
        self._tmp.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self._tmp, "wb")
        # the sidecar streams from byte 0; a file of 1 KB or less drops
        # it when it closes
        self._gz_tmp = self._tmp_dir / f"{self._stem}.part.gz"
        self._gz_handle = gzip.GzipFile(
            filename="", fileobj=open(self._gz_tmp, "wb"),
            mode="wb", compresslevel=GZIP_LEVEL, mtime=0,
        )

    def write(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._handle.write(data)
        self._gz_handle.write(data)
        self._hasher.update(data)
        self._bytes += len(data)

    def close(self):
        """Finish the file; returns (name, bytes, sha256)."""
        self._handle.close()
        self._gz_handle.close()
        digest = self._hasher.hexdigest()
        if self._hashed:
            name = f"{self._stem}.{digest[:HASH_CHARS]}{self._suffix}"
        else:
            name = f"{self._stem}{self._suffix}"
        final = self._tmp_dir / name
        final.parent.mkdir(parents=True, exist_ok=True)
        _place(self._tmp, final)
        if self._bytes > SIDE_CAR_MIN_BYTES:
            gz_final = Path(str(final) + ".gz")
            gz_final.parent.mkdir(parents=True, exist_ok=True)
            _place(self._gz_tmp, gz_final)
        else:
            try:
                self._gz_tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return name, self._bytes, digest


def _json_dumps(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _write_columnar(writer, row_count, columns, widths):
    """One columnar binary file: format, row count, header size, the
    offset table (offset and length of every column, from the start of
    the file), then the columns one after another. Little endian.
    `widths` are the bytes per value the format pins for each column."""
    header_size = 12 + 8 * len(columns)
    for column, width in zip(columns, widths):
        # the format pins the widths; a platform whose array typecode is
        # another width would write bytes no reader could hold
        if column.itemsize != width:
            raise ExportError("this platform cannot write the export format")
    if sys.byteorder != "little":
        for column in columns:
            column.byteswap()
    data_parts = [column.tobytes() for column in columns]
    table = bytearray()
    offset = header_size
    for data in data_parts:
        table += struct.pack("<II", offset, len(data))
        offset += len(data)
    writer.write(struct.pack("<III", FORMAT, row_count, header_size))
    writer.write(bytes(table))
    writer.write(b"".join(data_parts))


# ---------------------------------------------------------------- scores.bin

def _facts_of(facts):
    """The flag byte of one CVE from its facts (None when rejected)."""
    if not facts:
        return 0
    flags = 0
    if facts.get("kev"):
        flags |= FLAG_KEV
    if facts.get("automatable"):
        flags |= FLAG_AUTOMATABLE
    if facts.get("impact") == "total":
        flags |= FLAG_IMPACT_TOTAL
    if facts.get("network") is True:
        flags |= FLAG_NETWORK
    if facts.get("exploit") is True:
        flags |= FLAG_EXPLOIT
    estimated = facts.get("estimated") or []
    if "automatable" in estimated:
        flags |= FLAG_EST_AUTOMATABLE
    if "impact" in estimated:
        flags |= FLAG_EST_IMPACT
    return flags


def _weakness_number(facts):
    """The CWE number of one CVE from its facts, 0 when it names none."""
    if not facts:
        return 0
    weakness = facts.get("weakness")
    if not isinstance(weakness, str):
        return 0
    match = _CWE_NUMBER_RE.search(weakness)
    if match is None:
        return 0
    number = int(match.group(0))
    return number if number <= 0xFFFFFFFF else 0


def _id_parts(cve_id):
    """The year and the number of one CVE id; ExportError for anything
    that is not a CVE id, too big for the format, or written in a way the
    format cannot give back. The files reconstruct an id from the year
    and the number: the number as it is, unless it is below 10000, where
    the id text pads it to four digits (the contract allows no shorter
    number text). An id that does not follow that rule would come back
    wrong, so the export stops instead."""
    match = _CVE_ID_RE.match(cve_id)
    if match is None:
        raise ExportError("a CVE id does not fit the format of the export")
    year, number = int(match.group(1)), int(match.group(2))
    if year > _INT32_MAX or number > _INT32_MAX:
        raise ExportError("a CVE year or number does not fit the format")
    text = str(number) if number >= 10000 else str(number).zfill(4)
    if f"CVE-{year:04d}-{text}" != cve_id:
        raise ExportError("a CVE id does not fit the format of the export")
    return year, number


def _write_cve_files(conn, tmp_dir, files, plugins, log):
    """One pass over the CVEs, by id: the columns of scores.bin, the CWE
    numbers of weakness.bin, the vendor/product pairs of names, CISA's
    list and the c/ parts. The lookups (EPSS, KEV, values, records, facts)
    come in batches, never one each. The export takes only the public
    sources (task 34): the values and the records of the other sources
    stay out of every file. Returns the row count."""
    public_ids = store.public_source_ids(conn)
    years = array.array("i")
    numbers = array.array("i")
    priorities = array.array("B")
    cvss10 = array.array("H")
    versions_col = array.array("B")
    epss100000 = array.array("I")
    percentiles = array.array("H")
    flags = array.array("H")
    cwes = array.array("I")
    name_refs = array.array("I")  # per row: a pair key or NAME_MISSING
    pair_list = []                # the different pairs, in first-seen order
    pair_keys = {}                # pair -> its place in pair_list
    kev_entries = {}              # cve id -> the kev content of a Result

    last_year = 0
    last_number = 0
    part_entries = []
    part_index = 0
    row_count = 0
    skipped_ids = 0   # rows whose id the format cannot hold
    skipped_scores = 0  # rows whose score the files cannot hold

    def flush_part():
        nonlocal part_entries, part_index
        if not part_entries:
            return
        writer = _Writer(tmp_dir, f"c/{part_index:03d}", ".json")
        writer.write('{"cves":[')
        writer.write(",".join(part_entries))
        writer.write("]}")
        name, size, digest = writer.close()
        files[name] = {"bytes": size, "sha256": digest}
        part_entries = []
        part_index += 1

    def handle_batch(batch):
        nonlocal last_year, last_number, row_count
        nonlocal skipped_ids, skipped_scores
        ids = [row[0] for row in batch]
        epss = store.lookup_epss(conn, ids)
        kev = store.lookup_kev(conn, ids)
        extra = service.extra_all(conn, ids)
        records = store.records_for_cves(
            conn, ids, only_sources=public_ids
        )
        stubs = [
            {
                "cve": row[0],
                "status": row[2],
                "kev": kev.get(row[0]),
                "cvss": selected_cvss(row[1], DEFAULT_CVSS_VERSION),
            }
            for row in batch
        ]
        fmap = facts_module.facts_map(conn, ids, stubs, plugins)
        for row, stub in zip(batch, stubs):
            cve_id, metrics_json, status, description, published, (
                vendor, product
            ) = row[0], row[1], row[2], row[3], row[4], (row[5], row[6])
            try:
                year, number = _id_parts(cve_id)
            except ExportError:
                # one odd id must never stop the export: the row is
                # skipped and counted (task 36)
                skipped_ids += 1
                continue
            cvss = stub["cvss"]
            if cvss is not None and not sources.valid_cvss_score(
                cvss.get("score")
            ):
                # a score the format cannot hold (NaN, infinite, out of
                # range): the row is skipped and counted, like the id
                skipped_scores += 1
                continue
            score = cvss.get("score") if cvss else None
            attacked = bool(cvss) and bool(
                is_attacked(cvss, DEFAULT_CVSS_VERSION)
            )
            epss_row = epss.get(cve_id)
            epss_score = epss_row[0] if epss_row is not None else None
            kev_row = kev.get(cve_id)
            # KEV's vendorProject/product win over the CPE-derived values,
            # falling back to them when the KEV entry lacks either field:
            # the rule of a Result (service.build_result), so the names
            # and the c/ entry carry what the API answers
            vendor_out = vendor
            product_out = product
            if kev_row is not None:
                vendor_out = kev_row.get("vendor_project") or vendor
                product_out = kev_row.get("product") or product
            priority, reason = prioritize(
                kev_row is not None,
                attacked,
                score,
                epss_score,
                cvss_threshold=DEFAULT_CVSS_THRESHOLD,
                epss_threshold=DEFAULT_EPSS_THRESHOLD,
            )

            # the columns of scores.bin and weakness.bin
            years.append(year if row_count == 0 else year - last_year)
            numbers.append(number if row_count == 0 else number - last_number)
            last_year, last_number = year, number
            priorities.append(
                PRIORITY_CODES.get(priority, UNSCORED_CODE)
            )
            cvss10.append(
                int(round(score * 10)) if score is not None else 0
            )
            versions_col.append(
                _VERSION_CODES.get(
                    cvss.get("version") if cvss else None, 0
                )
            )
            # EPSS times 100,000, exact: EPSS carries five decimals, so
            # every stored score is an integer at that scale (checked on
            # the real snapshot); the percentile carries a fifth decimal
            # too, so times 10,000 it is rounded, as the format pins it
            epss100000.append(
                int(round(epss_score * 100000))
                if epss_score is not None else EPSS100000_MISSING
            )
            percentile = epss_row[1] if epss_row is not None else None
            percentiles.append(
                int(round(percentile * 10000))
                if percentile is not None else PERCENTILE_MISSING
            )
            byte = _facts_of(fmap.get(cve_id))
            if status == "rejected":
                byte |= FLAG_REJECTED
            elif status == "awaiting analysis":
                byte |= FLAG_AWAITING
            if cvss is None:
                byte |= FLAG_NO_SCORE
            flags.append(byte)
            cwes.append(_weakness_number(fmap.get(cve_id)))

            # the vendor/product pair of this CVE: the values a Result
            # carries, the KEV override included
            if vendor_out is None and product_out is None:
                name_refs.append(NAME_MISSING)
            else:
                key = (_safe_name(vendor_out), _safe_name(product_out))
                ref = pair_keys.get(key)
                if ref is None:
                    ref = pair_keys[key] = len(pair_list)
                    pair_list.append(key)
                name_refs.append(ref)

            # the KEV list entry of this CVE: exactly the content of the
            # kev of a Result
            if kev_row is not None:
                kev_entries[cve_id] = {
                    "added": kev_row["added"],
                    "due": kev_row["due"],
                    "ransomware": bool(kev_row["ransomware"]),
                    "name": service.utf8_safe(kev_row["name"] or ""),
                }

            # the c/ entry of this CVE; the cvss has the contract's shape
            cvss_out = None if cvss is None else {
                "score": cvss.get("score"),
                "version": cvss.get("version"),
                "severity": cvss.get("severity"),
                "vector": cvss.get("vector"),
                "source": cvss.get("source"),
            }
            entry = {
                "cve": cve_id,
                "description": service.utf8_safe(description or ""),
                "cvss": cvss_out,
                "reason": reason,
                "kev": None if kev_row is None else {
                    "added": kev_row["added"],
                    "due": kev_row["due"],
                    "ransomware": bool(kev_row["ransomware"]),
                    "name": service.utf8_safe(kev_row["name"] or ""),
                    "vendor_project": kev_row["vendor_project"],
                    "product": kev_row["product"],
                },
                "extra": {
                    full: value
                    for full, value in extra.get(cve_id, {}).items()
                    if full.partition(".")[0] in public_ids
                },
                "records": {
                    kind: [[key, value] for key, value in pairs]
                    for kind, pairs in sorted(
                        records.get(cve_id, {}).items()
                    )
                },
                "published": published,
                "vendor": None if vendor_out is None
                else service.utf8_safe(vendor_out),
                "product": None if product_out is None
                else service.utf8_safe(product_out),
            }
            part_entries.append(_json_dumps(entry))
            if len(part_entries) >= CVE_CHUNK:
                flush_part()
            row_count += 1

    cursor = conn.execute(
        "SELECT id, metrics, status, description, published, vendor, "
        "product FROM cves ORDER BY id"
    )
    batch = []
    try:
        for row in cursor:
            batch.append(tuple(row))
            if len(batch) >= READ_CHUNK:
                handle_batch(batch)
                batch = []
        if batch:
            handle_batch(batch)
    finally:
        cursor.close()
    flush_part()
    if skipped_ids or skipped_scores:
        log(
            f"scores: skipped {skipped_ids} rows with wrong ids, "
            f"{skipped_scores} rows with unusable scores"
        )

    writer = _Writer(tmp_dir, "scores", ".bin")
    _write_columnar(writer, row_count, [
        years, numbers, priorities, cvss10, versions_col,
        epss100000, percentiles, flags,
    ], [4, 4, 1, 2, 1, 4, 2, 2])
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"scores: {row_count} cves")

    writer = _Writer(tmp_dir, "weakness", ".bin")
    _write_columnar(writer, row_count, [cwes], [4])
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"weakness: {row_count} rows")

    # names.txt: one line per different pair, sorted by the line text;
    # names.bin: the line number of every row, in the order of scores.bin
    lines = sorted({key[0] + "\t" + key[1] for key in pair_list})
    line_of = {line: number for number, line in enumerate(lines)}
    writer = _Writer(tmp_dir, "names", ".txt")
    for line in lines:
        writer.write(line + "\n")
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}

    name_column = array.array("I")
    for ref in name_refs:
        if ref == NAME_MISSING:
            name_column.append(NAME_MISSING)
        else:
            key = pair_list[ref]
            name_column.append(line_of[key[0] + "\t" + key[1]])
    writer = _Writer(tmp_dir, "names", ".bin")
    _write_columnar(writer, row_count, [name_column], [4])
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"names: {row_count} rows, {len(lines)} pairs")

    writer = _Writer(tmp_dir, "kev", ".json")
    writer.write(_json_dumps(kev_entries))
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"kev: {len(kev_entries)} entries")
    return row_count


# ---------------------------------------------------------------- read-back

def _find_written(files, prefix, suffix):
    """The name one file of this run's set carries. The export wrote it
    itself a moment ago, so it is there; the safe error is for the
    impossible case."""
    for name in sorted(files):
        if name.startswith(prefix) and name.endswith(suffix):
            return name
    raise ExportError("the written files cannot be read back")


def _decode_columnar(blob, column_count):
    """The header and the offset table of one columnar file of this
    format; ExportError when the bytes are not what the format says."""
    if len(blob) < 12:
        raise ExportError("the written files cannot be read back")
    fmt, row_count, header_size = struct.unpack_from("<III", blob, 0)
    if fmt != FORMAT or header_size < 12 or (header_size - 12) % 8:
        raise ExportError("the written files cannot be read back")
    columns = (header_size - 12) // 8
    if columns != column_count or 12 + 8 * columns > len(blob):
        raise ExportError("the written files cannot be read back")
    table = [
        struct.unpack_from("<II", blob, 12 + 8 * i) for i in range(columns)
    ]
    return row_count, table


def _read_column(blob, table, index, code, row_count, width):
    """One column of a columnar file. The writer refuses a platform that
    is not little endian, so the native order here is the little one the
    format is written in."""
    offset, length = table[index]
    if length != row_count * width or offset + length > len(blob):
        raise ExportError("the written files cannot be read back")
    column = array.array(code)
    column.frombytes(memoryview(blob)[offset:offset + length])
    if sys.byteorder != "little":
        column.byteswap()
    return column


def _readback_check(conn, tmp_dir, files, row_count, log):
    """The export's own check on its files, like the id round trip: 2,000
    random rows read back from the written files must give the same
    fields as the library scores for those ids, by docs/data-files.md's
    "A Result from the files" (the percentile at its four decimals, the
    exactness of the score and the rest at their exact values). The
    export stops with an error when they do not, rather than publish
    files that disagree with the API. The sample is fixed
    (READBACK_SEED), so the check is deterministic, and it names no CVE
    in the message or the log."""
    if row_count <= 0:
        return
    take = min(READBACK_ROWS, row_count)
    samples = sorted(
        random.Random(READBACK_SEED).sample(range(row_count), take)
    )
    wanted = set(samples)

    scores_name = _find_written(files, "scores.", ".bin")
    names_bin_name = _find_written(files, "names.", ".bin")
    names_txt_name = _find_written(files, "names.", ".txt")
    kev_name = _find_written(files, "kev.", ".json")

    blob = (tmp_dir / scores_name).read_bytes()
    count, table = _decode_columnar(blob, 8)
    if count != row_count:
        raise ExportError("the written files cannot be read back")
    widths = [4, 4, 1, 2, 1, 4, 2, 2]
    codes = ["i", "i", "B", "H", "B", "I", "H", "H"]
    columns = [
        _read_column(blob, table, i, codes[i], row_count, widths[i])
        for i in range(8)
    ]
    (years, numbers, priorities, cvss10, versions, epss100000,
     percentiles, flags) = columns

    # the ids rebuild from the deltas, the way a page does them, up to
    # the last sampled row
    picked = {}
    year = number = 0
    for i in range(samples[-1] + 1):
        year += years[i]
        number += numbers[i]
        if i in wanted:
            text = str(number) if number >= 10000 else str(number).zfill(4)
            picked[i] = f"CVE-{year:04d}-{text}"

    blob = (tmp_dir / names_bin_name).read_bytes()
    count, table = _decode_columnar(blob, 1)
    if count != row_count:
        raise ExportError("the written files cannot be read back")
    name_column = _read_column(blob, table, 0, "I", row_count, 4)

    text = (tmp_dir / names_txt_name).read_bytes().decode("utf-8")
    name_lines = text.split("\n")
    if name_lines and name_lines[-1] == "":
        name_lines.pop()
    names = []
    for line in name_lines:
        vendor, _sep, product = line.partition("\t")
        names.append((vendor or None, product or None))

    try:
        kev_file = json.loads(
            (tmp_dir / kev_name).read_bytes().decode("utf-8")
        )
    except (ValueError, UnicodeDecodeError):
        raise ExportError("the written files cannot be read back") from None
    if not isinstance(kev_file, dict):
        raise ExportError("the written files cannot be read back")

    def stop():
        raise ExportError(
            "the written files do not give the same answers as the library"
        )

    ids = [picked[i] for i in samples]
    cves = store.lookup_cves(conn, ids)
    epss = store.lookup_epss(conn, ids)
    kev = store.lookup_kev(conn, ids)

    for i in samples:
        cve_id = picked[i]
        expected = service.build_result(
            cve_id,
            cves.get(cve_id),
            epss.get(cve_id),
            kev.get(cve_id),
            cvss_threshold=DEFAULT_CVSS_THRESHOLD,
            epss_threshold=DEFAULT_EPSS_THRESHOLD,
            cvss_version=DEFAULT_CVSS_VERSION,
        )
        flag = flags[i]
        # the status of the row: rejected, else awaiting analysis, else ok
        status = (
            "rejected" if flag & FLAG_REJECTED
            else "awaiting analysis" if flag & FLAG_AWAITING
            else "ok"
        )
        if status != expected["status"]:
            stop()
        if _PRIORITY_NAMES.get(priorities[i]) != expected["priority"]:
            stop()

        # the cvss of the files: the score and the version, the severity
        # from the score by the format's rule; vector and source are null
        # in a list and are not compared
        version_code = versions[i]
        file_score = cvss10[i] / 10.0
        expected_cvss = expected["cvss"]
        if version_code == 0:
            if expected_cvss is not None:
                stop()
        else:
            version = _VERSION_NAMES.get(version_code)
            if (
                expected_cvss is None
                or version is None
                or version != expected_cvss["version"]
                or file_score != expected_cvss["score"]
                or _severity_of(version_code, file_score)
                != expected_cvss["severity"]
            ):
                stop()

        # the epss of the files: the score exact at five decimals, the
        # percentile at the format's scale: times 10,000, rounded, halves
        # to even. The comparison is the format's own rule on the stored
        # value, so a fifth-decimal tie (0.91255) goes to the even side,
        # as the file says and docs/data-files.md pins it
        expected_epss = expected["epss"]
        if epss100000[i] == EPSS100000_MISSING:
            if expected_epss is not None:
                stop()
        else:
            if expected_epss is None:
                stop()
            if epss100000[i] / 100000.0 != expected_epss["score"]:
                stop()
            stored_percentile = expected_epss["percentile"]
            if percentiles[i] == PERCENTILE_MISSING:
                if stored_percentile is not None:
                    stop()
            elif (
                stored_percentile is None
                or percentiles[i] != round(stored_percentile * 10000)
            ):
                stop()

        # the kev entry: exactly the content of the kev of a Result
        file_kev = kev_file.get(cve_id)
        expected_kev = expected["kev"]
        if (file_kev is None) != (expected_kev is None):
            stop()
        if file_kev is not None and file_kev != {
            "added": expected_kev["added"],
            "due": expected_kev["due"],
            "ransomware": expected_kev["ransomware"],
            "name": expected_kev["name"],
        }:
            stop()

        # the vendor and the product, from names
        line_number = name_column[i]
        if line_number == NAME_MISSING:
            file_vendor = file_product = None
        else:
            if line_number >= len(names):
                stop()
            file_vendor, file_product = names[line_number]
        if (
            file_vendor != expected["vendor"]
            or file_product != expected["product"]
        ):
            stop()

        # the reason, worked out from the files' own inputs, the way a
        # page does it (attacked is always false in the export)
        _code, reason = prioritize(
            bool(flag & FLAG_KEV),
            False,
            None if version_code == 0 else file_score,
            None if epss100000[i] == EPSS100000_MISSING
            else epss100000[i] / 100000.0,
            cvss_threshold=DEFAULT_CVSS_THRESHOLD,
            epss_threshold=DEFAULT_EPSS_THRESHOLD,
        )
        if reason != expected["reason"]:
            stop()
    log(f"read-back: {take} rows agree with the library")


# ---------------------------------------------------------------- products

class _BucketWriter:
    """One p/ bucket file, written row by row: {"product id": [row, ...],
    ...}. The pass is by product and then CVE, so the rows of one product
    stay together; a product with many rows costs one row of memory."""

    def __init__(self, tmp_dir, bucket):
        self._writer = _Writer(tmp_dir, f"p/{bucket}", ".json")
        self._writer.write("{")
        self._pid = None
        self._first_in_product = True

    def row(self, pid, row):
        if pid != self._pid:
            if self._pid is not None:
                self._writer.write("]")
            self._writer.write(
                ("" if self._pid is None else ",")
                + json.dumps(pid, ensure_ascii=False) + ":["
            )
            self._pid = pid
            self._first_in_product = True
        self._writer.write(
            ("" if self._first_in_product else ",") + _json_dumps(row)
        )
        self._first_in_product = False

    def close(self):
        if self._pid is not None:
            self._writer.write("]}")
        else:
            self._writer.write("}")
        return self._writer.close()


def _affects_row(row):
    """One affects row as the p/ files hold it: the columns a lookup
    judges with, the booleans as booleans."""
    return {
        "cve": row["cve"],
        "version": row["version"],
        "version_update": row["version_update"],
        "start": row["start"],
        "start_incl": bool(row["start_incl"]),
        "end": row["end"],
        "end_incl": bool(row["end_incl"]),
        "platform": bool(row["platform"]),
    }


def _write_products(conn, tmp_dir, files, log):
    """products.txt (id and count, by id) and the p/ buckets: the version
    ranges of the products whose sha1 starts with the bucket's two hex
    characters."""
    writer = _Writer(tmp_dir, "products", ".txt")
    product_count = 0
    skipped = 0
    for _num, product_id, cves in store.iter_products(conn):
        if "\t" in product_id or "\n" in product_id:
            skipped += 1  # cannot happen with real ids; never break a line
            continue
        writer.write(f"{product_id}\t{cves if isinstance(cves, int) else 0}\n")
        product_count += 1
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    if skipped:
        log(f"products: {skipped} ids skipped (a tab or a newline)")
    log(f"products: {product_count} products")

    # the buckets: one pass over every affects row, by product and CVE
    writers = {}
    by_num = {}
    for num, product_id, _cves in store.iter_products(conn):
        bucket = hashlib.sha1(product_id.encode("utf-8")).hexdigest()[:2]
        by_num[num] = (product_id, bucket)
    for row in store.iter_all_affects(conn):
        holder = by_num.get(row["product"])
        if holder is None:
            raise ExportError("an affects row names no product")
        product_id, bucket = holder
        writer = writers.get(bucket)
        if writer is None:
            writer = writers[bucket] = _BucketWriter(tmp_dir, bucket)
        writer.row(product_id, _affects_row(row))
    for bucket, writer in sorted(writers.items()):
        name, size, digest = writer.close()
        files[name] = {"bytes": size, "sha256": digest}
    log(f"products: {len(writers)} bucket files")


# ---------------------------------------------------------------- the answers

def _joined_export(conn, env_data):
    """The joined groups, each with `cves`: the number of different CVEs of
    the whole group (a CVE under two names is one CVE). A page without a
    server reads this to merge the `same` groups in a search and to widen
    the products in a lookup, the way the library does."""
    joined = environment_module._dict_of(env_data.get("joined"))
    groups = environment_module._list_of(joined.get("joined"))
    out = []
    for group in groups:
        group = environment_module._dict_of(group)
        gid = group.get("id")
        entry = {"id": gid}
        if isinstance(group.get("same"), list):
            entry["same"] = group["same"]
            names = [gid] + list(group["same"])
        else:
            entry["see"] = list(group.get("see") or [])
            names = [gid] + entry["see"]
        entry["cves"] = store.distinct_cves_for_products(conn, names)
        out.append(entry)
    return {"version": 1, "joined": out}


def _write_operation_files(conn, tmp_dir, files, plugins, log):
    """The answers of the three operations, unchanged: the overviews of
    the three periods (stored, or computed once for a snapshot without
    them or with answers from before the product field), the environment
    and the sources."""
    for period in overview_module.PERIODS:
        answer = store.load_overview(conn, period)
        if not overview_module.usable_stored(answer):
            env_data = environment_module.load_environment()
            places, does = overview_module.from_environment(env_data)
            answer = overview_module.compute_period(
                conn, period, places=places, does=does, plugins=plugins,
                same_of=environment_module.joined_maps(env_data)["same_of"],
            )
        writer = _Writer(tmp_dir, f"overview-{period}", ".json", hashed=True)
        writer.write(_json_dumps(answer))
        name, size, digest = writer.close()
        files[name] = {"bytes": size, "sha256": digest}

    env_data = environment_module.load_environment()
    env_body = environment_module.served(env_data)
    # the joined groups with the number of different CVEs of each, so a page
    # without a server can merge the `same` groups in a search and widen the
    # products in a lookup the same way the library does; GET /environment
    # itself is unchanged (the joined keys are not in SERVED_KEYS)
    env_body["joined"] = _joined_export(conn, env_data)
    writer = _Writer(tmp_dir, "environment", ".json")
    writer.write(_json_dumps(env_body))
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}

    snapshot = store.get_meta(conn)
    writer = _Writer(tmp_dir, "sources", ".json")
    writer.write(_json_dumps(service.sources_response(
        conn,
        built_at=snapshot.get("built_at"),
        counts=(
            store.count_cves(conn),
            store.count_epss(conn),
            store.count_kev(conn),
        ),
        public_only=True,  # the export takes only public sources
    )))
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log("operations: 3 overviews, environment, sources")


# ---------------------------------------------------------------- the set

def _stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")


def _make_tmp_dir(folder):
    tmp = folder.parent / f"{folder.name}.tmp-{_stamp()}-{os.getpid()}"
    tmp.mkdir(parents=True)
    # the mark of a run of ours: the sweep deletes a .tmp-* folder only
    # when this is there (task 59), so a folder named like ours but not
    # made by us is never deleted
    (tmp / EXPORT_TMP_MARK).write_bytes(b"")
    return tmp


def _swap(folder, tmp_dir, log):
    """The temporary folder becomes the export; an old set, if there is
    one, is kept beside it for a day. An empty target folder holds
    nothing: it is removed instead of renamed, so no empty .old-* folder
    is left behind. When the swap cannot happen (a file in place is
    open), the files are written into the old folder one by one,
    index.json last, so a page never sees an index without its files."""
    try:
        if folder.exists():
            if not any(folder.iterdir()):
                try:
                    folder.rmdir()
                except OSError:
                    folder.rename(
                        folder.with_name(f"{folder.name}.old-{_stamp()}")
                    )
            else:
                folder.rename(folder.with_name(f"{folder.name}.old-{_stamp()}"))
        (tmp_dir / EXPORT_TMP_MARK).unlink(missing_ok=True)
        tmp_dir.rename(folder)
    except OSError as exc:
        log(f"the folder swap failed ({type(exc).__name__}); writing in place")
        folder.mkdir(parents=True, exist_ok=True)
        names = sorted(
            path.relative_to(tmp_dir).as_posix()
            for path in tmp_dir.rglob("*")
            if path.is_file() and path.name != EXPORT_TMP_MARK
        )
        for name in names:
            if name == "index.json":
                continue
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(tmp_dir / name, target)
        os.replace(tmp_dir / "index.json", folder / "index.json")
        shutil.rmtree(tmp_dir, ignore_errors=True)


STAMP_FORMAT = "%Y%m%d%H%M%S%f"  # the time stamp a folder name carries


def _sweep_age(path, now):
    """The age of an export sibling folder in seconds, from the time stamp
    in its name (the stamp `_stamp` writes: `.old-<stamp>` or
    `.tmp-<stamp>-<pid>`); None when the name carries no readable stamp.
    The name is the export's own record of when the folder was made; an
    mtime can be moved by anything (task 34)."""
    name = path.name
    for marker in (".old-", ".tmp-"):
        index = name.find(marker)
        if index < 0:
            continue
        rest = name[index + len(marker):]
        stamp = rest.split("-", 1)[0]
        try:
            moment = datetime.strptime(
                stamp, STAMP_FORMAT
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        return (now - moment).total_seconds()
    return None


def _is_sweepable(path):
    """True when the folder's own content says we made it (task 59): an
    .old-* folder holds an index.json of our format; a .tmp-* folder
    carries the mark of a run of ours. A folder whose content is not ours
    is never swept, whatever its name."""
    if ".tmp-" in path.name:
        return (path / EXPORT_TMP_MARK).is_file()
    return _is_our_index(path)


def _sweep_old(folder, log):
    """Delete old sets older than one day: the .old-* folders of earlier
    swaps and the .tmp-* leftovers of runs that did not finish, but only
    when their own content is ours (task 59): an index.json of our format
    in an .old-* folder, the mark of a run of ours in a .tmp-* folder. A
    link is never followed and a folder that is not ours is never
    deleted. The age comes from the time stamp in the folder name; a name
    without a readable stamp falls back to its mtime. A folder that
    cannot be deleted (a file in it is open) keeps its place; the next
    export tries again. Both ways of writing the export sweep, so an old
    set is deleted at once or never."""
    now = datetime.now(timezone.utc)
    for pattern in (f"{folder.name}.old-*", f"{folder.name}.tmp-*"):
        for path in sorted(folder.parent.glob(pattern)):
            try:
                if _is_link(path) or not path.is_dir():
                    continue  # never follow a link; only folders go
                age = _sweep_age(path, now)
                if age is None:
                    age = time.time() - path.stat().st_mtime
                if age < OLD_SET_SECONDS:
                    continue
                if not _is_sweepable(path):
                    continue  # the content is not ours: it stays
                shutil.rmtree(path, ignore_errors=True)
                log(f"swept {path.name}")
            except OSError:
                continue


def _write_cases(conn, tmp_dir, files, log):
    """cases.json: the test cases for other implementations."""
    cases = export_cases.build(conn)
    writer = _Writer(tmp_dir, "cases", ".json", hashed=False)
    writer.write(_json_dumps(cases))
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"cases: {len(cases['priorities']['cases'])} priorities, "
        f"{len(cases['versions']['comparisons']) + len(cases['versions']['judgements'])} "
        f"version cases, {len(cases['updates']['cases'])} update cases, "
        f"{len(cases['search']['cases'])} search cases")


def _build_index(conn, files):
    """The index dict of a set whose files are already written. The two
    stamps a start checks (task 34): built_at and the version of the
    environment data, the same text GET /environment's ETag comes from."""
    snapshot = store.get_meta(conn)
    return {
        "format": FORMAT,
        "built_at": snapshot.get("built_at"),
        "environment_version": environment_module.version(
            environment_module.served(environment_module.load_environment())
        ),
        "epss_date": snapshot.get("epss_date") or None,
        "kev_version": snapshot.get("kev_version") or None,
        "counts": {
            "cves": store.count_cves(conn),
            "epss": store.count_epss(conn),
            "kev": store.count_kev(conn),
            "products": store.count_products(conn),
            "without_products": service.without_products(conn),
        },
        # always the defaults: the operator's THREAT_* settings do not
        # change the files, and the page works out others itself
        "defaults": {
            "cvss_threshold": DEFAULT_CVSS_THRESHOLD,
            "epss_threshold": DEFAULT_EPSS_THRESHOLD,
            "cvss_version": DEFAULT_CVSS_VERSION,
        },
        "limits": {"max_cves": DEFAULT_MAX_CVES},
        "notice": NVD_NOTICE,
        "files": {name: files[name] for name in sorted(files)},
    }


def run(conn, folder, *, plugins=None, log=None):
    """Write the whole export into `folder`; returns the summary dict.
    `conn` is a read connection to the snapshot; the folder is built in a
    temporary folder beside it and swapped in. A folder that is not ours
    to write in is refused before anything is written or renamed (task
    59)."""
    folder = Path(folder)
    log = log if log is not None else (lambda message: None)
    check_folder(folder)
    started = time.monotonic()
    tmp_dir = _make_tmp_dir(folder)
    files = {}
    try:
        row_count = _write_cve_files(conn, tmp_dir, files, plugins, log)
        _readback_check(conn, tmp_dir, files, row_count, log)
        _write_products(conn, tmp_dir, files, log)
        _write_operation_files(conn, tmp_dir, files, plugins, log)
        _write_cases(conn, tmp_dir, files, log)
        index = _build_index(conn, files)
        writer = _Writer(tmp_dir, "index", ".json", hashed=False)
        writer.write(_json_dumps(index))
        _index_name, index_bytes, _index_digest = writer.close()

        _swap(folder, tmp_dir, log)
        _sweep_old(folder, log)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    total = sum(entry["bytes"] for entry in files.values()) + index_bytes
    return {
        "folder": str(folder),
        "files": len(files) + 1,  # plus index.json
        "bytes": total,
        "seconds": round(time.monotonic() - started, 1),
    }


# ---------------------------------------------------------------- in place

def _read_index_bytes(folder):
    """The bytes of index.json, or None when there is no set yet."""
    try:
        return (Path(folder) / "index.json").read_bytes()
    except OSError:
        return None


def _index_names(index_bytes):
    """The file names one index.json lists."""
    if index_bytes is None:
        return set()
    try:
        index = json.loads(index_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return set()
    files = index.get("files")
    return set(files) if isinstance(files, dict) else set()


def _keep_names(*name_sets):
    """The names a folder must keep: every listed file, its gzip sidecar,
    and the management files (the index of today, its sidecar, and the
    index of before)."""
    keep = {"index.json", "index.json.gz", "index.prev.json"}
    for names in name_sets:
        for name in names:
            keep.add(name)
            keep.add(name + ".gz")
    return keep


def _replace_with_retry(temp, final):
    """os.replace with retries while a reader holds the target open."""
    for attempt in range(INDEX_RETRY_ATTEMPTS):
        try:
            os.replace(temp, final)
            return
        except OSError:
            if attempt + 1 < INDEX_RETRY_ATTEMPTS:
                time.sleep(INDEX_RETRY_DELAY)
    try:
        temp.unlink(missing_ok=True)
    except OSError:
        pass
    raise ExportError("the export folder is busy; the old set keeps serving")


def _delete_unnamed(folder, keep, log):
    """Delete what neither index of today nor of before names; a file in
    use keeps its place and the next export tries again."""
    for path in sorted(folder.rglob("*"), key=str, reverse=True):
        if not path.is_file():
            continue
        rel = path.relative_to(folder).as_posix()
        if rel in keep:
            continue
        try:
            path.unlink()
            log(f"removed {rel}")
        except OSError:
            pass
    for path in sorted(
        (p for p in folder.rglob("*") if p.is_dir()), key=str, reverse=True
    ):
        try:
            path.rmdir()  # fails when not empty; that is fine
        except OSError:
            pass


def _remove_parts(folder):
    """Delete the temporary files an interrupted run left behind."""
    for pattern in ("*.part", "*.part.gz"):
        for path in folder.rglob(pattern):
            try:
                path.unlink()
            except OSError:
                pass


def run_in_place(conn, folder, *, plugins=None, log=None):
    """Write the whole export into `folder`, in place, for a folder that
    is served while it changes (task 24): the new files go in first, with
    their content-hashed names, so nothing is overwritten; the index of
    today is kept as index.prev.json; index.json is replaced last, with
    retries while a reader holds it; then the files that neither index
    names are deleted, so a page that opened before the change still
    gets its files. Old `.old-*` and `.tmp-*` siblings are swept, as in
    the swap mode (task 34).

    A failure leaves the old set in place and raises: the caller decides
    what to do (the server logs it and keeps serving). The temporary
    files of an interrupted run are deleted, so nothing half-built stays.
    A folder that is not ours to write in is refused before anything is
    written (task 59).
    """
    folder = Path(folder)
    log = log if log is not None else (lambda message: None)
    check_folder(folder)
    started = time.monotonic()
    folder.mkdir(parents=True, exist_ok=True)
    files = {}
    try:
        old_bytes = _read_index_bytes(folder)
        prev_names = _index_names(old_bytes)

        row_count = _write_cve_files(conn, folder, files, plugins, log)
        _readback_check(conn, folder, files, row_count, log)
        _write_products(conn, folder, files, log)
        _write_operation_files(conn, folder, files, plugins, log)
        _write_cases(conn, folder, files, log)
        index = _build_index(conn, files)
        index_bytes = len(_json_dumps(index).encode("utf-8"))

        # the index of today becomes the previous one: the deletion rule
        # and a page that opened before the change work from it
        if old_bytes is not None:
            prev = _Writer(folder, "index.prev", ".json", hashed=False)
            prev.write(old_bytes)
            prev.close()
        else:
            (folder / "index.prev.json").unlink(missing_ok=True)

        # index.json last among the files it names, so a reader never
        # sees an index without them; its sidecar follows, a fresh gz
        # under a fresh index never mismatching
        index_raw = _json_dumps(index).encode("utf-8")
        index_bytes = len(index_raw)
        index_tmp = folder / "index.json.part"
        index_tmp.write_bytes(index_raw)
        _replace_with_retry(index_tmp, folder / "index.json")
        if index_bytes > SIDE_CAR_MIN_BYTES:
            gz_tmp = folder / "index.json.part.gz"
            with gzip.GzipFile(
                filename="", fileobj=open(gz_tmp, "wb"), mode="wb",
                compresslevel=GZIP_LEVEL, mtime=0,
            ) as gz:
                gz.write(index_raw)
            _place(gz_tmp, folder / "index.json.gz")

        _delete_unnamed(
            folder, _keep_names(set(files), prev_names), log,
        )
        _sweep_old(folder, log)  # both ways of writing sweep (task 34)
    except BaseException:
        _remove_parts(folder)
        raise
    total = sum(entry["bytes"] for entry in files.values()) + index_bytes
    return {
        "folder": str(folder),
        "files": len(files) + 1,  # plus index.json
        "bytes": total,
        "seconds": round(time.monotonic() - started, 1),
    }
