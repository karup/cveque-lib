"""The export: the snapshot and the environment as plain files (task 27).

A web page must be able to rank a list and look up products without asking
a server, so the library writes everything it needs as static files:

    out/index.json           the map of the set: format, dates, counts, the
                             fixed defaults, and every file with its size
                             and sha256
    out/scores.<hash>.bin    every CVE, one row each, by columns
    out/weakness.<hash>.bin  the CWE number per CVE, in the same order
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
- Only public data: no path, no setting, no name of the machine, and never
  anything a user asked. The records and the values come from the snapshot
  by kind and by metric id; nothing here names a plugin.
"""

import array
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import environment as environment_module
from . import export_cases
from . import facts as facts_module
from . import overview as overview_module
from . import service, store
from .config import (
    DEFAULT_CVSS_THRESHOLD,
    DEFAULT_CVSS_VERSION,
    DEFAULT_EPSS_THRESHOLD,
    DEFAULT_MAX_CVES,
)
from .rules import is_attacked, prioritize, select_cvss
from .service import NVD_NOTICE

FORMAT = 1          # the format number every binary file starts with
HASH_CHARS = 16     # the hash in a file name: first 16 hex of the sha256
CVE_CHUNK = 1000    # CVEs per c/ part file
READ_CHUNK = 5000   # CVEs per batch of lookups
OLD_SET_SECONDS = 24 * 3600  # an old set is kept for one day
SIDE_CAR_MIN_BYTES = 1024    # a file over 1 KB gets a .gz beside it
GZIP_LEVEL = 6               # the .gz sidecars are level 6
INDEX_RETRY_ATTEMPTS = 10    # the index.json replace, while readers hold it
INDEX_RETRY_DELAY = 0.5

# The priority codes of scores.bin; "Unscored" is not one of the five.
PRIORITY_CODES = {"P1+": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
UNSCORED_CODE = 255

# The flag bits of scores.bin, one byte per CVE.
FLAG_KEV = 1 << 0
FLAG_AUTOMATABLE = 1 << 1
FLAG_IMPACT_TOTAL = 1 << 2
FLAG_NETWORK = 1 << 3
FLAG_EST_AUTOMATABLE = 1 << 4
FLAG_EST_IMPACT = 1 << 5
FLAG_REJECTED = 1 << 6
FLAG_NO_SCORE = 1 << 7

EPSS_MISSING = 0xFFFF  # the epss10000 value that means "no EPSS score"

_CVE_ID_RE = re.compile(r"^CVE-(\d{4})-(\d{4,19})$")
_CWE_NUMBER_RE = re.compile(r"\d+")
_INT32_MAX = 2**31 - 1

# The version codes of scores.bin: 0 no CVSS, then the version times 10
# with the minor, so 3.0 and 3.1 stay apart.
_VERSION_CODES = {"2.0": 2, "3.0": 30, "3.1": 31, "4.0": 40}


class ExportError(Exception):
    """The export cannot go on; the message is safe to show and names
    nothing the snapshot holds."""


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

def _selected_cvss(metrics_json):
    """The CVSS of one CVE at the default version, or None."""
    if not metrics_json:
        return None
    try:
        return select_cvss(json.loads(metrics_json), DEFAULT_CVSS_VERSION)
    except (ValueError, TypeError, AttributeError, KeyError):
        return None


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
    numbers of weakness.bin and the c/ parts. The lookups (EPSS, KEV,
    values, records, facts) come in batches, never one each. The export
    takes only the public sources (task 34): the values and the records
    of the other sources stay out of every file."""
    public_ids = store.public_source_ids(conn)
    years = array.array("i")
    numbers = array.array("i")
    priorities = array.array("B")
    cvss10 = array.array("H")
    versions_col = array.array("B")
    epss10000 = array.array("H")
    flags = array.array("B")
    cwes = array.array("I")

    last_year = 0
    last_number = 0
    part_entries = []
    part_index = 0
    row_count = 0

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
                "cvss": _selected_cvss(row[1]),
            }
            for row in batch
        ]
        fmap = facts_module.facts_map(conn, ids, stubs, plugins)
        for row, stub in zip(batch, stubs):
            cve_id, metrics_json, status, description = row
            year, number = _id_parts(cve_id)
            cvss = stub["cvss"]
            score = cvss.get("score") if cvss else None
            attacked = bool(cvss) and bool(
                is_attacked(cvss, DEFAULT_CVSS_VERSION)
            )
            epss_row = epss.get(cve_id)
            epss_score = epss_row[0] if epss_row is not None else None
            kev_row = kev.get(cve_id)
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
            epss10000.append(
                int(round(epss_score * 10000))
                if epss_score is not None else EPSS_MISSING
            )
            byte = _facts_of(fmap.get(cve_id))
            if status == "rejected":
                byte |= FLAG_REJECTED
            if cvss is None:
                byte |= FLAG_NO_SCORE
            flags.append(byte)
            cwes.append(_weakness_number(fmap.get(cve_id)))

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
            }
            part_entries.append(_json_dumps(entry))
            if len(part_entries) >= CVE_CHUNK:
                flush_part()
            row_count += 1

    cursor = conn.execute(
        "SELECT id, metrics, status, description FROM cves ORDER BY id"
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

    writer = _Writer(tmp_dir, "scores", ".bin")
    _write_columnar(writer, row_count, [
        years, numbers, priorities, cvss10, versions_col, epss10000, flags,
    ], [4, 4, 1, 2, 1, 2, 1])
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"scores: {row_count} cves")

    writer = _Writer(tmp_dir, "weakness", ".bin")
    _write_columnar(writer, row_count, [cwes], [4])
    name, size, digest = writer.close()
    files[name] = {"bytes": size, "sha256": digest}
    log(f"weakness: {row_count} rows")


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

def _write_operation_files(conn, tmp_dir, files, plugins, log):
    """The answers of the three operations, unchanged: the overviews of
    the three periods (stored, or computed once for a snapshot without
    them), the environment and the sources."""
    for period in overview_module.PERIODS:
        answer = store.load_overview(conn, period)
        if answer is None:
            env_data = environment_module.load_environment()
            places, does = overview_module.from_environment(env_data)
            answer = overview_module.compute_period(
                conn, period, places=places, does=does, plugins=plugins,
            )
        writer = _Writer(tmp_dir, f"overview-{period}", ".json", hashed=True)
        writer.write(_json_dumps(answer))
        name, size, digest = writer.close()
        files[name] = {"bytes": size, "sha256": digest}

    writer = _Writer(tmp_dir, "environment", ".json")
    writer.write(_json_dumps(
        environment_module.served(environment_module.load_environment())
    ))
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
    return tmp


def _swap(folder, tmp_dir, log):
    """The temporary folder becomes the export; an old set, if there is
    one, is kept beside it for a day. When the swap cannot happen (a file
    in place is open), the files are written into the old folder one by
    one, index.json last, so a page never sees an index without its
    files."""
    try:
        if folder.exists():
            folder.rename(folder.with_name(f"{folder.name}.old-{_stamp()}"))
        tmp_dir.rename(folder)
    except OSError as exc:
        log(f"the folder swap failed ({type(exc).__name__}); writing in place")
        folder.mkdir(parents=True, exist_ok=True)
        names = sorted(
            path.relative_to(tmp_dir).as_posix()
            for path in tmp_dir.rglob("*")
            if path.is_file()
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


def _sweep_old(folder, log):
    """Delete old sets older than one day: the .old-* folders of earlier
    swaps and the .tmp-* leftovers of runs that did not finish. The age
    comes from the time stamp in the folder name; a name without a
    readable stamp falls back to its mtime. A folder that cannot be
    deleted (a file in it is open) keeps its place; the next export tries
    again. Both ways of writing the export sweep, so an old set is
    deleted at once or never."""
    now = datetime.now(timezone.utc)
    for pattern in (f"{folder.name}.old-*", f"{folder.name}.tmp-*"):
        for path in sorted(folder.parent.glob(pattern)):
            try:
                age = _sweep_age(path, now)
                if age is None:
                    age = time.time() - path.stat().st_mtime
                if age < OLD_SET_SECONDS:
                    continue
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)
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
    temporary folder beside it and swapped in."""
    folder = Path(folder)
    log = log if log is not None else (lambda message: None)
    started = time.monotonic()
    tmp_dir = _make_tmp_dir(folder)
    files = {}
    try:
        _write_cve_files(conn, tmp_dir, files, plugins, log)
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
    """
    folder = Path(folder)
    log = log if log is not None else (lambda message: None)
    started = time.monotonic()
    folder.mkdir(parents=True, exist_ok=True)
    files = {}
    try:
        old_bytes = _read_index_bytes(folder)
        prev_names = _index_names(old_bytes)

        _write_cve_files(conn, folder, files, plugins, log)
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
