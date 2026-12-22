"""The export: every file of the set, decoded and checked against the
snapshot it came from.

The fixture is a small snapshot built through the real store API: eight
CVEs (a KEV one, a plain P1, a P2, two Unscored, a rejected one, a
V2-only one and one with a padded number), two products with exact,
range, platform and rejected rows, one plugin's weakness value and one
record. The export runs once for the whole module (the cases take the
most time); the tests that change things build their own snapshot.

The tests are the page's view: they decode the binary files, rank a list
from them and work a lookup out with the library's own functions, and
check every answer against the library that serves the same data today.
No network, no real data.
"""

import gzip
import hashlib
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from cveque_lib import (
    Library,
    LibraryError,
    Settings,
    environment,
    overview,
    service,
    store,
    versions,
)
from cveque_lib import export as export_module
from cveque_lib import export_cases
from cveque_lib.plugins import runner
from cveque_lib.rules import prioritize
from .support import FakeSession

# The priority codes and flag bits of scores.bin, as docs/data-files.md
# defines them; the tests hold them independently of the module.
PRIORITY_CODES = {"P1+": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}
UNSCORED = 255
FLAG_KEV = 1
FLAG_AUTOMATABLE = 2
FLAG_IMPACT_TOTAL = 4
FLAG_NETWORK = 8
FLAG_EST_AUTOMATABLE = 16
FLAG_EST_IMPACT = 32
FLAG_REJECTED = 64
FLAG_NO_SCORE = 128
FLAG_AWAITING = 256
EPSS100000_MISSING = 0xFFFFFFFF
PERCENTILE_MISSING = 0xFFFF
NAME_MISSING = 0xFFFFFFFF

VECTOR_DIRECT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VECTOR_CLICK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"
VECTOR_V2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"


def metrics_v3(score, vector):
    return json.dumps({
        "cvssMetricV31": [{
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {
                "version": "3.1", "vectorString": vector,
                "baseScore": score,
                "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
            },
        }],
    })


def metrics_v2(score, vector):
    return json.dumps({
        "cvssMetricV2": [{
            "source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {
                "version": "2.0", "vectorString": vector,
                "baseScore": score,
            },
        }],
    })


# id, metrics, epss, kev (added, vendor, product), status, description,
# vendor, product
CVE_ROWS = [
    ("CVE-2021-44228", metrics_v3(9.8, VECTOR_DIRECT), 0.97322,
     ("2021-11-30", "Apache", "Log4j"), "ok",
     "Apache Log4j2 JNDI features do not validate...", "apache", "log4j"),
    ("CVE-2026-0002", metrics_v3(9.8, VECTOR_DIRECT), 0.5,
     None, "ok", "An elevation of privilege.", "microsoft",
     "windows_server_2019"),
    ("CVE-2026-0003", metrics_v3(7.0, VECTOR_CLICK), 0.1,
     None, "ok", "A path traversal issue.", "git", "git"),
    ("CVE-2026-0004", None, None, None, "ok",
     "No scores at all.", None, None),
    ("CVE-2026-0005", metrics_v3(9.8, VECTOR_DIRECT), 0.9,
     None, "rejected", "REJECTED: not a vulnerability.",
     "rejected", "stuff"),
    ("CVE-2026-0006", metrics_v2(5.0, VECTOR_V2), 0.05,
     None, "ok", "A minor issue.", "php", "php"),
    ("CVE-2026-0007", metrics_v3(8.0, VECTOR_DIRECT), None,
     None, "ok", "A flaw without an EPSS score.", "f5", "nginx"),
    ("CVE-2026-12345", metrics_v3(9.8, VECTOR_DIRECT), 0.5,
     None, "ok", "A number above ten thousand.", "old", "thing"),
]


def build_snapshot(data_dir):
    """The fixture snapshot; returns the database file path."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    db_file = data_dir / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    store.insert_cves(conn, [
        {
            "id": row[0], "feed_year": int(row[0][4:8]),
            "status": row[4], "published": "2026-12-20T10:00:00Z",
            "modified": None, "vendor": row[6], "product": row[7],
            "description": row[5], "metrics": row[1], "kev_added": None,
        }
        for row in CVE_ROWS
    ])
    store.replace_epss(conn, [
        (row[0], row[2], row[2]) for row in CVE_ROWS if row[2] is not None
    ])
    store.replace_kev(conn, [
        {
            "id": row[0], "added": row[3][0], "due": "2022-01-01",
            "ransomware": 0, "name": "Log4Shell",
            "vendor_project": row[3][1], "product": row[3][2],
        }
        for row in CVE_ROWS if row[3] is not None
    ])
    store.set_meta_many(conn, {
        "built_at": "2026-12-22T00:00:00Z", "epss_date": "2026-12-21",
        "kev_version": "2026.12.18", "cve_count": str(len(CVE_ROWS)),
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
    })

    # two products with rows the lookup tests judge with
    numbers = {}
    log4j = store.product_number(conn, numbers, "apache", "log4j")
    nginx = store.product_number(conn, numbers, "f5", "nginx")
    store.insert_affects(conn, [
        # log4j: an exact version and a range with an excluding end
        (log4j, "CVE-2021-44228", "2.14.1", "", "", 0, "", 0, 0),
        (log4j, "CVE-2021-44228", "", "", "", 0, "2.15.0", 0, 0),
        # a rejected CVE names a product too; a lookup leaves it out
        (log4j, "CVE-2026-0005", "", "", "", 0, "", 0, 0),
        # nginx: every version, and a platform condition
        (nginx, "CVE-2026-0007", "", "", "", 0, "", 0, 0),
        (nginx, "CVE-2026-0003", "", "", "", 0, "", 0, 1),
    ])
    store.finish_products(conn)

    # one plugin's weakness value and one record, through the store's
    # own functions; the overview and the export read them by kind and
    # by fact, never by name. The manifest is public (task 34): the
    # export takes only public sources, and these tests read the source's
    # data in the export
    manifest = json.dumps({
        "id": "custom", "name": "Custom", "description": "", "url": None,
        "licence": "", "version": 1, "public": True,
        "metrics": [
            {"id": "weakness", "label": "Weakness", "type": "text",
             "help": "", "fact": "weakness"},
            {"id": "note", "label": "Note", "type": "text", "help": ""},
        ],
        "records": [{"id": "packages", "label": "Packages"}],
    })
    store.set_source_row(conn, "custom", manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 1, None)
    nums = store.register_source_metrics(
        conn, "custom", {"weakness": "text", "note": "text"}
    )
    conn.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2021-44228", nums["weakness"], "CWE-502"),
    )
    conn.execute(
        "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
        ("CVE-2021-44228", nums["note"], "a note"),
    )
    store.insert_records(conn, [
        ("custom", "packages", "CVE-2021-44228", "maven",
         "org.apache.logging.log4j:log4j-core"),
    ])
    conn.commit()
    (data_dir / "current.txt").write_text(db_file.name, encoding="utf-8")
    return db_file


# ---------------------------------------------------------------- decoders

def decode_scores(path):
    """scores.bin as rows of dicts, the ids rebuilt from the deltas."""
    blob = Path(path).read_bytes()
    fmt, row_count, header_size = struct.unpack_from("<III", blob, 0)
    assert fmt == export_module.FORMAT
    ncols = (header_size - 12) // 8
    cols = [
        struct.unpack_from("<II", blob, 12 + 8 * i) for i in range(ncols)
    ]

    def column(index, code):
        offset, length = cols[index]
        return struct.unpack_from(f"<{row_count}{code}", blob, offset)

    years = column(0, "i")
    numbers = column(1, "i")
    priority = column(2, "B")
    cvss10 = column(3, "H")
    cvss_version = column(4, "B")
    epss = column(5, "I")
    percentile = column(6, "H")
    flags = column(7, "H")

    rows = []
    year = number = 0
    for i in range(row_count):
        year += years[i]
        number += numbers[i]
        text = str(number) if number >= 10000 else str(number).zfill(4)
        rows.append({
            "cve": f"CVE-{year:04d}-{text}",
            "priority": priority[i],
            "cvss10": cvss10[i],
            "cvss_version": cvss_version[i],
            "epss": epss[i],
            "percentile": percentile[i],
            "flags": flags[i],
        })
    return rows, cols, header_size, row_count


def decode_names_bin(path):
    """names.bin as the line numbers of scores.bin's rows."""
    blob = Path(path).read_bytes()
    fmt, row_count, header_size = struct.unpack_from("<III", blob, 0)
    assert fmt == export_module.FORMAT
    offset, length = struct.unpack_from("<II", blob, 12)
    assert header_size == 20 and length == 4 * row_count
    return struct.unpack_from(f"<{row_count}I", blob, offset)


def find_typed(index, stem, suffix):
    """The name of one file of the set by its stem and its ending:
    ("names", ".txt") finds names.<hash>.txt and never names.<hash>.bin,
    which `find` alone cannot tell apart."""
    for name in index["files"]:
        if name.startswith(stem + ".") and name.endswith(suffix):
            return name
    raise AssertionError(f"no {stem}{suffix} file in {sorted(index['files'])}")


def read_names_txt(out, index):
    """names.txt as a list of (vendor, product) pairs; an empty side of
    a line is None, the null of the format."""
    text = read_text(out, find_typed(index, "names", ".txt"))
    pairs = []
    for line in text.split("\n"):
        if not line:
            continue
        vendor, _sep, product = line.partition("\t")
        pairs.append((vendor or None, product or None))
    return pairs


def decode_weakness(path):
    blob = Path(path).read_bytes()
    fmt, row_count, header_size = struct.unpack_from("<III", blob, 0)
    assert fmt == export_module.FORMAT
    offset, length = struct.unpack_from("<II", blob, 12)
    assert header_size == 20 and length == 4 * row_count
    return struct.unpack_from(f"<{row_count}I", blob, offset)


def load_index(out):
    return json.loads((Path(out) / "index.json").read_text(encoding="utf-8"))


def read_text(out, name):
    return (Path(out) / name).read_text(encoding="utf-8")


def read_json(out, name):
    return json.loads(read_text(out, name))


def find(index, stem):
    for name in index["files"]:
        if name.startswith(stem + "."):
            return name
    raise AssertionError(f"no {stem} file in {sorted(index['files'])}")


def split_hash_name(name):
    """("scores.<hash>.bin" -> ("scores", <hash>, ".bin")); cases.json
    and index.json have no hash and are not passed here."""
    stem, dot, ext = name.rpartition(".")
    assert dot, name
    hash_stem, dot, hash_part = stem.rpartition(".")
    assert dot, name
    return hash_stem, hash_part, dot + ext


# ---------------------------------------------------------------- fixtures

@pytest.fixture(scope="module")
def snapshot(tmp_path_factory):
    data = tmp_path_factory.mktemp("data")
    build_snapshot(data)
    return data


@pytest.fixture(scope="module")
def exported(snapshot):
    """The shared export: built once, read by most tests."""
    out = snapshot / "out"
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    lib.export(out)
    return out


# ---------------------------------------------------------------- the index

def test_index_shape(exported):
    index = load_index(exported)
    assert set(index) == {
        "format", "built_at", "environment_version", "epss_date",
        "kev_version", "counts", "defaults", "limits", "notice", "files",
    }
    assert index["format"] == 2
    assert index["built_at"] == "2026-12-22T00:00:00Z"
    # the environment version: the sha256 of the served environment data,
    # the same text the environment file's name and the ETag carry
    assert index["environment_version"] == environment.version(
        environment.served(environment.load_environment())
    )
    assert index["epss_date"] == "2026-12-21"
    assert index["kev_version"] == "2026.12.18"
    assert index["counts"] == {"cves": 8, "epss": 6, "kev": 1, "products": 2,
                               "without_products": 4}  # 8, 3 named, 1 rejected
    assert index["defaults"] == {
        "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3,
    }
    assert index["limits"] == {"max_cves": 10000}
    assert index["notice"] == service.NVD_NOTICE


def test_defaults_are_the_defaults_whatever_the_settings(snapshot, tmp_path):
    # the operator's THREAT_* thresholds do not change the files
    lib = Library(Settings(
        data_dir=snapshot, auto_refresh=False,
        cvss_threshold=9.0, epss_threshold=0.9, cvss_version=4,
    ))
    out = tmp_path / "out"
    lib.export(out)
    index = load_index(out)
    assert index["defaults"] == {
        "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3,
    }
    rows, _cols, _header, _count = decode_scores(out / find(index, "scores"))
    by_id = {row["cve"]: row for row in rows}
    # 7.0 with 0.1: P2 at the defaults, and it stays P2 in the file
    assert by_id["CVE-2026-0003"]["priority"] == PRIORITY_CODES["P2"]


def test_files_map_matches_the_disk(exported):
    index = load_index(exported)
    on_disk = sorted(
        path.relative_to(exported).as_posix()
        for path in Path(exported).rglob("*")
        if path.is_file()
        and path.name != "index.json"
        and not path.name.endswith(".gz")  # the sidecars are not listed
    )
    assert sorted(index["files"]) == on_disk
    for name, entry in index["files"].items():
        data = (Path(exported) / name).read_bytes()
        assert entry["bytes"] == len(data)
        assert entry["sha256"] == hashlib.sha256(data).hexdigest()


def test_gzip_sidecars(exported):
    # every file over 1 KB has a .gz beside it that decodes to the file,
    # and no file of 1 KB or less has one; the sidecars are not listed
    index = load_index(exported)
    sidecars = 0
    for name, entry in index["files"].items():
        data = (Path(exported) / name).read_bytes()
        sidecar = Path(exported) / (name + ".gz")
        if entry["bytes"] > 1024:
            assert sidecar.is_file(), name
            assert gzip.decompress(sidecar.read_bytes()) == data, name
            sidecars += 1
        else:
            assert not sidecar.exists(), name
    assert sidecars > 0
    # no sidecar stands for a file the index does not list; index.json
    # is the one file the index does not list itself
    listed = set(index["files"])
    for path in Path(exported).rglob("*.gz"):
        stem = path.relative_to(exported).as_posix()[: -len(".gz")]
        assert stem in listed or stem == "index.json", stem


def test_every_file_name_carries_its_hash(exported):
    index = load_index(exported)
    checked = 0
    for name, entry in index["files"].items():
        if name == "cases.json":
            continue  # cases.json keeps its plain name, by the task
        _stem, hash_part, _ext = split_hash_name(name)
        assert len(hash_part) == 16, name
        int(hash_part, 16)  # it is hex
        assert hash_part == entry["sha256"][:16], name
        checked += 1
    assert checked == len(index["files"]) - 1
    # the two plain names are exactly those two
    assert "index.json" not in index["files"]


# ---------------------------------------------------------------- scores.bin

def test_scores_header_and_offsets(exported):
    index = load_index(exported)
    path = Path(exported) / find(index, "scores")
    rows, cols, header_size, row_count = decode_scores(path)
    assert header_size == 76  # three numbers, then 8 columns
    widths = [4, 4, 1, 2, 1, 4, 2, 2]
    offset = header_size
    for i, (col_offset, length) in enumerate(cols):
        assert col_offset == offset
        assert length == row_count * widths[i]
        offset += length
    assert path.stat().st_size == offset  # nothing after the last column


def test_every_cve_once_in_order(exported):
    index = load_index(exported)
    rows, _cols, _header, row_count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    assert row_count == 8
    ids = [row["cve"] for row in rows]
    assert ids == sorted(row[0] for row in CVE_ROWS)
    assert len(set(ids)) == len(ids)  # each once
    # the padded number and the plain one both come back right
    assert "CVE-2026-0002" in ids
    assert "CVE-2026-12345" in ids


def test_scores_columns(exported):
    index = load_index(exported)
    rows, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    by_id = {row["cve"]: row for row in rows}

    kev = by_id["CVE-2021-44228"]
    assert kev["priority"] == PRIORITY_CODES["P1+"]
    assert kev["cvss10"] == 98
    assert kev["cvss_version"] == 31
    # EPSS times 100,000, exact; the percentile times 10,000, rounded
    assert kev["epss"] == round(0.97322 * 100000) == 97322
    assert kev["percentile"] == round(0.97322 * 10000) == 9732
    assert kev["flags"] & FLAG_KEV

    p1 = by_id["CVE-2026-0002"]
    assert p1["priority"] == PRIORITY_CODES["P1"]
    assert p1["epss"] == 50000
    assert p1["percentile"] == 5000

    p2 = by_id["CVE-2026-0003"]
    assert p2["priority"] == PRIORITY_CODES["P2"]
    assert p2["cvss10"] == 70

    unscored = by_id["CVE-2026-0004"]
    assert unscored["priority"] == UNSCORED
    assert unscored["cvss10"] == 0 and unscored["cvss_version"] == 0
    assert unscored["epss"] == EPSS100000_MISSING
    assert unscored["percentile"] == PERCENTILE_MISSING
    assert unscored["flags"] & FLAG_NO_SCORE
    # the CISA defaults stand in for the missing vector, and say so
    assert unscored["flags"] & FLAG_EST_AUTOMATABLE
    assert unscored["flags"] & FLAG_EST_IMPACT
    assert not unscored["flags"] & FLAG_AUTOMATABLE  # the default: no
    assert unscored["flags"] & FLAG_IMPACT_TOTAL    # the default: total

    rejected = by_id["CVE-2026-0005"]
    assert rejected["flags"] & FLAG_REJECTED
    assert rejected["priority"] == PRIORITY_CODES["P1"]  # scored as it is

    v2 = by_id["CVE-2026-0006"]
    assert v2["priority"] == PRIORITY_CODES["P4"]
    assert v2["cvss_version"] == 2  # a V2-only CVE keeps its version
    assert v2["cvss10"] == 50

    no_epss = by_id["CVE-2026-0007"]
    assert no_epss["priority"] == UNSCORED  # missing EPSS is Unscored
    assert no_epss["epss"] == EPSS100000_MISSING
    assert no_epss["percentile"] == PERCENTILE_MISSING
    assert no_epss["cvss10"] == 80
    assert no_epss["cvss_version"] == 31
    assert not no_epss["flags"] & FLAG_NO_SCORE  # it has a CVSS


def test_ranking_from_files_equals_lib_score(exported, snapshot):
    index = load_index(exported)
    rows, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    by_id = {row["cve"]: row for row in rows}
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    ids = [row[0] for row in CVE_ROWS]
    answer = lib.score(cves=ids)
    for result in answer["results"]:
        row = by_id[result["cve"]]
        code = PRIORITY_CODES.get(result["priority"], UNSCORED)
        assert row["priority"] == code, result["cve"]
        epss = result["epss"]["score"] if result["epss"] else None
        assert row["epss"] == (
            EPSS100000_MISSING if epss is None else round(epss * 100000)
        )
        percentile = (
            result["epss"]["percentile"] if result["epss"] else None
        )
        assert row["percentile"] == (
            PERCENTILE_MISSING if percentile is None
            else round(percentile * 10000)
        )

    # the page's own ranking: priority, then EPSS high to low, then id
    def page_key(row):
        missing = row["epss"] == EPSS100000_MISSING
        value = 0.0 if missing else row["epss"] / 100000.0
        return (row["priority"], missing, -value, row["cve"])

    def api_key(result):
        order = service.PRIORITY_ORDER.index(result["priority"])
        epss = result["epss"]["score"] if result["epss"] else None
        return (
            order, epss is None,
            -(epss if epss is not None else 0.0), result["cve"],
        )

    from_files = sorted(rows, key=page_key)
    from_api = sorted(answer["results"], key=api_key)
    assert [row["cve"] for row in from_files] == [
        result["cve"] for result in from_api
    ]


# ---------------------------------------------------------------- weakness.bin

def test_weakness_matches_the_facts(exported):
    index = load_index(exported)
    scores, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    cwes = decode_weakness(Path(exported) / find(index, "weakness"))
    assert len(cwes) == len(scores)
    by_id = {row["cve"]: cwe for row, cwe in zip(scores, cwes)}
    assert by_id["CVE-2021-44228"] == 502  # the weakness fact
    for cve_id, cwe in by_id.items():
        if cve_id != "CVE-2021-44228":
            assert cwe == 0


# ---------------------------------------------------------------- names and kev.json

def test_names_txt_and_bin(exported):
    index = load_index(exported)
    # the fixture's eight CVEs: seven different pairs (the KEV one under
    # KEV's vendorProject and product, the values a Result carries) and
    # one CVE that knows neither
    pairs = read_names_txt(exported, index)
    assert pairs == [
        ("Apache", "Log4j"),
        ("f5", "nginx"),
        ("git", "git"),
        ("microsoft", "windows_server_2019"),
        ("old", "thing"),
        ("php", "php"),
        ("rejected", "stuff"),
    ]
    rows, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    numbers = decode_names_bin(
        Path(exported) / find_typed(index, "names", ".bin")
    )
    assert len(numbers) == len(rows)
    by_id = {row["cve"]: number for row, number in zip(rows, numbers)}
    assert by_id["CVE-2026-0004"] == NAME_MISSING  # knows neither
    for cve_id, expected in [
        ("CVE-2021-44228", ("Apache", "Log4j")),
        ("CVE-2026-0002", ("microsoft", "windows_server_2019")),
        ("CVE-2026-0003", ("git", "git")),
        ("CVE-2026-0005", ("rejected", "stuff")),
        ("CVE-2026-0006", ("php", "php")),
        ("CVE-2026-0007", ("f5", "nginx")),
        ("CVE-2026-12345", ("old", "thing")),
    ]:
        number = by_id[cve_id]
        assert number != NAME_MISSING
        assert pairs[number] == expected
    # the lines are sorted, one per different pair, no header, UTF-8
    text = read_text(exported, find_typed(index, "names", ".txt"))
    assert text.endswith("\n")
    lines = text.splitlines()
    assert lines == sorted(lines)
    assert len(lines) == len(set(lines)) == len(pairs)


def test_kev_json(exported):
    index = load_index(exported)
    content = read_json(exported, find_typed(index, "kev", ".json"))
    # exactly the CVEs with the KEV bit, with the content of the kev of
    # a Result: added, due, ransomware, name
    assert list(content) == ["CVE-2021-44228"]
    assert content["CVE-2021-44228"] == {
        "added": "2021-11-30", "due": "2022-01-01",
        "ransomware": False, "name": "Log4Shell",
    }
    rows, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    flagged = {row["cve"] for row in rows if row["flags"] & FLAG_KEV}
    assert flagged == set(content)


def test_awaiting_analysis_status(tmp_path):
    # a CVE whose status is "awaiting analysis" carries the awaiting bit
    # (256); the status of a row: rejected (bit 64), else awaiting
    # analysis (bit 256), else ok
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    store.insert_cves(conn, [
        {
            "id": "CVE-2026-0101", "feed_year": 2026,
            "status": "awaiting analysis",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "Received, not analysed yet.",
            "metrics": None, "kev_added": None,
        },
        {
            "id": "CVE-2026-0102", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A plain one.", "metrics": None, "kev_added": None,
        },
    ])
    store.set_meta_many(conn, {
        "built_at": "2026-12-22T00:00:00Z", "epss_date": None,
        "kev_version": None, "cve_count": "2",
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
    })
    conn.close()
    (data / "current.txt").write_text(db_file.name, encoding="utf-8")

    lib = Library(Settings(data_dir=data, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    index = load_index(out)
    rows, _cols, _header, _count = decode_scores(
        Path(out) / find(index, "scores")
    )
    by_id = {row["cve"]: row for row in rows}
    awaiting = by_id["CVE-2026-0101"]
    assert awaiting["flags"] & FLAG_AWAITING
    assert not awaiting["flags"] & FLAG_REJECTED
    assert not by_id["CVE-2026-0102"]["flags"] & FLAG_AWAITING
    # and the API answers the same statuses
    answer = lib.score(cves=["CVE-2026-0101", "CVE-2026-0102"])
    statuses = {row["cve"]: row["status"] for row in answer["results"]}
    assert statuses == {
        "CVE-2026-0101": "awaiting analysis", "CVE-2026-0102": "ok",
    }


def test_odd_rows_do_not_stop_the_export(tmp_path):
    # Task 36: one odd record must never stop every later export. A row
    # whose id the format cannot give back is skipped and counted; a row
    # whose score is unusable (NaN) is skipped and counted too. The export
    # completes, the read-back check passes, and the clean rows are all
    # there.
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    store.insert_cves(conn, [
        {
            # a padded number below 10000: the format would rebuild the
            # id as CVE-2026-0012, so the row cannot be held
            "id": "CVE-2026-00012", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A padded number.", "metrics": None,
            "kev_added": None,
        },
        {
            # a NaN score: the files cannot hold it
            "id": "CVE-2026-0202", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A NaN score.",
            "metrics": json.dumps({"cvssMetricV31": [{
                "source": "nvd@nist.gov", "type": "Primary",
                "cvssData": {
                    "version": "3.1", "vectorString": VECTOR_DIRECT,
                    "baseScore": float("nan"),
                },
            }]}),
            "kev_added": None,
        },
        {
            "id": "CVE-2026-0203", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A clean one.",
            "metrics": metrics_v3(7.0, VECTOR_CLICK),
            "kev_added": None,
        },
    ])
    store.set_meta_many(conn, {
        "built_at": "2026-12-22T00:00:00Z", "epss_date": None,
        "kev_version": None, "cve_count": "3",
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
    })
    conn.close()
    (data / "current.txt").write_text(db_file.name, encoding="utf-8")

    lib = Library(Settings(data_dir=data, auto_refresh=False))
    out = tmp_path / "out"
    logs = []
    lib.export(out, log=logs.append)  # this must not raise

    index = load_index(out)
    rows, _cols, _header, _count = decode_scores(
        Path(out) / find(index, "scores")
    )
    assert [row["cve"] for row in rows] == ["CVE-2026-0203"]
    assert rows[0]["cvss10"] == 70  # 7.0, the clean row is exact
    # the skips are counted in the log, and no CVE id goes into it
    assert any(
        "skipped 1 rows with wrong ids" in line
        and "1 rows with unusable scores" in line
        for line in logs
    )
    # the c/ part holds the clean row alone
    part = read_json(out, find(index, "c/000"))
    assert [entry["cve"] for entry in part["cves"]] == ["CVE-2026-0203"]


def test_percentile_ties_round_to_even(tmp_path):
    # the percentile is the stored value times 10,000, rounded, halves
    # to even: a fifth-decimal tie goes to the even side, as
    # docs/data-files.md pins it (the real snapshot holds 19,090 ties)
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    store.insert_cves(conn, [
        {
            "id": "CVE-2026-0201", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A tie up.", "metrics": None, "kev_added": None,
        },
        {
            "id": "CVE-2026-0202", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A tie down.", "metrics": None, "kev_added": None,
        },
    ])
    store.replace_epss(conn, [
        ("CVE-2026-0201", 0.5, 0.91255),  # 9125.5 -> 9126, the even side
        ("CVE-2026-0202", 0.5, 0.88585),  # 8858.5 -> 8858, the even side
    ])
    store.set_meta_many(conn, {
        "built_at": "2026-12-22T00:00:00Z", "epss_date": None,
        "kev_version": None, "cve_count": "2",
        "schema_version": store.SCHEMA_VERSION, "partial": "false",
    })
    conn.close()
    (data / "current.txt").write_text(db_file.name, encoding="utf-8")
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    index = load_index(out)
    rows, _cols, _header, _count = decode_scores(
        Path(out) / find(index, "scores")
    )
    by_id = {row["cve"]: row for row in rows}
    assert by_id["CVE-2026-0201"]["percentile"] == 9126
    assert by_id["CVE-2026-0202"]["percentile"] == 8858
    assert by_id["CVE-2026-0201"]["epss"] == 50000


def test_the_readback_check_stops_the_export(snapshot, tmp_path, monkeypatch):
    # the check inside the export: 2,000 rows (every row of the fixture)
    # read back from the written files must give the library's answers;
    # when one does not, the export stops with an error and the old set
    # keeps its place. The severity of a row is worked out from the score
    # by the format's rule; here that rule is made wrong on purpose.
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)  # a good set first
    good_index = (out / "index.json").read_bytes()

    def wrong_severity(version_code, score):
        return "LOW"

    monkeypatch.setattr(export_module, "_severity_of", wrong_severity)
    with pytest.raises(export_module.ExportError):
        lib.export(out)
    # the old set is untouched and nothing half-built is left
    assert (out / "index.json").read_bytes() == good_index
    assert not any(
        path.name.endswith((".part", ".part.gz"))
        for path in out.rglob("*")
    )
    assert not any(
        path.name.startswith("out.tmp-") for path in tmp_path.iterdir()
    )


def test_an_old_format_set_is_replaced(snapshot, tmp_path):
    # task 44: an older folder with format 1 is replaced at the next
    # export; nothing reads it as format 2. The swap writes a new folder
    # in place of the old one; the in-place write answers a format 2
    # index and keeps the old bytes only as the previous generation.
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    old_index = json.dumps({
        "format": 1, "files": {
            "scores.0123456789abcdef.bin": {"bytes": 4, "sha256": "0" * 64},
        },
    })

    swapped = tmp_path / "swapped"
    swapped.mkdir()
    (swapped / "index.json").write_text(old_index, encoding="utf-8")
    (swapped / "scores.0123456789abcdef.bin").write_bytes(b"\x01\x00\x00\x00")
    (swapped / "stray.txt").write_text("old set", encoding="utf-8")
    lib.export(swapped)
    index = read_json(swapped, "index.json")
    assert index["format"] == 2
    assert not (swapped / "scores.0123456789abcdef.bin").exists()
    assert not (swapped / "stray.txt").exists()
    assert find_typed(index, "names", ".txt")  # the new files are there

    served = tmp_path / "served"
    served.mkdir()
    (served / "index.json").write_text(old_index, encoding="utf-8")
    lib.export_in_place(served)
    index = read_json(served, "index.json")
    assert index["format"] == 2
    assert "scores.0123456789abcdef.bin" not in index["files"]
    # the old format-1 bytes are not named by today's index: they stay
    # only as the previous generation, per the in-place rule
    prev = read_json(served, "index.prev.json")
    assert "scores.0123456789abcdef.bin" in prev["files"]


# ---------------------------------------------------------------- products

def test_products_txt(exported, snapshot):
    index = load_index(exported)
    text = read_text(exported, find(index, "products"))
    lines = text.splitlines()
    conn = store.open_read(snapshot / "threat-20261222T000000Z.db")
    table = {
        row[0]: row[1]
        for row in conn.execute("SELECT id, cves FROM products ORDER BY id")
    }
    conn.close()
    assert [line.split("\t")[0] for line in lines] == sorted(table)
    for line in lines:
        product_id, count = line.split("\t")
        assert int(count) == table[product_id]


def test_p_buckets_hold_every_product_once(exported):
    index = load_index(exported)
    seen = {}
    row_shape = {"cve", "version", "version_update", "start", "start_incl",
                 "end", "end_incl", "platform"}
    for name in index["files"]:
        if not name.startswith("p/"):
            continue
        bucket = name.split("/")[1].split(".")[0]
        content = read_json(exported, name)
        for product_id, rows in content.items():
            assert product_id not in seen  # one place only
            seen[product_id] = bucket
            # the bucket is the first two hex of the product's sha1
            assert bucket == hashlib.sha1(
                product_id.encode("utf-8")
            ).hexdigest()[:2]
            assert rows
            for row in rows:
                assert set(row) == row_shape
                assert isinstance(row["start_incl"], bool)
                assert isinstance(row["end_incl"], bool)
                assert isinstance(row["platform"], bool)
    assert sorted(seen) == ["apache:log4j", "f5:nginx"]


def test_lookup_from_files_equals_lib_lookup(exported, snapshot):
    index = load_index(exported)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    systems = [{
        "ref": "t1",
        "products": ["f5:nginx", "apache:log4j"],
        "version": "2.14.1",
    }]
    answer = lib.lookup(systems=systems)
    system = answer["systems"][0]

    # the same lookup worked out from the files, with the library's own
    # functions: judge every row of the two products, merge per CVE, and
    # leave the rejected ones out through the flag of scores.bin
    scores, _cols, _header, _count = decode_scores(
        Path(exported) / find(index, "scores")
    )
    rejected = {
        row["cve"] for row in scores if row["flags"] & FLAG_REJECTED
    }
    best = {}
    for product_id in systems[0]["products"]:
        bucket = hashlib.sha1(
            product_id.encode("utf-8")
        ).hexdigest()[:2]
        for row in read_json(exported, find(index, f"p/{bucket}"))[product_id]:
            judgement = versions.judge(
                row, versions.normalize_version("2.14.1")
            )
            cve_id = row["cve"]
            current = best.get(cve_id)
            best[cve_id] = (
                judgement if current is None
                else versions.better(current, judgement)
            )

    affected = sorted(
        cve_id for cve_id, judgement in best.items()
        if judgement.verdict == versions.AFFECTED and cve_id not in rejected
    )
    maybe = sorted(
        cve_id for cve_id, judgement in best.items()
        if judgement.verdict == versions.MAYBE and cve_id not in rejected
    )
    assert affected == sorted(entry["cve"] for entry in system["affected"])
    assert maybe == sorted(entry["cve"] for entry in system["maybe"])
    # the fixed_in of the range row comes out the same
    fixes = {entry["cve"]: entry["fixed_in"] for entry in system["affected"]}
    file_fixes = {cve_id: best[cve_id].fixed_in for cve_id in affected}
    assert file_fixes == fixes
    assert fixes["CVE-2021-44228"] == "2.15.0"
    # the rejected CVE is out everywhere, the platform one a maybe
    named = {entry["cve"] for entry in system["affected"] + system["maybe"]}
    assert "CVE-2026-0005" not in named
    assert system["maybe"][0]["cve"] == "CVE-2026-0003"
    assert system["maybe"][0]["why"] == "platform"


# ---------------------------------------------------------------- the c/ parts

def test_c_parts_match_the_details(exported, snapshot):
    index = load_index(exported)
    parts = [name for name in index["files"] if name.startswith("c/")]
    assert len(parts) == 1  # eight CVEs, one part
    content = read_json(exported, parts[0])
    assert set(content) == {"cves"}
    entries = {entry["cve"]: entry for entry in content["cves"]}
    assert sorted(entries) == sorted(row[0] for row in CVE_ROWS)

    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    detail = lib.cve("CVE-2021-44228")
    entry = entries["CVE-2021-44228"]
    assert set(entry) == {
        "cve", "description", "cvss", "reason", "kev", "extra", "records",
        "published", "vendor", "product",
    }
    assert entry["description"] == detail["description"]
    assert entry["cvss"] == detail["cvss"]  # the contract's shape
    assert entry["reason"] == detail["reason"]
    # the entry carries published, vendor and product as in a Result:
    # KEV's vendorProject/product win over the CPE-derived values
    assert entry["published"] == detail["published"]
    assert entry["vendor"] == detail["vendor"] == "Apache"
    assert entry["product"] == detail["product"] == "Log4j"
    assert entry["kev"] == {
        "added": detail["kev"]["added"], "due": detail["kev"]["due"],
        "ransomware": detail["kev"]["ransomware"],
        "name": detail["kev"]["name"],
        "vendor_project": "Apache", "product": "Log4j",
    }
    assert entry["extra"]["custom.weakness"] == "CWE-502"
    assert entry["extra"]["custom.note"] == "a note"
    assert entry["records"] == {
        "packages": [["maven", "org.apache.logging.log4j:log4j-core"]]
    }

    # the rejected one is there too, with its own data
    rejected = entries["CVE-2026-0005"]
    assert rejected["description"].startswith("REJECTED")
    assert rejected["kev"] is None


# ---------------------------------------------------------------- the answers

def test_operation_files_are_the_answers(exported, snapshot):
    index = load_index(exported)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    for period in ("week", "month", "year"):
        name = find(index, f"overview-{period}")
        assert read_json(exported, name) == lib.overview(period)
    assert read_json(exported, find(index, "environment")) == lib.environment()
    assert read_json(exported, find(index, "sources")) == lib.sources()


def test_overview_files_for_a_snapshot_without_the_table(tmp_path):
    # a snapshot whose stored overviews are gone: the files are computed
    # once, and they are the same answers the library computes
    data = tmp_path / "data"
    build_snapshot(data)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    try:
        conn.execute("DROP TABLE overview")
        conn.commit()
    finally:
        conn.close()
    out = tmp_path / "out"
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    lib.export(out)
    index = load_index(out)
    places, does = overview.from_environment(environment.load_environment())
    conn = store.open_read(db_file)
    try:
        for period in ("week", "month", "year"):
            answer = read_json(out, find(index, f"overview-{period}"))
            assert answer == overview.compute_period(
                conn, period, places=places, does=does
            )
    finally:
        conn.close()


# ---------------------------------------------------------------- cases.json

def test_cases_counts_and_shape(exported):
    cases = read_json(exported, "cases.json")
    assert cases["format"] == 1
    assert cases["seed"] == export_cases.SEED
    priorities = cases["priorities"]
    assert priorities["cvss_threshold"] == 6.0
    assert priorities["epss_threshold"] == 0.2
    assert len(priorities["cases"]) == 2000
    versions_cases = cases["versions"]
    assert len(versions_cases["comparisons"]) == 1000
    assert len(versions_cases["judgements"]) == 1000
    updates = cases["updates"]
    assert len(updates["cases"]) == 300
    for case in priorities["cases"][:3]:
        assert set(case) == {"kev", "attacked", "cvss", "epss",
                             "priority", "reason"}
    for case in versions_cases["comparisons"][:3]:
        assert set(case) == {"a", "b", "result"}
    for case in versions_cases["judgements"][:3]:
        assert set(case) == {"version", "row", "verdict", "why", "fixed_in",
                             "last_affected"}
        assert set(case["row"]) == {
            "version", "version_update", "start", "start_incl",
            "end", "end_incl", "platform",
        }
    for case in updates["cases"][:3]:
        assert set(case) == {"version", "rows", "update", "near"}
        for row in case["rows"]:
            assert set(row) == {
                "cve", "version", "version_update", "start", "start_incl",
                "end", "end_incl", "platform",
            }


def test_cases_expected_answers_hold(exported):
    # every expected answer, worked out again with the library that
    # serves the data today
    cases = read_json(exported, "cases.json")
    for case in cases["priorities"]["cases"]:
        priority, reason = prioritize(
            case["kev"], case["attacked"], case["cvss"], case["epss"],
            cvss_threshold=6.0, epss_threshold=0.2,
        )
        assert (priority, reason) == (case["priority"], case["reason"])
    for case in cases["versions"]["comparisons"]:
        assert versions.compare_versions(case["a"], case["b"]) \
            == case["result"]
    for case in cases["versions"]["judgements"]:
        judgement = versions.judge(
            case["row"], versions.normalize_version(case["version"])
        )
        assert judgement.verdict == case["verdict"]
        assert judgement.why == case["why"]
        assert judgement.fixed_in == case["fixed_in"]
        assert judgement.last_affected == case["last_affected"]
    for case in cases["updates"]["cases"]:
        rows_by_cve = {}
        for row in case["rows"]:
            rows_by_cve.setdefault(row["cve"], []).append(row)
        update, near, _repaired = service._repair_from_rows(
            rows_by_cve, len(rows_by_cve),
            versions.normalize_version(case["version"]),
        )
        assert update == case["update"]
        assert near == case["near"]
        if update is not None:
            assert update["repairs"] + update["maybe"] <= update["of"]


def test_cases_are_deterministic(exported, snapshot, tmp_path):
    # the same snapshot gives the same file
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out-again"
    lib.export(out)
    assert (out / "cases.json").read_bytes() \
        == (Path(exported) / "cases.json").read_bytes()


def test_the_odd_ones_come_first(exported):
    cases = read_json(exported, "cases.json")
    odd_pairs = set(export_cases._ODD_COMPARISONS)
    first = cases["versions"]["comparisons"][0]
    assert (first["a"], first["b"]) in odd_pairs
    # the structural judgements come first too
    structural_rows = {
        json.dumps(export_cases._judgement_case(row, version)["row"],
                   sort_keys=True)
        for row, version in export_cases._STRUCTURAL_JUDGEMENTS
    }
    shown = cases["versions"]["judgements"][
        :len(export_cases._STRUCTURAL_JUDGEMENTS)
    ]
    for case in shown:
        assert json.dumps(case["row"], sort_keys=True) in structural_rows


# ------------------------------------------- a lookup from the files alone

# The plain Python below answers a lookup from the exported files only,
# with no library lookup: it reads the p/ bucket, judges the rows, merges
# them, leaves the rejected out, and works out the update and the near.
# It is the page's view of the files, and the test proves it agrees with
# Library.lookup for every product of the fixture snapshot and five
# versions each.

_FLAG_REJECTED = 64


def _plain_normalize(text):
    """normalize_version in plain Python: trimmed, empty is None, a
    leading v before a digit is removed."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text:
        return None
    if text[0] in "vV" and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    return text


def _plain_compare(a, b):
    """compare_versions in plain Python: -1, 0 or 1, or None. The odd
    texts the fixture holds compare the same as the library's."""
    if not isinstance(a, str) or not isinstance(b, str):
        return None
    a, b = a.strip(), b.strip()
    if a in ("", "*", "-") or b in ("", "*", "-"):
        return None
    if a == b:
        return 0
    # the fixture's versions are plain dotted numbers; compare by parts
    ta = [t for t in re.split(r"[._+\-~()]+", a) if t]
    tb = [t for t in re.split(r"[._+\-~()]+", b) if t]
    n = max(len(ta), len(tb))
    ta += ["0"] * (n - len(ta))
    tb += ["0"] * (n - len(tb))
    for x, y in zip(ta, tb):
        if x == y:
            continue
        try:
            nx, ny = int(x), int(y)
        except ValueError:
            return None
        if nx != ny:
            return -1 if nx < ny else 1
    return 0


def _plain_judge(row, version):
    """judge in plain Python, for the shapes the fixture holds: an exact
    version, a range, every version, none, a platform. Returns (verdict,
    why, fixed_in, last_affected); why is set for a maybe only."""
    text = _plain_normalize(version)
    if row.get("platform"):
        return "maybe", "platform", None, None
    start = row.get("start")
    end = row.get("end")
    if start or end:
        inside = None
        if text is None:
            inside = None
        else:
            low = True
            if start:
                found = _plain_compare(text, start)
                if found is None:
                    low = None
                elif row.get("start_incl"):
                    low = found >= 0
                else:
                    low = found > 0
            high = True
            if end:
                found = _plain_compare(text, end)
                if found is None:
                    high = None
                elif row.get("end_incl"):
                    high = found <= 0
                else:
                    high = found < 0
            if low is False or high is False:
                inside = False
            elif low is None or high is None:
                inside = None
            else:
                inside = True
        if inside is False:
            return "no", None, None, None
        if inside is None:
            return "maybe", "version", None, None
        fixed = None
        last = None
        if end and not row.get("end_incl"):
            found = _plain_compare(text, end) if text else None
            if found is not None and found == -1:
                fixed = end
        elif end and row.get("end_incl"):
            found = _plain_compare(text, end) if text else None
            if found is not None and found <= 0:
                last = end
        return "affected", None, fixed, last
    # no range: the version field decides
    field = (row.get("version") or "").strip()
    if field in ("", "*"):
        return "affected", None, None, None
    if field == "-":
        return "maybe", "version", None, None
    if text is None:
        return "maybe", "version", None, None
    found = _plain_compare(text, field)
    if found is None:
        return "maybe", "version", None, None
    if found == 0:
        return "affected", None, None, None
    return "no", None, None, None


def _plain_better(a, b):
    """better in plain Python: affected beats maybe, maybe beats no; of
    two maybes the reason order decides (the fixture has one reason);
    the smaller fixed_in wins, the larger last_affected wins."""
    rank = {"no": 0, "maybe": 1, "affected": 2}
    if rank[b[0]] > rank[a[0]]:
        return b
    if rank[b[0]] < rank[a[0]]:
        return a
    # same verdict: keep the smaller fixed_in, the larger last_affected
    fixed = a[2]
    if b[2] is not None:
        if fixed is None:
            fixed = b[2]
        else:
            found = _plain_compare(b[2], fixed)
            if found is not None and found < 0:
                fixed = b[2]
    last = a[3]
    if b[3] is not None:
        if last is None:
            last = b[3]
        else:
            found = _plain_compare(b[3], last)
            if found is not None and found > 0:
                last = b[3]
    return (a[0], a[1], fixed, last)


def _plain_lookup(out, product_id, version):
    """The answer of a lookup for one product and one version, from the
    files only: the rows, the verdicts, the update and the near."""
    index = read_json(out, "index.json")
    bucket = hashlib.sha1(product_id.encode("utf-8")).hexdigest()[:2]
    name = find(index, f"p/{bucket}")
    data = read_json(out, name)
    rows = data.get(product_id, [])
    score_rows = decode_scores(Path(out) / find(index, "scores"))[0]
    scores = {row["cve"]: row for row in score_rows}

    text = _plain_normalize(version)
    best = {}
    for row in rows:
        verdict, why, fixed, last = _plain_judge(row, text)
        cve_id = row["cve"]
        current = best.get(cve_id)
        best[cve_id] = (
            (verdict, why, fixed, last) if current is None
            else _plain_better(current, (verdict, why, fixed, last))
        )
    affected = []
    maybe = []
    not_affected = 0
    for cve_id, (verdict, why, fixed, last) in best.items():
        row = scores.get(cve_id)
        if row and (row["flags"] & _FLAG_REJECTED):
            continue  # rejected, left out everywhere
        if verdict == "affected":
            # only one bound is set, the fix when there is one, else the
            # last affected version, as the library sets it
            if fixed:
                affected.append({"cve": cve_id, "fixed_in": fixed,
                                 "last_affected": None})
            else:
                affected.append({"cve": cve_id, "fixed_in": None,
                                 "last_affected": last})
        elif verdict == "maybe":
            maybe.append({"cve": cve_id, "why": why,
                          "fixed_in": fixed})
        else:
            not_affected += 1

    # the update and the near, in plain Python. A CVE is repaired by a
    # version when judging that version against every row of the CVE gives
    # "no"; a "maybe" there is not a repair. The candidates are the ends of
    # the affected CVEs' rows above the version; the near, only those in the
    # system's version line. The fixture is small, so every candidate is
    # judged row by row.
    affected_ids = [entry["cve"] for entry in affected]
    rows_by_cve = {}
    for row in rows:
        rows_by_cve.setdefault(row["cve"], []).append(row)

    def judge_cve(cve_id, cand_text, later_than):
        best = None
        for row in rows_by_cve[cve_id]:
            judged = row
            if (
                later_than
                and (row.get("end") or "") == cand_text
                and row.get("end_incl")
            ):
                judged = dict(row)
                judged["end_incl"] = 0
            tup = _plain_judge(judged, cand_text)
            best = tup if best is None else _plain_better(best, tup)
        return best[0] if best is not None else "no"

    cand_set = set()
    for cve_id in affected_ids:
        for row in rows_by_cve[cve_id]:
            end = (row.get("end") or "").strip()
            if not end:
                continue
            if text is not None and _plain_compare(end, text) != 1:
                continue
            cand_set.add((end, bool(row.get("end_incl"))))
    candidates = sorted(cand_set)

    def better_answer(a, b):
        # a, b are (repairs, maybe, version, later_than); True when a wins:
        # more repairs, then fewer maybes, then the lower version
        if a[0] != b[0]:
            return a[0] > b[0]
        if a[1] != b[1]:
            return a[1] < b[1]
        found = _plain_compare(a[2], b[2])
        if found is not None and found != 0:
            return found < 0
        return (not a[3]) and b[3]

    def pick(cand_list):
        best = None
        for cand_ver, later_than in cand_list:
            repairs = 0
            maybe = 0
            for cve_id in affected_ids:
                verdict = judge_cve(cve_id, cand_ver, later_than)
                if verdict == "no":
                    repairs += 1
                elif verdict == "maybe":
                    maybe += 1
            if repairs == 0:
                continue
            answer = (repairs, maybe, cand_ver, later_than)
            if best is None or better_answer(answer, best):
                best = answer
        if best is None:
            return None
        repairs, maybe, cand_ver, later_than = best
        return {"version": cand_ver, "later_than": later_than,
                "repairs": repairs, "maybe": maybe, "of": len(affected_ids)}

    update = pick(candidates)

    near = None
    if text is not None:
        in_line = [(b, lt) for b, lt in candidates if _same_line(b, text)]
        near = pick(in_line)
        if near is not None and update is not None:
            if (
                _plain_compare(near["version"], update["version"]) == 0
                and near["later_than"] == update["later_than"]
            ):
                near = None

    return {
        "not_affected": not_affected,
        "update": update,
        "near": near,
        "affected": affected,
        "maybe": maybe,
    }


def _same_line(bound, version):
    """same_version_line in plain Python: the line is three numbers for a
    four number build, two otherwise, one for a lone major."""
    def tokens(text):
        return [t for t in re.split(r"[._+\-~()]+", text.strip()) if t]

    def width(text):
        n = len(tokens(text))
        if n >= 4:
            return 3
        if n >= 2:
            return 2
        return 1

    def line(text, w):
        return ".".join(tokens(text)[:w])

    w = width(version)
    a = line(bound, w)
    b = line(version, w)
    if not a or not b:
        return False
    return _plain_compare(a, b) == 0


def test_a_lookup_from_the_files_alone_matches_the_library(exported):
    """A lookup answered from the exported files only, in plain Python,
    agrees with Library.lookup for every product of the fixture snapshot
    and five versions each."""
    index = read_json(exported, "index.json")
    products = [
        line.split("\t")[0]
        for line in read_text(exported, find(index, "products")).splitlines()
        if line
    ]
    assert len(products) >= 2  # the fixture has two products

    lib = Library(Settings(data_dir=exported.parent, auto_refresh=False))
    versions = ["1.0", "2.14.1", "2.15.0", "9.9.9", None]
    checked = 0
    for product_id in products:
        for version in versions:
            systems = [{"ref": "t1", "products": [product_id],
                        "version": version}]
            answer = lib.lookup(systems=systems)
            system = answer["systems"][0]
            plain = _plain_lookup(exported, product_id, version)
            assert system["not_affected"] == plain["not_affected"], \
                (product_id, version)
            assert system["update"] == plain["update"], (product_id, version)
            assert system["near"] == plain["near"], (product_id, version)
            assert [(e["cve"], e["fixed_in"], e["last_affected"])
                    for e in system["affected"]] == \
                   [(e["cve"], e["fixed_in"], e["last_affected"])
                    for e in plain["affected"]], (product_id, version)
            assert [(e["cve"], e["why"], e["fixed_in"])
                    for e in system["maybe"]] == \
                   [(e["cve"], e["why"], e["fixed_in"])
                    for e in plain["maybe"]], (product_id, version)
            checked += 1
    assert checked == len(products) * len(versions)


# ---------------------------------------------------------------- the swap

def test_the_swap_keeps_an_old_set(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    first_index = read_json(out, "index.json")
    lib.export(out)
    siblings = sorted(
        path.name for path in tmp_path.iterdir()
        if path.name.startswith("out.old-")
    )
    assert len(siblings) == 1
    old = tmp_path / siblings[0]
    assert read_json(old, "index.json") == first_index
    assert not any(
        path.name.startswith("out.tmp-") for path in tmp_path.iterdir()
    )
    # the new set is complete
    index = read_json(out, "index.json")
    for name in index["files"]:
        assert (out / name).is_file()


def test_the_sweep_deletes_what_is_older_than_a_day(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    old_set = tmp_path / "out.old-20200101000000000000"
    old_set.mkdir()
    (old_set / "index.json").write_text("{}", encoding="utf-8")
    past = 1_577_836_800  # 2020-01-01
    os.utime(old_set, (past, past))
    young = tmp_path / "out.old-20991231000000000000"
    young.mkdir()
    lib.export(out)
    assert not old_set.exists()
    assert young.exists()  # kept: younger than a day


def test_the_sweep_uses_the_stamp_in_the_folder_name(snapshot, tmp_path):
    # the age comes from the time stamp in the name, not the mtime: an
    # old stamp is gone even with a fresh mtime, and a fresh stamp stays
    # even with an old one (task 34: deleted at once or never)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    past = 1_577_836_800  # 2020-01-01
    old_stamp = tmp_path / "out.old-20200101000000000000"
    old_stamp.mkdir()
    os.utime(old_stamp, None)  # a fresh mtime, an old stamp
    young_stamp = tmp_path / "out.old-20991231000000000000"
    young_stamp.mkdir()
    os.utime(young_stamp, (past, past))  # an old mtime, a fresh stamp
    lib.export(out)
    assert not old_stamp.exists()
    assert young_stamp.exists()


def test_the_in_place_write_sweeps_too(snapshot, tmp_path):
    # both ways of writing sweep: the in-place one deletes the old
    # siblings as well, by the stamp in their names
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    lib.export_in_place(out)
    old = tmp_path / "served.old-20200101000000000000"
    old.mkdir()
    (old / "index.json").write_text("{}", encoding="utf-8")
    young = tmp_path / "served.tmp-20991231000000000000-7"
    young.mkdir()
    lib.export_in_place(out)
    assert not old.exists()
    assert young.exists()  # kept: younger than a day


def test_the_fallback_writes_in_place(snapshot, tmp_path, monkeypatch):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)  # the folder exists now; the swap must fail
    real_rename = Path.rename

    def blocked_rename(self, target):
        raise OSError("the file is open")

    monkeypatch.setattr(Path, "rename", blocked_rename)
    try:
        summary = lib.export(out)
    finally:
        monkeypatch.setattr(Path, "rename", real_rename)
    assert summary["files"] > 10
    index = read_json(out, "index.json")
    for name in index["files"]:
        assert (out / name).is_file()
    assert not any(
        path.name.startswith("out.tmp-") for path in tmp_path.iterdir()
    )


# ---------------------------------------------------------------- the edges

def test_export_wrong_type(snapshot):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    for bad in (5, None, "", "   ", [], object()):
        with pytest.raises(LibraryError) as excinfo:
            lib.export(bad)
        assert excinfo.value.code == "validation"


def test_export_without_a_snapshot(tmp_path):
    lib = Library(Settings(data_dir=tmp_path / "empty", auto_refresh=False))
    with pytest.raises(LibraryError) as excinfo:
        lib.export(tmp_path / "out")
    assert excinfo.value.code == "no_data"


# ---------------------------------------------------------------- in place

def test_in_place_first_export(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    summary = lib.export_in_place(out)
    assert summary["files"] > 10
    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    for name, entry in index["files"].items():
        data = (out / name).read_bytes()
        assert entry["bytes"] == len(data), name
        assert entry["sha256"] == hashlib.sha256(data).hexdigest(), name
    assert not (out / "index.prev.json").exists()  # nothing before it
    # no temporary file is left behind
    assert not any(
        path.name.endswith((".part", ".part.gz"))
        for path in out.rglob("*")
    )
    # index.json carries its sidecar too, when it is over 1 KB
    raw = (out / "index.json").read_bytes()
    if len(raw) > 1024:
        assert gzip.decompress((out / "index.json.gz").read_bytes()) == raw


def test_in_place_matches_the_swap_mode(snapshot, tmp_path):
    # the same set, written the other way: the same bytes under the names
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    served = tmp_path / "served"
    swapped = tmp_path / "swapped"
    lib.export_in_place(served)
    lib.export(swapped)
    in_place_index = json.loads(
        (served / "index.json").read_text(encoding="utf-8")
    )
    swap_index = json.loads(
        (swapped / "index.json").read_text(encoding="utf-8")
    )
    assert in_place_index["files"] == swap_index["files"]
    assert (served / "cases.json").read_bytes() \
        == (swapped / "cases.json").read_bytes()


def test_in_place_second_export_keeps_the_previous(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    lib.export_in_place(out)
    first_index = (out / "index.json").read_bytes()
    first_names = set(json.loads(first_index)["files"])
    first_scores = next(
        name for name in first_names if name.startswith("scores.")
    )

    # a new CVE makes a new set: the names carry new hashes
    db_file = snapshot / "threat-20261222T000000Z.db"
    conn = sqlite3.connect(db_file)
    try:
        store.insert_cves(conn, [{
            "id": "CVE-2026-0009", "feed_year": 2026, "status": "ok",
            "published": "2026-12-21T10:00:00Z", "modified": None,
            "vendor": "new", "product": "thing",
            "description": "One more.", "metrics": None, "kev_added": None,
        }])
        conn.commit()
    finally:
        conn.close()
    summary = lib.export_in_place(out)
    assert summary["files"] > 10

    # the index of today is the one before, byte for byte
    assert (out / "index.prev.json").read_bytes() == first_index
    prev_names = set(json.loads((out / "index.prev.json").read_text(
        encoding="utf-8"))["files"])
    assert prev_names == first_names
    # the previous set is still on disk: a page that opened before the
    # change still gets its files
    for name in first_names:
        assert (out / name).is_file(), name
        assert (out / (name + ".gz")).is_file() or entry_small(out, name)
    # the new index names the new set, and the new CVE is in it
    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    assert index["counts"]["cves"] == 9
    assert set(index["files"]) != first_names
    # nothing half-built or unnamed is left
    assert not any(
        path.name.endswith((".part", ".part.gz"))
        for path in out.rglob("*")
    )


def entry_small(out, name):
    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    prev = json.loads((out / "index.prev.json").read_text(encoding="utf-8"))
    entry = prev["files"].get(name)
    return entry is None or entry["bytes"] <= 1024


def test_in_place_deletes_what_no_index_names(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    lib.export_in_place(out)
    stray = out / "stray.0123456789abcdef.json"
    stray.write_text("{}", encoding="utf-8")
    stray_gz = out / "stray.0123456789abcdef.json.gz"
    stray_gz.write_bytes(b"not a gzip file, just bytes to delete")
    old_dir = out / "p" / "zz"
    old_dir.mkdir()
    (old_dir / "dead.beefdeadbeef.json").write_text("{}", encoding="utf-8")
    lib.export_in_place(out)
    assert not stray.exists()
    assert not stray_gz.exists()
    assert not (old_dir / "dead.beefdeadbeef.json").exists()


def test_in_place_with_an_open_file(snapshot, tmp_path):
    # the Windows case a folder swap cannot do: a file of the old set is
    # open (a page reading it) while the new set goes in. The export
    # never renames the folder; it writes the new names beside and
    # replaces index.json, so the open handle goes on reading its bytes.
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    lib.export_in_place(out)
    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    scores_name = next(
        name for name in index["files"] if name.startswith("scores.")
    )
    scores_bytes = (out / scores_name).read_bytes()

    handle = open(out / scores_name, "rb")  # a page holds it open
    try:
        # a new set under the same snapshot: the same content, the same
        # names; the rename over an open file must not break the export
        summary = lib.export_in_place(out)
        assert summary["files"] > 10
        # the open handle still reads the bytes it opened with
        assert handle.read() == scores_bytes
        # and the new index is in place
        new_index = json.loads((out / "index.json").read_text(encoding="utf-8"))
        assert new_index["files"] == index["files"]
    finally:
        handle.close()


def test_in_place_interrupted_leaves_nothing_half_built(snapshot, tmp_path,
                                                        monkeypatch):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    lib.export_in_place(out)
    good_index = (out / "index.json").read_bytes()

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt("the plug is pulled")

    monkeypatch.setattr(export_module, "_write_products", interrupted)
    with pytest.raises(KeyboardInterrupt):
        lib.export_in_place(out)
    # no temporary file anywhere, and the old set is untouched
    assert not any(
        path.name.endswith((".part", ".part.gz"))
        for path in out.rglob("*")
    )
    assert (out / "index.json").read_bytes() == good_index


def test_in_place_wrong_type_and_no_snapshot(tmp_path):
    lib = Library(Settings(data_dir=tmp_path / "data", auto_refresh=False))
    for bad in (5, None, "", [], object()):
        with pytest.raises(LibraryError) as excinfo:
            lib.export_in_place(bad)
        assert excinfo.value.code == "validation"
    with pytest.raises(LibraryError) as excinfo:
        lib.export_in_place(tmp_path / "out")
    assert excinfo.value.code == "no_data"


def test_only_public_data_in_the_files(exported, snapshot):
    # no path, no setting, no machine name: the data folder and the export
    # folder appear in no file
    forbidden = [str(snapshot), str(exported), snapshot.name,
                 "threat-20261222T000000Z"]
    for path in Path(exported).rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for needle in forbidden:
            assert needle not in text, (path.name, needle)


# ------------------------------------------------------------- public sources

def test_the_export_holds_no_private_source(tmp_path):
    # A CSV file under custom/ carries recognisable words in its file
    # name, its column names and its values. None of those words may
    # reach any exported file, packed or not: the export takes only the
    # public sources. The local API still shows the source and its value,
    # and a public source (a manifest like a shipped plugin's) still goes
    # into the export.
    data = tmp_path / "data"
    build_snapshot(data)
    custom = data / "custom"
    custom.mkdir()
    (custom / "Secretprojectfile.csv").write_text(
        "cve,Privatecolq\nCVE-2021-44228,Hiddenvalueq\n", encoding="utf-8"
    )
    db_file = data / "threat-20261222T000000Z.db"

    # the CSV goes through the real runner, so its manifest is the real
    # one; the public source is written the way a shipped plugin writes it
    conn = sqlite3.connect(db_file)
    try:
        runner.run_plugin_phase(
            conn, data_dir=data, cache_dir=data / "cache", prev_path=None,
            years_built=[], session=FakeSession({}),
            log=lambda message: None, built_at="2026-12-22T00:00:00Z",
        )
        manifest = json.dumps({
            "id": "publicprobe", "name": "Publicprobe", "description": "",
            "url": None, "licence": "", "version": 1, "public": True,
            "metrics": [
                {"id": "probe", "label": "Probe", "type": "text",
                 "help": "", "scale": None, "values": []},
            ],
        }, separators=(",", ":"))
        store.set_source_row(conn, "publicprobe", manifest, 1, "ok",
                             "2026-12-22T00:00:00Z", 1, None)
        nums = store.register_source_metrics(
            conn, "publicprobe", {"probe": "text"}
        )
        conn.execute(
            "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
            ("CVE-2021-44228", nums["probe"], "Publicprobevalue"),
        )
        conn.commit()
    finally:
        conn.close()

    out = tmp_path / "out"
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    lib.export(out)

    # the local API still shows every source, the private one included
    answer = lib.sources()
    shown = {entry["id"] for entry in answer["sources"]}
    assert "csv_secretprojectfile" in shown
    assert "publicprobe" in shown

    # every exported file, as bytes, packed sidecars unpacked: none of
    # the private words is in any of them, and the public value is
    words = [b"secretprojectfile", b"privatecolq", b"hiddenvalueq"]
    kept = False
    for path in out.rglob("*"):
        if not path.is_file():
            continue
        blob = path.read_bytes()
        candidates = [blob]
        if path.suffix == ".gz":
            candidates.append(gzip.decompress(blob))
        for candidate in candidates:
            lowered = candidate.lower()
            for word in words:
                assert word not in lowered, (path.name, word)
            kept = kept or b"publicprobevalue" in lowered
    assert kept, "the public source's value never reached the export"


def test_cli_export(snapshot, tmp_path, capsys):
    # one run through the real command line: python -m ...
    out = tmp_path / "cli-out"
    result = subprocess.run(
        [sys.executable, "-m", "cveque_lib", "export", str(out),
         "--data-dir", str(snapshot)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout.strip().splitlines()[-1])
    assert summary["folder"] == str(out)
    assert (out / "index.json").is_file()


def test_cli_export_without_a_snapshot(tmp_path, capsys):
    # the same wiring, in process: exit 1, one safe line, no paths
    from cveque_lib.__main__ import main

    code = main(["export", str(tmp_path / "out2"),
                 "--data-dir", str(tmp_path / "nothing")])
    assert code == 1
    captured = capsys.readouterr()
    assert "export failed" in captured.err
    assert str(tmp_path / "nothing") not in captured.err  # no path out
    assert not (tmp_path / "out2" / "index.json").exists()