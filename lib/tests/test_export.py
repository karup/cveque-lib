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

import functools
import gzip
import hashlib
import importlib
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
FLAG_EXPLOIT = 512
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
    # by fact, never by name. The manifest is public: the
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


def test_exploit_bit_with_the_other_bits(tmp_path):
    # the exploit fact is bit 512 of scores.bin, set when the
    # exploit fact is true, alongside the other fact bits; a CVE the fact
    # is null for has no bit, and the priorities stay what they are
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    store.insert_cves(conn, [
        {
            "id": "CVE-2026-0001", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "KEV and a public exploit.",
            "metrics": metrics_v3(9.8, VECTOR_DIRECT), "kev_added": None,
        },
        {
            "id": "CVE-2026-0002", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "A public exploit, not in KEV.",
            "metrics": metrics_v3(9.8, VECTOR_DIRECT), "kev_added": None,
        },
        {
            "id": "CVE-2026-0003", "feed_year": 2026, "status": "ok",
            "published": "2026-12-20T10:00:00Z", "modified": None,
            "vendor": "some", "product": "thing",
            "description": "No exploit known.",
            "metrics": metrics_v3(9.8, VECTOR_DIRECT), "kev_added": None,
        },
    ])
    store.replace_kev(conn, [{
        "id": "CVE-2026-0001", "added": "2026-12-01", "due": "2026-12-15",
        "ransomware": 0, "name": "a known exploited one",
    }])
    # a public source whose metric answers the exploit fact
    manifest = json.dumps({
        "id": "custom", "name": "Custom", "description": "", "url": None,
        "licence": "", "version": 1, "public": True,
        "metrics": [{"id": "exploit_public", "label": "Exploit public",
                     "type": "flag", "help": "", "fact": "exploit"}],
        "records": [],
    })
    store.set_source_row(conn, "custom", manifest, 1, "ok",
                         "2026-12-22T00:00:00Z", 0, None)
    nums = store.register_source_metrics(
        conn, "custom", {"exploit_public": None}
    )
    for cve_id in ("CVE-2026-0001", "CVE-2026-0002"):
        conn.execute(
            "INSERT INTO source_values (cve, metric, value) VALUES (?,?,?)",
            (cve_id, nums["exploit_public"], 1),
        )
    store.set_meta_many(conn, {
        "built_at": "2026-12-22T00:00:00Z", "epss_date": None,
        "kev_version": None, "cve_count": "3",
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
    # the exploit bit (512) sits with the other fact bits of a KEV CVE
    one = by_id["CVE-2026-0001"]["flags"]
    assert one & FLAG_EXPLOIT
    assert one & FLAG_KEV
    assert one & FLAG_AUTOMATABLE
    assert one & FLAG_NETWORK
    assert one & FLAG_IMPACT_TOTAL
    # not in KEV, but the exploit bit is there with the vector facts
    two = by_id["CVE-2026-0002"]["flags"]
    assert two & FLAG_EXPLOIT
    assert not two & FLAG_KEV
    assert two & FLAG_AUTOMATABLE
    # no exploit value: no bit, the others still worked out
    three = by_id["CVE-2026-0003"]["flags"]
    assert not three & FLAG_EXPLOIT
    assert three & FLAG_AUTOMATABLE


def test_odd_rows_do_not_stop_the_export(tmp_path):
    # one odd record must never stop every later export. A row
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
    # an older folder with format 1 is replaced at the next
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
    lib.export(swapped)
    index = read_json(swapped, "index.json")
    assert index["format"] == 2
    assert not (swapped / "scores.0123456789abcdef.bin").exists()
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
    # the environment file is the served body GET /environment answers,
    # unchanged, plus the joined groups with the CVEs of each
    env_file = read_json(exported, find(index, "environment"))
    served = lib.environment()
    assert {key: env_file[key] for key in served} == served
    assert set(env_file) == set(served) | {"joined"}
    joined = env_file["joined"]
    assert joined["version"] == 1
    assert isinstance(joined["joined"], list) and joined["joined"]
    for group in joined["joined"]:
        assert "same" in group or "see" in group
        assert isinstance(group.get("cves"), int)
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


def test_overview_files_for_an_old_stored_answer(tmp_path):
    # a snapshot whose stored overviews come from before the product
    # field: their first entries carry no "product" key. The export
    # computes the answers again instead of writing the old ones.
    data = tmp_path / "data"
    build_snapshot(data)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    try:
        env_data = environment.load_environment()
        places, does = overview.from_environment(env_data)
        answers = overview.build_overviews(conn, places=places, does=does)
        # strip the product field from every first entry: the shape the
        # snapshot held before the field existed
        for period, answer in answers.items():
            for entry in answer["first"]:
                del entry["product"]
            store.store_overview(conn, period, answer)
        conn.commit()
    finally:
        conn.close()
    out = tmp_path / "out"
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    lib.export(out)
    index = load_index(out)
    for period in ("week", "month", "year"):
        answer = read_json(out, find(index, f"overview-{period}"))
        assert answer["first"], "the fixture has first entries to fix"
        assert all("product" in entry for entry in answer["first"])


def test_overview_files_for_an_old_answer_without_next(tmp_path):
    # a stored answer without the "next" key is old, even with no first
    # entries: the export computes the answers again instead of writing
    # the old ones, and the files carry the new keys
    data = tmp_path / "data"
    build_snapshot(data)
    db_file = data / "threat-20261222T000000Z.db"
    conn = store.connect_new(db_file)
    try:
        env_data = environment.load_environment()
        places, does = overview.from_environment(env_data)
        answers = overview.build_overviews(conn, places=places, does=does)
        # drop the "next" keys: the shape the snapshot held before they
        # existed
        for period, answer in answers.items():
            answer.pop("next")
            answer.pop("next_total")
            store.store_overview(conn, period, answer)
        conn.commit()
    finally:
        conn.close()
    out = tmp_path / "out"
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    lib.export(out)
    index = load_index(out)
    for period in ("week", "month", "year"):
        answer = read_json(out, find(index, f"overview-{period}"))
        assert "next" in answer
        assert "next_total" in answer
        assert answer["first"], "the fixture has first entries"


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
        # the update and the near carry the own counts too, so
        # another reader can test its own walk and own counts with them
        for advice in (case["update"], case["near"]):
            if advice is not None:
                assert set(advice) == {
                    "version", "later_than", "repairs", "maybe", "of",
                    "own", "own_urgent",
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


def test_the_search_cases_file_is_valid():
    """The shipped search cases the export copies into cases.json: every
    case is a word with a first entry, an any list, or no honest answer
    with a why."""
    data = json.loads(
        export_cases._SEARCH_CASES.read_text(encoding="utf-8")
    )
    cases = data["cases"]
    assert cases, "the search cases are empty"
    for case in cases:
        assert isinstance(case["word"], str) and case["word"]
        if "any" in case:
            assert case["any"]
        else:
            assert case["first"] is None or isinstance(case["first"], str)
            if case["first"] is None:
                assert case.get("why")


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


def _plain_other_numbering(text, limit):
    """other_numbering in plain Python: True when the first numbers of the
    two texts do not belong together (a small-numbered version of two
    numbers against a first number of 1000 or more, or one whole number of
    1000 or more against such a version)."""
    if not isinstance(text, str) or not isinstance(limit, str):
        return False

    def tokens(value):
        return [t for t in re.split(r"[._+\-~()]+", value) if t]

    def numbering(value):
        toks = tokens(value)
        if not toks:
            return None, 0
        first = int(toks[0]) if toks[0].isdigit() else None
        return first, sum(1 for t in toks if t.isdigit())

    t_tokens = tokens(text)
    t_first, t_count = numbering(text)
    l_first, l_count = numbering(limit)
    if t_first is None or l_first is None:
        return False
    if t_first < 1000 and t_count >= 2 and l_first >= 1000:
        return True
    if (len(t_tokens) == 1 and t_first >= 1000
            and l_first < 1000 and l_count >= 2):
        return True
    return False


def _plain_foreign_numbering(candidate, version):
    """foreign_numbering in plain Python: True when the candidate carries a
    whole number of 1000 or more at a place where the version carries a
    whole number below 100 (another product's numbering). A place the
    version does not reach counts for none."""
    if not isinstance(candidate, str) or not isinstance(version, str):
        return False

    def tokens(value):
        return [t for t in re.split(r"[._+\-~()]+", value) if t]

    def number(token):
        return int(token) if token.isdigit() else None

    c_tokens = tokens(candidate)
    v_tokens = tokens(version)
    for i, token in enumerate(c_tokens):
        if i >= len(v_tokens):
            break  # the version is shorter: its missing places count for none
        num = number(token)
        if num is None or num < 1000:
            continue
        own = number(v_tokens[i])
        if own is not None and own < 100:
            return True
    return False


def _plain_order(a, b):
    """A total order on two version texts for the plain answer: the
    semantic order, and texts that cannot be compared fall back to a plain
    text order, so the sort stays total and never raises."""
    found = _plain_compare(a, b)
    if found is not None:
        return found
    return (a > b) - (a < b)


_VERSION_KEY = functools.cmp_to_key(_plain_order)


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
    # the affected CVEs' rows above the version; a "later than" candidate is
    # judged at the next real version too and the worse of the two
    # judgements is the answer. The walk moves the answer up its line while
    # the data allows; among equal candidates the lowest version wins (the
    # own tie-break is gone). The fixture is small, so every
    # candidate is judged
    # row by row.
    affected_ids = [entry["cve"] for entry in affected]
    rejected_ids = {
        cve_id for cve_id, row in scores.items()
        if row["flags"] & _FLAG_REJECTED
    }
    all_rows_by_cve = {}
    for row in rows:
        all_rows_by_cve.setdefault(row["cve"], []).append(row)
    # the affected CVEs' rows, and every CVE's rows with the rejected left
    # out: the walk and the own counts read the latter
    rows_by_cve = {
        cve_id: all_rows_by_cve[cve_id] for cve_id in affected_ids
        if cve_id in all_rows_by_cve
    }
    own_rows = {
        cve_id: rws for cve_id, rws in all_rows_by_cve.items()
        if cve_id not in rejected_ids
    }
    # the version texts these rows name anywhere, the rejected rows
    # included, as the library reads them before it filters
    all_texts = set()
    for rws in all_rows_by_cve.values():
        for row in rws:
            for field in ("version", "start", "end"):
                value = (row.get(field) or "").strip()
                if value and value not in ("", "*", "-"):
                    all_texts.add(value)

    def past_row(row, at):
        """The row as judged for a version just past `at`: an inclusive end
        at `at` no longer holds it, an excluding start at it does."""
        end = (row.get("end") or "").strip()
        start = (row.get("start") or "").strip()
        flip_end = bool(row.get("end_incl")) and end \
            and _plain_compare(at, end) == 0
        flip_start = not row.get("start_incl") and start \
            and _plain_compare(at, start) == 0
        if not (flip_end or flip_start):
            return row
        judged = dict(row)
        if flip_end:
            judged["end_incl"] = 0
        if flip_start:
            judged["start_incl"] = 1
        return judged

    def judge_at(cve_rows, at, past):
        """(repairs, maybe, ids) over these CVEs judged at `at`, a CVE
        repaired when every one of its rows says "no"; `past` judges a
        version just past `at`."""
        repairs = 0
        maybe = 0
        ids = set()
        for cve_id, rws in cve_rows.items():
            best = None
            for row in rws:
                judged = past_row(row, at) if past else row
                tup = _plain_judge(judged, at)
                best = tup if best is None else _plain_better(best, tup)
            verdict = best[0] if best is not None else "no"
            if verdict == "no":
                repairs += 1
                ids.add(cve_id)
            elif verdict == "maybe":
                maybe += 1
        return repairs, maybe, ids

    def worse_pair(a, b):
        """The worse of two (repairs, maybe) judgements: the fewer repairs,
        with its maybes; of two with the same repairs, the more maybes."""
        if b[0] < a[0] or (b[0] == a[0] and b[1] > a[1]):
            return b
        return a

    def judge_candidate(cve_rows, cand, later, nxt):
        """The judgment of one candidate: a "later than" candidate with a
        next real version is the worse of the two judgements ("just past"
        and the real version), and a CVE is repaired only when both say
        so."""
        if not later:
            return judge_at(cve_rows, cand, False)
        rep, may, ids = judge_at(cve_rows, cand, True)
        if nxt is None:
            return rep, may, ids
        rep_n, may_n, ids_n = judge_at(cve_rows, nxt, False)
        rep, may = worse_pair((rep, may), (rep_n, may_n))
        return rep, may, ids & ids_n

    def next_real(above):
        """The lowest version text above `above` that the rows of these
        products name anywhere, in the same numbering as the system's
        version, or None when there is none."""
        best = None
        for t in all_texts:
            if _plain_compare(t, above) != 1:
                continue
            if text is not None and _plain_other_numbering(t, text):
                continue
            if best is None or _plain_compare(t, best) == -1:
                best = t
        return best

    def affected_at(at, past):
        """{cve: rows} of the CVEs of these products that judge affected at
        `at`, the certain ones: a CVE is affected when any of its rows
        is."""
        out = {}
        for cve_id, rws in own_rows.items():
            for row in rws:
                judged = past_row(row, at) if past else row
                if _plain_judge(judged, at)[0] == "affected":
                    out[cve_id] = rws
                    break
        return out

    def candidates_of(cve_rows, above):
        """The candidate versions of these CVEs' rows: the ends above
        `above` in the same numbering; an exclusive end is a candidate at
        that version, an inclusive end just past it."""
        excl = set()
        incl = set()
        for rws in cve_rows.values():
            for row in rws:
                end = (row.get("end") or "").strip()
                if not end:
                    continue
                if above is not None:
                    if _plain_compare(end, above) != 1:
                        continue
                    if _plain_other_numbering(end, above):
                        continue
                (incl if row.get("end_incl") else excl).add(end)
        return sorted(excl, key=_VERSION_KEY), sorted(incl, key=_VERSION_KEY)

    def lower_version(version, later, other_version, other_later):
        """True when (version, later_than) is the lower of the two by the
        answer's order: the lowest version, and of one version the
        candidate at it beats the one just past it."""
        found = _plain_compare(version, other_version)
        if found is not None and found != 0:
            return found < 0
        if found == 0:
            return (not later) and bool(other_later)
        return False

    def pick_tier(cand_list):
        """The best of one set of candidates: the most repairs, with equal
        repairs the fewest maybes, then the lowest version (the own
        tie-break is gone, the walk weighs the own CVEs)."""
        scored = []
        for cand, later in cand_list:
            nxt = next_real(cand) if later else None
            rep, may, _ids = judge_candidate(rows_by_cve, cand, later, nxt)
            if rep == 0:
                continue
            scored.append((rep, may, cand, later, nxt))
        if not scored:
            return None
        top_rep = max(item[0] for item in scored)
        tied = [item for item in scored if item[0] == top_rep]
        top_may = min(item[1] for item in tied)
        tied = [item for item in tied if item[1] == top_may]
        best = tied[0]
        for item in tied[1:]:
            if lower_version(item[2], item[3], best[2], best[3]):
                best = item
        return best

    def walk(chosen, line, follow):
        """The slow walk: the CVEs that affect the advised version, their
        candidates in the line, the one that repairs the most of them, and
        the guard; at most 8 steps, a candidate seen before stops it."""
        rep, may, cand, later, nxt = chosen
        seen = {(cand, later)}
        for _ in range(8):
            if later:
                eff, past = (nxt, False) if nxt else (cand, True)
            else:
                eff, past = cand, False
            affected = affected_at(eff, past)
            if not affected:
                break
            excl, incl = candidates_of(affected, eff)
            cands = [(v, False) for v in excl] + [(v, True) for v in incl]
            cands = [
                (v, l) for v, l in cands
                if _same_line(v, line)
                and not (text is not None
                         and _plain_foreign_numbering(v, text))
            ]
            if not cands:
                break
            scored = []
            for v, l in cands:
                nxt_v = next_real(v) if l else None
                r2, m2, _ids = judge_candidate(affected, v, l, nxt_v)
                scored.append((r2, m2, v, l, nxt_v))
            top_rep = max(item[0] for item in scored)
            top_may = min(item[1] for item in scored if item[0] == top_rep)
            top = [item for item in scored
                   if item[0] == top_rep and item[1] == top_may]
            step = top[0]
            for item in top[1:]:
                if lower_version(item[2], item[3], step[2], step[3]):
                    step = item
            # the guard: the step must still repair at least `rep` of the
            # first CVEs, with no more maybes
            g_rep, g_may, _ids = judge_candidate(
                rows_by_cve, step[2], step[3], step[4]
            )
            if g_rep < rep or g_may > may:
                break
            if (step[2], step[3]) in seen:
                break
            seen.add((step[2], step[3]))
            rep, may = g_rep, g_may
            cand, later, nxt = step[2], step[3], step[4]
            if follow:
                line = cand
        return (rep, may, cand, later, nxt)

    def final_answer(chosen):
        rep, may, cand, later, nxt = chosen
        answer = {"version": cand, "later_than": later, "repairs": rep,
                  "maybe": may, "of": len(affected_ids),
                  "own": None, "own_urgent": None}
        if later and nxt is None:
            return answer  # no real version: own stays null
        eff, past = (nxt, False) if later else (cand, False)
        own_ids = affected_at(eff, past)
        answer["own"] = len(own_ids)
        answer["own_urgent"] = sum(
            1 for cve_id in own_ids
            if scores.get(cve_id, {}).get("priority") in (0, 1)
        )
        return answer

    update = None
    near = None
    if affected_ids:
        excl, incl = candidates_of(rows_by_cve, text)
        # an inclusive end is a real version: a candidate at itself too
        excl = sorted(set(excl) | set(incl), key=_VERSION_KEY)
        cand_list = [(v, False) for v in excl] + [(v, True) for v in incl]
        normal = [
            (v, l) for v, l in cand_list
            if not (text is not None and _plain_foreign_numbering(v, text))
        ]
        foreign = [
            (v, l) for v, l in cand_list
            if text is not None and _plain_foreign_numbering(v, text)
        ]
        chosen = pick_tier(normal)
        if chosen is None:
            chosen = pick_tier(foreign)
        update = None if chosen is None else walk(chosen, chosen[2], True)

        if text is not None:
            near_list = [(v, l) for v, l in cand_list if _same_line(v, text)]
            near_normal = [
                (v, l) for v, l in near_list
                if not _plain_foreign_numbering(v, text)
            ]
            near_foreign = [
                (v, l) for v, l in near_list
                if _plain_foreign_numbering(v, text)
            ]
            near_chosen = pick_tier(near_normal)
            if near_chosen is None:
                near_chosen = pick_tier(near_foreign)
            near = (None if near_chosen is None
                    else walk(near_chosen, text, False))

        if (
            near is not None
            and update is not None
            and _plain_compare(near[2], update[2]) == 0
            and near[3] == update[3]
        ):
            near = None

    update = None if update is None else final_answer(update)
    near = None if near is None else final_answer(near)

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
    # the sweep deletes an .old-* folder only when its content
    # is ours, so the old set carries an index.json of our format
    (old_set / "index.json").write_text(
        json.dumps({"format": 2, "files": {}}), encoding="utf-8"
    )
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
    # even with an old one (deleted at once or never)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    past = 1_577_836_800  # 2020-01-01
    old_stamp = tmp_path / "out.old-20200101000000000000"
    old_stamp.mkdir()
    # the content must be ours too, so the old set carries an
    # index.json of our format
    (old_stamp / "index.json").write_text(
        json.dumps({"format": 2, "files": {}}), encoding="utf-8"
    )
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
    # the sweep deletes an .old-* folder only when its content
    # is ours, so the old set carries an index.json of our format
    (old / "index.json").write_text(
        json.dumps({"format": 2, "files": {}}), encoding="utf-8"
    )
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


# ------------------------------------------------- the folder
# The export writes only into a folder that is its own: a new one, an
# empty one, or one that holds nothing but its own set. Every other
# folder is refused before anything is written or renamed, and the sweep
# deletes only folders whose content is ours.

def _folder_state(folder):
    """{relative name: bytes or None for a folder}, for the byte-for-byte
    comparison of a refused folder."""
    state = {}
    for path in sorted(Path(folder).rglob("*"), key=str):
        rel = path.relative_to(folder).as_posix()
        state[rel] = path.read_bytes() if path.is_file() else None
    return state


def test_a_folder_with_thesis_survives_the_export(snapshot, tmp_path):
    # a folder that holds other files is refused before anything
    # is written or renamed; it stays byte for byte as it was, now and a
    # day later (the refusal does not depend on the clock)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    out.mkdir()
    thesis = out / "thesis.docx"
    thesis.write_bytes(b"my thesis, do not touch")
    before = _folder_state(out)
    with pytest.raises(LibraryError) as exc_info:
        lib.export(out)
    assert exc_info.value.message == export_module.OTHER_FILES_MESSAGE
    # byte for byte as it was, and nothing written beside it
    assert _folder_state(out) == before
    assert not [p for p in tmp_path.iterdir()
                if p.name.startswith("out.") and p != out]
    # a day later: refused again, the thesis still there
    with pytest.raises(LibraryError):
        lib.export(out)
    assert thesis.read_bytes() == b"my thesis, do not touch"


def test_the_sweep_keeps_a_folder_that_is_not_ours(snapshot, tmp_path):
    # the sweep deletes an .old-* folder older than a day only
    # when its content is ours; a folder holding other files stays
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    old = tmp_path / "out.old-20200101000000000000"
    old.mkdir()
    (old / "thesis.docx").write_bytes(b"my thesis, do not touch")
    past = 1_577_836_800  # 2020-01-01: older than a day by name and mtime
    os.utime(old, (past, past))
    lib.export(out)  # the sweep runs over the siblings
    assert old.exists()
    assert (old / "thesis.docx").read_bytes() == b"my thesis, do not touch"


def test_our_index_with_foreign_entries_is_refused(snapshot, tmp_path):
    # a folder that holds our index.json and entries we did not
    # write is refused too, and the message names up to three of them
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    lib.export(out)
    (out / "notes.txt").write_text("hello", encoding="utf-8")
    (out / "extra.json").write_text("{}", encoding="utf-8")
    before = _folder_state(out)
    with pytest.raises(LibraryError) as exc_info:
        lib.export(out)
    message = exc_info.value.message
    assert "notes.txt" in message
    assert "extra.json" in message
    assert _folder_state(out) == before  # nothing changed


def test_a_file_as_the_folder_is_refused(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    target = tmp_path / "not-a-folder"
    target.write_bytes(b"i am a file")
    with pytest.raises(LibraryError) as exc_info:
        lib.export(target)
    assert "file" in exc_info.value.message
    assert target.read_bytes() == b"i am a file"


def test_a_drive_root_is_refused(snapshot):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    root = Path(Path.cwd().anchor)  # "C:\\" on Windows, "/" on POSIX
    with pytest.raises(LibraryError) as exc_info:
        lib.export(root)
    assert "drive root" in exc_info.value.message


def test_the_current_folder_and_its_parents_are_refused(snapshot, tmp_path,
                                                        monkeypatch):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    work = tmp_path / "work"
    inner = work / "inner"
    inner.mkdir(parents=True)
    monkeypatch.chdir(inner)
    with pytest.raises(LibraryError) as exc_info:
        lib.export(inner)  # the current folder itself
    assert "current folder" in exc_info.value.message
    with pytest.raises(LibraryError):
        lib.export(work)  # a parent of it


def test_the_home_folder_is_refused(snapshot, tmp_path, monkeypatch):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    fake_home = tmp_path / "fakehome"
    monkeypatch.setattr(Path, "home", lambda: fake_home)
    with pytest.raises(LibraryError) as exc_info:
        lib.export(fake_home)
    assert "home folder" in exc_info.value.message


def test_a_link_to_a_folder_is_refused(snapshot, tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    real = tmp_path / "real"
    real.mkdir()
    (real / "thesis.docx").write_bytes(b"my thesis")
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks on this system")
    with pytest.raises(LibraryError) as exc_info:
        lib.export(link)
    assert "link" in exc_info.value.message
    assert (real / "thesis.docx").read_bytes() == b"my thesis"


def test_an_empty_folder_is_accepted(snapshot, tmp_path):
    # an empty folder holds nothing: the export fills it, and it is not
    # renamed to an .old-* sibling (there is nothing to keep)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "out"
    out.mkdir()
    summary = lib.export(out)
    assert summary["files"] > 10
    assert (out / "index.json").is_file()
    assert not [p for p in tmp_path.iterdir()
                if p.name.startswith("out.old-")]


def test_cli_export_refuses_a_foreign_folder(snapshot, tmp_path, capsys):
    # the command line exits 2 on a folder that is not ours, and
    # the folder stays as it was
    from cveque_lib.__main__ import main

    out = tmp_path / "out"
    out.mkdir()
    (out / "thesis.docx").write_bytes(b"my thesis")
    code = main(["export", str(out), "--data-dir", str(snapshot)])
    assert code == 2
    captured = capsys.readouterr()
    assert "holds other files" in captured.err
    assert (out / "thesis.docx").read_bytes() == b"my thesis"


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


def test_in_place_refuses_what_no_index_names(snapshot, tmp_path):
    # a file the export did not write is refused, not deleted;
    # the old set keeps serving and the foreign files stay byte for byte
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
    with pytest.raises(LibraryError) as exc_info:
        lib.export_in_place(out)
    # the message names up to three of the foreign files
    assert "stray.0123456789abcdef.json" in exc_info.value.message
    # nothing was deleted: the foreign files stay and the old set serves
    assert stray.exists()
    assert stray_gz.exists()
    assert (old_dir / "dead.beefdeadbeef.json").exists()
    index = read_json(out, "index.json")
    assert index["format"] == 2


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


@pytest.mark.parametrize("first", [True, False])
def test_an_interrupted_run_does_not_lock_the_folder(snapshot, tmp_path,
                                                     monkeypatch, first):
    # a run that stopped halfway leaves finished files no index names; they
    # are ours, so the next run goes on and clears them (a first run leaves
    # not even an index)
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    out = tmp_path / "served"
    if not first:
        lib.export_in_place(out)

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt("the plug is pulled")

    left = "scores.0123456789abcdef.bin"
    with monkeypatch.context() as patch:
        patch.setattr(export_module, "_write_products", interrupted)
        with pytest.raises(KeyboardInterrupt):
            lib.export_in_place(out)
    (out / left).write_bytes(b"from a snapshot before")
    (out / "c").mkdir(exist_ok=True)
    (out / "c" / "000.0123456789abcdef.json.gz").write_bytes(b"x")
    lib.export_in_place(out)
    assert not (out / left).exists()
    assert not (out / "c" / "000.0123456789abcdef.json.gz").exists()
    assert read_json(out, "index.json")["format"] == 2


def test_files_that_only_look_a_little_like_ours_are_refused(snapshot,
                                                             tmp_path):
    lib = Library(Settings(data_dir=snapshot, auto_refresh=False))
    for number, name in enumerate(("cases.json", "names.txt", "notes.part",
                                   "photo.0123456789abcdef.json")):
        out = tmp_path / f"mine{number}"
        out.mkdir()
        (out / name).write_text("mine", encoding="utf-8")
        with pytest.raises(LibraryError):
            lib.export_in_place(out)
        assert (out / name).read_text(encoding="utf-8") == "mine"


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

SECRET_PLUGIN_CODE = """
import cveque_lib.plugins as plugins


class SecretPlugin(plugins.Plugin):
    id = "secretprojectfile"
    name = "Secretprojectfile"
    description = ""
    metrics = (plugins.Metric("privatecolq", "Privatecolq", "text"),)

    def rows(self, ctx):
        yield "CVE-2021-44228", {"privatecolq": "Hiddenvalueq"}
"""


def test_the_export_holds_no_private_source(tmp_path, monkeypatch):
    # A plugin from others (a package.module:Class spec) carries
    # recognisable words in its id, its metric ids and its values. None of
    # those words may reach any exported file, packed or not: the export
    # takes only the public sources. The local API still shows the source
    # and its value, and a public source (a manifest like a shipped
    # plugin's) still goes into the export.
    data = tmp_path / "data"
    build_snapshot(data)
    db_file = data / "threat-20261222T000000Z.db"

    (tmp_path / "tpmod_secret.py").write_text(
        SECRET_PLUGIN_CODE, encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("THREAT_PLUGINS", "tpmod_secret:SecretPlugin")
    importlib.invalidate_caches()
    try:
        # the plugin goes through the real runner, so its manifest is the
        # real one; the public source is written the way a shipped plugin
        # writes it
        conn = sqlite3.connect(db_file)
        try:
            runner.run_plugin_phase(
                conn, cache_dir=data / "cache", prev_path=None,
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
    finally:
        sys.modules.pop("tpmod_secret", None)

    out = tmp_path / "out"
    lib = Library(Settings(data_dir=data, auto_refresh=False))
    lib.export(out)

    # the local API still shows every source, the private one included
    answer = lib.sources()
    shown = {entry["id"] for entry in answer["sources"]}
    assert "secretprojectfile" in shown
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