"""CSV files under <data dir>/custom as sources of their own.

Every custom/*.csv is a source without a setting: id "csv_<file name in
lower case, other characters as _>", name = the file name without .csv.
UTF-8 with or without BOM. The first column is "cve"; each other header is
"label" or "label:type" (default text; number, percent, date, flag). An
empty cell is no value; the last line wins for a repeated CVE. Limits:
50 MB, 20 columns, 500,000 rows.
"""

import csv
import re
from pathlib import Path

from ..service import CVE_ID_RE
from . import ID_RE, LABEL_MAX, Metric

MAX_CSV_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_CSV_COLUMNS = 20  # including the cve column
MAX_CSV_ROWS = 500_000

CSV_TYPES = ("text", "number", "percent", "date", "flag")

_FLAG_TRUE = {"yes", "true", "1"}
_FLAG_FALSE = {"no", "false", "0"}

_SLUG_RE = re.compile(r"[^a-z0-9_]+")


class CsvError(Exception):
    """A CSV file cannot be used; the message is short safe text."""


def source_id(file_name: str) -> str:
    """"Owners File!.csv" -> "csv_owners_file_"."""
    stem = file_name[:-4] if file_name.lower().endswith(".csv") else file_name
    return "csv_" + _SLUG_RE.sub("_", stem.lower())


def _convert(column_type: str, cell: str):
    """One cell to its Python value. Returns None for "no value"."""
    text = cell.strip()
    if not text:
        return None
    if column_type == "text":
        return cell
    if column_type == "number":
        try:
            return int(text)
        except ValueError:
            pass
        try:
            return float(text)
        except ValueError:
            raise _BadCell("number") from None
    if column_type == "percent":
        try:
            return float(text)
        except ValueError:
            raise _BadCell("percent") from None
    if column_type == "date":
        return text  # clean_value checks YYYY-MM-DD and that it is real
    # flag
    lowered = text.lower()
    if lowered in _FLAG_TRUE:
        return True
    if lowered in _FLAG_FALSE:
        return False
    raise _BadCell("flag")


class _BadCell(ValueError):
    """A cell that does not fit its column type."""


def _header_metrics(header):
    """Validate the header row and build the Metric objects (cve dropped)."""
    if not header or header[0].strip().lower() != "cve":
        raise CsvError("first column must be cve")
    if len(header) > MAX_CSV_COLUMNS:
        raise CsvError(f"file has more than {MAX_CSV_COLUMNS} columns")
    if len(header) < 2:
        raise CsvError("file has no data columns")

    metrics = []
    seen = set()
    for cell in header[1:]:
        label, separator, type_name = cell.rpartition(":")
        if separator:
            type_name = type_name.strip().lower()
            if type_name not in CSV_TYPES:
                raise CsvError(f"unknown column type {type_name!r}")
        else:
            label = cell
            type_name = "text"
        label = label.strip()
        if not label:
            raise CsvError("a column has no label")
        if len(label) > LABEL_MAX:
            raise CsvError(f"column label {label!r} is too long")
        metric_id = _SLUG_RE.sub("_", label.lower()).strip("_")
        if not ID_RE.fullmatch(metric_id):
            raise CsvError(f"column {label!r} gives no valid metric id")
        if metric_id in seen:
            raise CsvError(f"duplicate metric id {metric_id!r}")
        seen.add(metric_id)
        metrics.append(Metric(metric_id, label, type_name))
    return tuple(metrics)


def parse_csv(path):
    """Return (metrics, row_iterator, stats). Raises CsvError.

    The iterator yields (cve_id, {metric id: value}) with the ids
    normalised as the API does (trimmed, uppercased, contract regex) and
    the cells typed per column; a cell that does not fit its type is
    skipped and counted. stats is a dict filled while the rows stream:
    rows, bad_values, bad_ids.
    """
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError:
        raise CsvError("file cannot be read") from None
    if size > MAX_CSV_BYTES:
        raise CsvError("file is over the size limit")

    handle = None
    try:
        handle = open(path, "r", encoding="utf-8-sig", newline="")
        reader = csv.reader(handle)
        try:
            header = next(reader)
        except StopIteration:
            raise CsvError("file is empty") from None
        except (UnicodeDecodeError, csv.Error):
            raise CsvError("file cannot be read") from None
        metrics = _header_metrics(header)
    except Exception:
        if handle is not None:
            handle.close()
        raise

    stats = {"rows": 0, "bad_values": 0, "bad_ids": 0}

    def rows():
        try:
            for record in reader:
                if not record:
                    continue
                stats["rows"] += 1
                if stats["rows"] > MAX_CSV_ROWS:
                    raise CsvError(f"file has more than {MAX_CSV_ROWS} rows")
                raw_id = record[0]
                cve_id = raw_id.strip().upper()
                if not CVE_ID_RE.fullmatch(cve_id):
                    stats["bad_ids"] += 1
                    continue
                # short rows miss cells (no value), long rows keep the first
                cells = record[1:]
                if len(cells) < len(header) - 1:
                    cells = cells + [""] * (len(header) - 1 - len(cells))
                values = {}
                for metric, cell in zip(metrics, cells):
                    try:
                        value = _convert(metric.type, cell)
                    except _BadCell:
                        stats["bad_values"] += 1
                        continue
                    if value is not None:
                        values[metric.id] = value
                yield cve_id, values
        except (OSError, UnicodeDecodeError, csv.Error):
            raise CsvError("file cannot be read") from None
        finally:
            handle.close()

    return metrics, rows(), stats
