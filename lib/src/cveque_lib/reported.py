"""The product data of the reporter, from the feed's `affected` field.

NVD gives a CVE its product names (CPE, in `configurations`) late or never.
The same feed file holds the data of the reporter in the field `affected`.
This module turns that field into the same rows the CPE matches give, for
the CVEs whose configurations hold no cpeMatch at all: NVD's data always
wins, the two are never mixed in one CVE, and a rejected CVE gets none
(sources.affects_rows decides that; this module only reads).

Every field can be missing or of the wrong type: nothing here raises, a
field that cannot be read is treated as absent. The rule above all: a "no"
only when the data clearly says so; what cannot be read becomes an unsure
row (version "-"), never nothing.

One affectedData entry gives rows through its `versions` list. A version
object is read into an interval with a status (exact, range, every version
or unsure); the `defaultStatus` of the entry then decides what becomes
rows:

- "affected": affected is everything MINUS the unaffected intervals; with
  no readable unaffected interval the readable affected intervals stand,
  and with none of those either the entry is unsure (a bare "affected" is
  what people leave standing). Readable and unreadable unaffected
  intervals mixed make the entry unsure as a whole.
- "unaffected": only the affected intervals; with no readable affected
  interval there is no row, the product is named as not affected.
- "unknown": the affected intervals plus one unsure row.
- absent: the affected intervals, plus one unsure row when no affected
  interval has an end (a list of exact versions says nothing about the
  others).
- No `versions` at all: "affected", "unknown" or absent give an unsure
  row; "unaffected" gives no row.

An unsure row that comes only from hashes (a git commit) or package
versions (rpm, dpkg, an epoch) is weak: the entries of one product are
put together per CVE, and a weak unsure row is dropped when another entry
of that product gave a readable row (Linux has one entry of git hashes
and one of versions). More than 200 rows for one product in one CVE
become one unsure row instead.

The product id of an entry comes from, in order: the `cpes` field of the
entry (both CPE spellings, parts a and o only); the names file
(`reported_names.json`, learned from the CVEs that have both CPE and
`affected`, with a hand part that wins over both); else the clean names
(lower case, trimmed, every run of characters other than a-z 0-9 . +
becomes one "_", no "_" at the ends, at most 100 characters).
"""

import json
import re
from functools import cmp_to_key
from pathlib import Path

from .versions import compare_versions

# The status values a version object (or a change) can carry.
_ST_AFFECTED = "affected"
_ST_UNAFFECTED = "unaffected"

# The defaultStatus values, and the one that stands for "absent".
_DEFAULTS = frozenset({_ST_AFFECTED, _ST_UNAFFECTED, "unknown"})

# The version texts that name no version. With a bound one of them opens
# the start of the interval; alone it is an unsure row.
_OPEN_START_WORDS = frozenset({"0", "", "*", "n/a", "unspecified", "unknown"})
_UNSURE_EXACT_WORDS = frozenset({"0", "n/a", "unspecified", "unknown", "-", "*"})

# The version types that name a package's version, not the product's, and
# the one that names a git commit.
_PACKAGE_TYPES = frozenset({"rpm", "dpkg"})
_HASH_TYPE = "git"

# A version counts as readable when it has at most this many characters.
_MAX_VERSION_CHARS = 64

# An epoch ("0:1.2-3.el9"): the version of a package, not of the product.
_EPOCH_RE = re.compile(r"^\d+:")
# A leading v before a digit ("v1.25.3").
_LEADING_V_RE = re.compile(r"^[vV](?=\d)")
# A git commit: 7 to 40 characters of 0-9a-f with a letter and no dot.
_HASH_RE = re.compile(r"[0-9a-f]{7,40}")
# "6.1.*" in a bound: the last number before ".*" plus one.
_STAR_SUFFIX_RE = re.compile(r"^(\d+(?:\.\d+)*)\.\*$")
# A pre-release of the number part: "7.4-rc1", "6.12.120-rc2". compare_versions
# cannot place such a text against the number without it ("7.4-rc1" against
# "7.4" is None), so one helper in front of every comparison of this module
# puts it below the number without it (task 67, round 2).
_RC_RE = re.compile(r"^(\d+(?:\.\d+)*)-rc(\d+)$", re.IGNORECASE)
# Any whitespace inside a version text makes it unreadable.
_SPACE_RE = re.compile(r"\s")

# The comparisons GitHub (and others) write into the version text.
_CMP_RE = re.compile(r"^(<=|>=|<|>|=)\s*(.+)$")
_AND_WORD_RE = re.compile(r"^(.+?)\s+and\s+(?:earlier|prior|below|older)$",
                          re.IGNORECASE)
_PRIOR_RE = re.compile(
    r"^(?:all\s+\w+\s+versions\s+)?(?:prior\s+to|before)\s+(.+)$",
    re.IGNORECASE,
)

# The names file ships with the package.
_NAMES_PATH = Path(__file__).resolve().parent / "reported_names.json"

# The most rows one product may carry for one CVE before the whole lot
# becomes one unsure row.
_MAX_ROWS_PER_PRODUCT = 200

# Sentinels of the bound reader.
_ABSENT = object()
_OPEN = object()

# The names a vendor or product may carry and still mean "nothing".
_PLACEHOLDER_NAMES = frozenset({"", "*", "-", "n/a", "unknown"})
_MAX_NAME_CHARS = 100

# The names cache of the default file (None: not loaded yet).
_NAMES_CACHE = None


class _Unsure(Exception):
    """A comparison could not be made while sorting or subtracting: the
    entry is unsure (task 67, rule 3c)."""


class Outcome:
    """What one version object gave: the status it claims ("affected",
    "unaffected" or None when the status cannot be read), the intervals
    it gives (a tuple of (status, kind, start, start_incl, end, end_incl);
    kind is "exact", "range" or "all"), the reason it gives nothing when
    it gives nothing ("hash", "package", "plain", or None when it is a
    readable unsure claim), and whether a `changes` entry could not be
    read (the entry is then unsure)."""

    __slots__ = ("status", "pieces", "kind", "bad_at")

    def __init__(self, status, pieces, kind, bad_at):
        self.status = status
        self.pieces = pieces
        self.kind = kind
        self.bad_at = bad_at


def clean_name(value):
    """The clean form of a vendor or product name, or None.

    Lower case, trimmed, every run of characters other than a-z 0-9 . +
    becomes one "_", no "_" at the ends, at most 100 characters. None when
    the name is missing or a placeholder ("", "*", "-", "n/a",
    "unknown")."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if text in _PLACEHOLDER_NAMES:
        return None
    cleaned = re.sub(r"[^a-z0-9.+]+", "_", text).strip("_")
    if not cleaned:
        return None
    cleaned = cleaned[:_MAX_NAME_CHARS].strip("_")
    return cleaned or None


def _version_type_of(value):
    if isinstance(value, str):
        return value.strip().lower()
    return ""


def _status_of(value):
    if value == _ST_AFFECTED:
        return _ST_AFFECTED
    if value == _ST_UNAFFECTED:
        return _ST_UNAFFECTED
    return None


def _norm_default(value):
    """The defaultStatus as "affected", "unaffected", "unknown" or None
    (absent and anything else)."""
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _DEFAULTS:
            return text
    return None


def _version_text(value, version_type, has_package_name=False):
    """(text, kind): the version text as a readable version (the leading v
    removed) or None, and the reason when it is None: "hash" (a git commit
    or versionType "git"), "package" (an epoch, or a versionType "rpm" /
    "dpkg" that names a package) or "plain" (too long, a space, no digit at
    the start, no text).

    A version counts as readable when it has at most 64 characters, no
    spaces, and starts with a digit or with v + digit (the v removed). A
    hash is not readable, whatever it starts with.

    "rpm" / "dpkg" names a package version only when the entry has a
    `packageName` or the text holds an epoch or a "-"; else the text is read
    as any other (task 67, round 2: Firefox marks plain versions rpm)."""
    if not isinstance(value, str):
        return None, "plain"
    text = value.strip()
    if version_type == _HASH_TYPE:
        return None, "hash"
    if version_type in _PACKAGE_TYPES and (
        has_package_name or _EPOCH_RE.match(text) or "-" in text
    ):
        return None, "package"
    if not text or len(text) > _MAX_VERSION_CHARS or _SPACE_RE.search(text):
        return None, "plain"
    if _EPOCH_RE.match(text):
        return None, "package"
    # A hash is checked before the start-of-digit rule: a commit holds
    # letters at any place, also at the start.
    if _HASH_RE.fullmatch(text) and any(c.isalpha() for c in text):
        return None, "hash"
    if _LEADING_V_RE.match(text):
        text = text[1:]
    if not text[:1].isdigit():
        return None, "plain"
    return text, "ok"


def _read_bound(value, version_type, less_than_or_equal, has_package_name=False):
    """One bound field as (bound, kind): bound is _ABSENT, _OPEN ("*" in
    either) or (text, inclusive); kind is None when the bound could be
    read, else the reason ("hash", "package", "plain").

    lessThan X: end X exclusive. lessThanOrEqual X: end X inclusive.
    "X.*": lessThanOrEqual ends at the last number before ".*" plus one,
    exclusively; lessThan is the same as lessThan "X"."""
    if not isinstance(value, str):
        return _ABSENT, None
    text = value.strip()
    if not text:
        return _ABSENT, None
    if text == "*":
        return _OPEN, None
    star = _STAR_SUFFIX_RE.match(text)
    if star:
        base = star.group(1)
        if less_than_or_equal:
            head, _, last = base.rpartition(".")
            bumped = f"{head}.{int(last) + 1}" if head else str(int(last) + 1)
            return (bumped, 0), None  # exclusive
        return (base, 0), None  # the same as lessThan "X": exclusive
    ver, kind = _version_text(text, version_type, has_package_name)
    if ver is None:
        return None, kind
    return (ver, (1 if less_than_or_equal else 0)), None


def _parse_comparison_text(text, version_type, has_package_name=False):
    """The comparison held in a version text, as (pieces, kind): the
    intervals the text names, or () with the reason when it cannot be
    read. None when the text holds no comparison form at all, so the
    caller reads it as a plain version.

    Only these forms are parsed from text: one or two of `< <= > >= =`
    with a version, separated by a comma ("< 10.1.2", ">= 2.2.1,
    < 2.4.1", "= 3.3.4"); "X and earlier|prior|below|older"; and
    "(all [word] versions )prior to|before X", any case."""
    match = _CMP_RE.match(text)
    if match:
        return _comparison_pieces(text, version_type, has_package_name)
    match = _AND_WORD_RE.match(text)
    if match:
        return _word_pieces(match.group(1), version_type, end_incl=1,
                            has_package_name=has_package_name)
    match = _PRIOR_RE.match(text)
    if match:
        return _word_pieces(match.group(1), version_type, end_incl=0,
                            has_package_name=has_package_name)
    return None


def _comparison_pieces(text, version_type, has_package_name=False):
    """The pieces of a text that holds one or two comparisons."""
    parts = [part.strip() for part in text.split(",")]
    if len(parts) not in (1, 2) or not all(parts):
        return (), "plain"
    parsed = []
    for part in parts:
        match = _CMP_RE.match(part)
        if match is None:
            return (), "plain"
        op, raw = match.group(1), match.group(2)
        ver, kind = _version_text(raw, version_type, has_package_name)
        if ver is None:
            return (), kind
        parsed.append((op, ver))
    if len(parsed) == 1:
        op, ver = parsed[0]
        if op == "=":
            return (("exact", ver, 1, ver, 1),), None
        if op == "<":
            return (("range", None, 0, ver, 0),), None
        if op == "<=":
            return (("range", None, 0, ver, 1),), None
        if op == ">":
            return (("range", ver, 0, None, 0),), None
        return (("range", ver, 1, None, 0),), None  # ">="
    (op_a, ver_a), (op_b, ver_b) = parsed
    start = end = None
    for op, ver in ((op_a, ver_a), (op_b, ver_b)):
        if op in (">=", ">"):
            if start is not None:
                return (), "plain"
            start = (ver, 1 if op == ">=" else 0)
        else:
            if end is not None:
                return (), "plain"
            end = (ver, 1 if op == "<=" else 0)
    if start is None or end is None:
        return (), "plain"
    return (("range", start[0], start[1], end[0], end[1]),), None


def _word_pieces(raw, version_type, end_incl, has_package_name=False):
    """"X and earlier" (end X inclusive) and "prior to|before X" (end X
    exclusive), both with an open start."""
    ver, kind = _version_text(raw, version_type, has_package_name)
    if ver is None:
        return (), kind
    return (("range", None, 0, ver, end_incl),), None


def _read_changes(obj, version_type, has_package_name=False):
    """(parsed changes, bad): the readable (at, status) pairs in order and
    whether any change could not be read (an unreadable `at`, a wrong
    status, a wrong type: the entry is then unsure)."""
    changes = obj.get("changes")
    if changes is None:
        return (), False
    if not isinstance(changes, list):
        return (), False  # a wrong type is treated as absent
    parsed = []
    bad = False
    for change in changes:
        if not isinstance(change, dict):
            bad = True
            continue
        at, kind = _version_text(change.get("at"), version_type,
                                 has_package_name)
        status = change.get("status")
        if at is None or status not in (_ST_AFFECTED, _ST_UNAFFECTED):
            bad = True
            continue
        parsed.append((at, status))
    return tuple(parsed), bad


def _cut_pieces(pieces, changes):
    """The pieces cut at each change in order: from an `at` on, the other
    status holds. A piece is (status, kind, start, start_incl, end,
    end_incl); a piece a cut was applied to is a "range" now, one no cut
    touched keeps its kind. Raises _Unsure when a cut cannot be placed."""
    out = []
    for status, kind, start, start_incl, end, end_incl in pieces:
        if kind == "exact":
            cur_start, cur_si, cur_end, cur_ei = start, 1, end, 1
        elif kind == "all":
            cur_start, cur_si, cur_end, cur_ei = None, 0, None, 0
        else:
            cur_start, cur_si, cur_end, cur_ei = start, start_incl, end, end_incl
        cur_status = status
        cut = False
        for at, new_status in changes:
            if cur_start is not None:
                found = _rc_compare(at, cur_start)
                if found is None:
                    raise _Unsure()
                if found < 0:
                    continue  # before the piece: no cut
                if found == 0:
                    cur_status = new_status  # the cut sits at the start
                    continue
            if cur_end is not None:
                found = _rc_compare(at, cur_end)
                if found is None:
                    raise _Unsure()
                if found > 0:
                    continue  # past the piece: no cut
            out.append((cur_status, "range", cur_start, cur_si, at, 0))
            cur_start, cur_si = at, 1
            cur_status = new_status
            cut = True
        final_kind = "range" if cut else kind
        out.append((cur_status, final_kind, cur_start, cur_si, cur_end, cur_ei))
    return tuple(out)


def _read_version_object(obj, has_package_name=False):
    """One `versions` entry as an Outcome (see the class above).

    The pieces it gives are (status, kind, start, start_incl, end,
    end_incl); kind is "exact", "range" or "all"."""
    status = _status_of(obj.get("status"))
    version_type = _version_type_of(obj.get("versionType"))
    raw = obj.get("version")
    if not isinstance(raw, str):
        return Outcome(status, (), "plain", False)
    text = raw.strip()

    # A version text may hold the comparison (GitHub does this); the bound
    # fields are then not looked at.
    comparison = _parse_comparison_text(text, version_type, has_package_name)
    if comparison is not None:
        raw_pieces, kind = comparison
        changes, bad = _read_changes(obj, version_type, has_package_name)
        if bad:
            return Outcome(status, (), kind or "plain", True)
        if raw_pieces and status is not None:
            pieces = tuple((status,) + item for item in raw_pieces)
            return Outcome(status, _cut_pieces(pieces, changes), None, False)
        return Outcome(status, (), None, False)  # no status: unsure claim

    bound_lt, kind_lt = _read_bound(obj.get("lessThan"), version_type, False,
                                    has_package_name)
    bound_lte, kind_lte = _read_bound(
        obj.get("lessThanOrEqual"), version_type, True, has_package_name
    )
    changes, bad = _read_changes(obj, version_type, has_package_name)
    if kind_lt is not None:
        return Outcome(status, (), kind_lt, bad)
    if kind_lte is not None:
        return Outcome(status, (), kind_lte, bad)

    # The bound fields: lessThan first, lessThanOrEqual when it is absent.
    if bound_lt is not _ABSENT:
        bound = bound_lt
    elif bound_lte is not _ABSENT:
        bound = bound_lte
    else:
        bound = _ABSENT

    if bound is _ABSENT:
        # One exact version, or an unsure word.
        if text.lower() in _UNSURE_EXACT_WORDS:
            return Outcome(status, (), None, bad)
        ver, kind = _version_text(text, version_type, has_package_name)
        if ver is None:
            return Outcome(status, (), kind, bad)
        raw_pieces = (("exact", ver, 1, ver, 1),)
    else:
        # With a bound, the open-start words open the start.
        if text.lower() in _OPEN_START_WORDS:
            start, start_incl = None, 0
        else:
            ver, kind = _version_text(text, version_type, has_package_name)
            if ver is None:
                return Outcome(status, (), kind, bad)
            start, start_incl = ver, 1
        if bound is _OPEN:
            end, end_incl = None, 0
        else:
            end, end_incl = bound
        if (status == _ST_AFFECTED and start is not None and not end_incl
                and end is not None and _rc_compare(start, end) == 0):
            # "150.0.1" lessThan "150.0.1" (Google Chrome, Tanium): taken
            # by the letter it names no version at all. The reporter means
            # everything before it.
            start, start_incl = None, 0
        if start is None and end is None:
            raw_pieces = (("all", None, 0, None, 0),)
        else:
            raw_pieces = (("range", start, start_incl, end, end_incl),)

    if bad:
        # An unreadable `at` or a wrong change: the entry is unsure.
        return Outcome(status, (), "plain", True)
    if status is None:
        return Outcome(None, (), None, False)  # unsure claim
    pieces = tuple((status,) + item for item in raw_pieces)
    return Outcome(status, _cut_pieces(pieces, changes), None, False)


def _piece_row(piece):
    """One interval as an affects row dict (the version fields; the vendor
    and product are filled in by the caller). A piece is (status, kind,
    start, start_incl, end, end_incl)."""
    _status, kind, start, start_incl, end, end_incl = piece
    if kind == "exact":
        return {"version": start, "start": "", "start_incl": 0,
                "end": "", "end_incl": 0}
    if kind == "all":
        return {"version": "", "start": "", "start_incl": 0,
                "end": "", "end_incl": 0}
    return {
        "version": "",
        "start": start if isinstance(start, str) else "",
        "start_incl": start_incl,
        "end": end if isinstance(end, str) else "",
        "end_incl": end_incl,
    }


def _unsure_row():
    """The unsure row: version "-", which versions.judge answers with
    "maybe"."""
    return {"version": "-", "start": "", "start_incl": 0,
            "end": "", "end_incl": 0}


def _rc_compare(a, b):
    """compare_versions with one extension (task 67, round 2): when it says
    None and at least one side is `<numbers>-rc<number>`, the numbers are
    compared; equal numbers put the rc below the one without it, and two rc's
    below each other by their number. None when neither side is an rc or the
    numbers cannot be compared: nothing else becomes comparable."""
    found = compare_versions(a, b)
    if found is not None:
        return found
    ma = _RC_RE.match(a) if isinstance(a, str) else None
    mb = _RC_RE.match(b) if isinstance(b, str) else None
    if ma is None and mb is None:
        return None
    found = compare_versions(ma.group(1) if ma else a,
                             mb.group(1) if mb else b)
    if found is None or found != 0:
        return found
    if ma and mb:
        first, second = int(ma.group(2)), int(mb.group(2))
        return (first > second) - (first < second)
    return -1 if ma else 1


def _compare(a, b):
    found = _rc_compare(a, b)
    if found is None:
        raise _Unsure()
    return found


def _start_cmp(a, b):
    """The sort order of interval starts: an open start comes first."""
    if a is None:
        return 0 if b is None else -1
    if b is None:
        return 1
    return _compare(a, b)


def _merge_unaffected(segments):
    """The unaffected segments merged into disjoint sorted ones, so the
    gaps between them are the affected rows. A segment is (start,
    start_incl, end, end_incl), a text or None for an open bound. Raises
    _Unsure when a comparison cannot be made (the entry is then unsure)."""
    ordered = sorted(segments, key=cmp_to_key(
        lambda x, y: _start_cmp(x[0], y[0])))
    merged = []
    for segment in ordered:
        start, start_incl, end, end_incl = segment
        if not merged:
            merged.append([start, start_incl, end, end_incl])
            continue
        last = merged[-1]
        if _touches(last, segment):
            # extend the merged end when this segment reaches further
            if end is None:
                last[2], last[3] = None, 0
            elif last[2] is not None:
                found = _rc_compare(end, last[2])
                if found is None:
                    raise _Unsure()
                if found > 0 or (found == 0 and end_incl and not last[3]):
                    last[2], last[3] = end, end_incl
            if start is None:
                last[0], last[1] = None, 0
        else:
            merged.append([start, start_incl, end, end_incl])
    return [tuple(item) for item in merged]


def _touches(last, segment):
    """True when there is no affected version between the merged segment
    `last` and the next `segment`. Raises _Unsure when a comparison
    cannot be made."""
    start, start_incl = segment[0], segment[1]
    l_end, l_end_incl = last[2], last[3]
    if start is None or l_end is None:
        return True  # one of them reaches the end of the line
    found = _rc_compare(start, l_end)
    if found is None:
        raise _Unsure()
    if found < 0:
        return True  # they overlap
    if found > 0:
        return False
    # they meet at one point: no gap when either side covers it
    return bool(l_end_incl or start_incl)


def _gap_rows(merged):
    """The affected rows of everything MINUS the merged unaffected
    segments. Raises _Unsure when a comparison cannot be made."""
    rows = []
    if not merged:
        return [_unsure_row()]
    first = merged[0]
    if first[0] is not None:
        # an open start above the first unaffected segment
        rows.append({"version": "", "start": "", "start_incl": 0,
                     "end": first[0], "end_incl": 1 - first[1]})
    for last, segment in zip(merged, merged[1:]):
        l_end, l_end_incl = last[2], last[3]
        start, start_incl = segment[0], segment[1]
        if l_end is None or start is None:
            continue  # cannot happen after the merge, but never raise
        found = _rc_compare(l_end, start)
        if found is None:
            raise _Unsure()
        if found > 0 or (found == 0 and not ((1 - l_end_incl) and (1 - start_incl))):
            continue  # the gap is empty
        rows.append({"version": "", "start": l_end,
                     "start_incl": 1 - l_end_incl,
                     "end": start, "end_incl": 1 - start_incl})
    last = merged[-1]
    if last[2] is not None:
        rows.append({"version": "", "start": last[2],
                     "start_incl": 1 - last[3], "end": "", "end_incl": 0})
    return rows


def _is_empty(piece):
    """True when the interval names no version at all: its start sits
    above its end (garbage a feed can hold, "6.12" lessThanOrEqual
    "6.1"). A comparison that cannot be made keeps the piece, so the
    sorting or subtracting later says unsure."""
    _status, _kind, start, start_incl, end, end_incl = piece
    if start is None or end is None:
        return False
    found = _rc_compare(start, end)
    if found is None:
        return False
    if found > 0:
        return True
    return found == 0 and not (start_incl and end_incl)


def _entry_outcome(entry):
    """(rows, weak) of one affectedData entry: the rows its versions give
    (vendor and product filled in by the caller) and whether its unsure
    row comes only from hashes or package versions."""
    versions = entry.get("versions")
    if not isinstance(versions, list):
        versions = []
    # "rpm"/"dpkg" names a package only with a packageName (or an epoch or
    # a "-", which _version_text reads); the entry says which.
    package_name = entry.get("packageName")
    has_package_name = isinstance(package_name, str) and bool(package_name.strip())
    outcomes = []
    try:
        for obj in versions:
            if isinstance(obj, dict):
                outcomes.append(_read_version_object(obj, has_package_name))
            else:
                outcomes.append(Outcome(None, (), "plain", False))
    except _Unsure:
        # A cut could not be placed: the entry is unsure.
        return [_unsure_row()], False

    # The unsure row of this entry comes only from hashes or package
    # versions when every version object is unreadable for one of those
    # reasons (and there is at least one).
    weak = bool(outcomes) and all(
        not outcome.pieces and outcome.kind in ("hash", "package")
        and outcome.status in (_ST_AFFECTED, _ST_UNAFFECTED)
        for outcome in outcomes
    )

    if any(outcome.bad_at for outcome in outcomes):
        # An unreadable `at`: the entry is unsure.
        return [_unsure_row()], weak

    # The pieces of every version object, grouped by the status each
    # carries (a `changes` entry may have moved one to the other status);
    # an interval whose start sits above its end names no version and is
    # out of both lists.
    affected = []
    unaffected = []
    for outcome in outcomes:
        for piece in outcome.pieces:
            if _is_empty(piece):
                continue
            if piece[0] == _ST_AFFECTED:
                affected.append(piece)
            elif piece[0] == _ST_UNAFFECTED:
                unaffected.append(piece)
    unreadable_unaffected = any(
        outcome.status == _ST_UNAFFECTED and not outcome.pieces
        for outcome in outcomes
    )
    default = _norm_default(entry.get("defaultStatus"))

    if (
        default is None
        and not affected
        and any(piece[1] == "range" and piece[4] is None
                for piece in unaffected)
    ):
        # No defaultStatus, no affected claim, and an unaffected interval
        # with an open end: the reporter names the repaired versions and
        # everything below them, so the entry reads as default "affected"
        # (task 67, round 2: the Firefox advisories).
        default = _ST_AFFECTED

    if default == "unaffected":
        # Only the affected intervals; no affected one: no row, the
        # product is named as not affected.
        return [_piece_row(piece) for piece in affected], False

    if default == "affected":
        if unaffected and unreadable_unaffected:
            # Readable and unreadable unaffected intervals mixed: the
            # entry is unsure as a whole.
            return [_unsure_row()], False
        if unaffected:
            # Affected is everything MINUS the unaffected intervals.
            try:
                merged = _merge_unaffected(
                    [piece[2:6] for piece in unaffected]
                )
                return _gap_rows(merged), False
            except _Unsure:
                return [_unsure_row()], False
        if affected:
            # No readable unaffected interval: the readable affected
            # intervals stand when there are any.
            return [_piece_row(piece) for piece in affected], False
        # A bare "affected" is what people leave standing.
        return [_unsure_row()], weak

    if default == "unknown":
        rows = [_piece_row(piece) for piece in affected]
        # A row "every version" needs no unsure row beside it (task 67,
        # round 2: the Siemens advisories, default "unknown", "0" to "*").
        if not any(piece[1] == "all" for piece in affected):
            rows.append(_unsure_row())
        return rows, weak and len(rows) == 1

    # Absent: the affected intervals, plus one unsure row when no affected
    # interval has an end (and none says "every version").
    rows = [_piece_row(piece) for piece in affected]
    if not any(piece[1] == "all" for piece in affected) and not any(
        piece[1] == "range" and piece[4] is not None for piece in affected
    ):
        rows.append(_unsure_row())
    return rows, weak and len(rows) == 1


def _row_key(row):
    return (row["version"], row["version_update"], row["start"],
            row["start_incl"], row["end"], row["end_incl"], row["platform"])


def _cpe_triples(cpes):
    """The (vendor, product, version) triples of the `cpes` field, in order,
    once each; version is the CPE's version field, "" when it names no
    version ("", "*", "-"). Both CPE spellings ("cpe:2.3:o:…" and
    "cpe:/o:…"); parts a and o only; an entry with only hardware gives
    nothing."""
    from . import sources  # sources owns the CPE splitting and imports
    # this module, so the import sits in the function (task 67).

    def named(value):
        if not isinstance(value, str):
            return None
        text = value.strip()
        return None if text in ("", "*", "-") else text

    out = []
    seen = set()
    for criteria in cpes:
        if not isinstance(criteria, str):
            continue
        fields = sources.split_cpe(criteria)
        version = ""
        if len(fields) >= 5 and len(fields) > 2 and fields[1] == "2.3":
            part, vendor, product = fields[2], fields[3], fields[4]
            if len(fields) > 5:
                version = named(fields[5]) or ""
        elif (len(fields) >= 4 and len(fields) > 2
              and fields[1].startswith("/") and len(fields[1]) == 2):
            part, vendor, product = fields[1][1:], fields[2], fields[3]
            if len(fields) > 4:
                version = named(fields[4]) or ""
        else:
            continue
        if part not in ("a", "o"):
            continue
        vendor = named(vendor)
        product = named(product)
        if vendor is None or product is None:
            continue
        key = (vendor, product, version)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _cpe_products(cpes):
    """The (vendor, product) pairs of the `cpes` field, in order, once
    each; the version field of the CPE not used (an entry with only
    hardware gives nothing)."""
    out = []
    seen = set()
    for vendor, product, _version in _cpe_triples(cpes):
        if (vendor, product) not in seen:
            seen.add((vendor, product))
            out.append((vendor, product))
    return out


def _package_row(version):
    """The row of a CPE release whose versions are package versions: the
    exact release with the update "package" (task 67, round 2). versions.
    judge answers a maybe (reason update) for it unless the typed text ends
    with "package", and a "no" below the release."""
    return {"version": version, "start": "", "start_incl": 0,
            "end": "", "end_incl": 0, "version_update": "package"}


def _hit_products(hit):
    """The (vendor, product) pairs a names-file hit gives, in order, once
    each: one string id is one pair, a list (a hand entry of task 67 round
    2) is one pair per id. None when no id is usable."""
    items = hit if isinstance(hit, list) else [hit]
    out = []
    for item in items:
        if not isinstance(item, str) or not item:
            continue
        vendor, _, product = item.partition(":")
        if vendor and product and (vendor, product) not in out:
            out.append((vendor, product))
    return out or None


def _entry_products(entry, names):
    """The (vendor, product) pairs of one affectedData entry, in order:
    the `cpes` field first; else the names file (hand, products, vendors);
    else the clean names, the vendor of a missing or placeholder vendor
    being the product's clean name. An entry whose product is a placeholder
    (or missing) gives no pair."""
    cpes = entry.get("cpes")
    if isinstance(cpes, list) and cpes:
        # The entry names its products by CPE; when none of them is a
        # usable software product, the entry gives no row.
        return _cpe_products(cpes)
    vendor = clean_name(entry.get("vendor"))
    product = clean_name(entry.get("product"))
    if product is None:
        return []
    pair = f"{vendor}:{product}" if vendor else f"{product}:{product}"
    hand = names.get("hand")
    products = names.get("products")
    for table in (hand, products):
        if isinstance(table, dict):
            pairs = _hit_products(table.get(pair))
            if pairs:
                return pairs
    if vendor is None:
        # The vendor is the product's clean name.
        return [(product, product)]
    vendors = names.get("vendors")
    mapped = vendor
    if isinstance(vendors, dict):
        hit = vendors.get(vendor)
        if isinstance(hit, str) and hit:
            mapped = hit
    return [(mapped, product)]


def load_names(path=None):
    """The names file as {"hand", "products", "vendors"}; a missing or
    broken file (or a broken part) is empty. "products" and "vendors" map a
    text to a text; "hand" maps a text to a text or to a list of texts (a
    hand entry may name several product ids, task 67 round 2). The default
    file is read once per process."""
    global _NAMES_CACHE
    if path is None:
        if _NAMES_CACHE is None:
            _NAMES_CACHE = _read_names(_NAMES_PATH)
        return _NAMES_CACHE
    return _read_names(Path(path))


def _read_names(path):
    names = {"hand": {}, "products": {}, "vendors": {}}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return names
    if not isinstance(data, dict):
        return names
    for part in ("hand", "products", "vendors"):
        table = data.get(part)
        if not isinstance(table, dict):
            continue
        for key, value in table.items():
            if not isinstance(key, str):
                continue
            if part == "hand" and isinstance(value, list):
                # A hand entry may be a list of ids (task 67, round 2).
                ids = [v for v in value if isinstance(v, str) and v]
                if ids:
                    names[part][key] = ids
            elif isinstance(value, str):
                names[part][key] = value
    return names


def _entry_emits(entry, products, rows, weak):
    """The (vendor, product, row, weak) rows one entry gives. The usual
    answer is every row of every product; task 67 round 2 replaces a lone
    unsure row by one package row per CPE version when the entry's products
    come from CPEs that carry a version (the Red Hat releases), and keeps
    the unsure row for a product whose CPE names no version."""
    cpes = entry.get("cpes")
    if (isinstance(cpes, list) and cpes and len(rows) == 1
            and rows[0]["version"] == "-"):
        versions_by_product = {}
        for vendor, product, version in _cpe_triples(cpes):
            bucket = versions_by_product.setdefault((vendor, product), [])
            if version and version not in bucket:
                bucket.append(version)
        emits = []
        for vendor, product in products:
            versions = versions_by_product.get((vendor, product)) or []
            if versions:
                for version in versions:
                    emits.append((vendor, product, _package_row(version),
                                  False))
            else:
                emits.append((vendor, product, rows[0], weak))
        return emits
    return [(vendor, product, row, weak)
            for vendor, product in products for row in rows]


def reported_rows(cve, names=None):
    """The product rows of one NVD 2.0 CVE object, from its `affected`
    field: the same row dicts the CPE matches give (the columns of the
    affects table minus the product number and the CVE id, `version_update`
    "" and `platform` 0).

    Only the entries of one product are put together: the same rows once,
    a weak unsure row dropped when another entry of that product gave a
    readable row, and more than 200 rows for one product in one CVE become
    one unsure row instead. `names` is the names file (the shipped one by
    default); anything else about the CVE that cannot be read is treated
    as absent and never raises."""
    if not isinstance(cve, dict):
        return []
    if names is None:
        names = load_names()
    if not isinstance(names, dict):
        names = load_names()
    groups = cve.get("affected")
    if not isinstance(groups, list):
        return []
    buckets = {}
    order = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        data = group.get("affectedData")
        if not isinstance(data, list):
            continue
        for entry in data:
            if not isinstance(entry, dict):
                continue
            products = _entry_products(entry, names)
            if not products:
                continue
            rows, weak = _entry_outcome(entry)
            for vendor, product, row, row_weak in _entry_emits(
                entry, products, rows, weak
            ):
                key = (vendor, product)
                bucket = buckets.get(key)
                if bucket is None:
                    bucket = {"rows": [], "keys": set(), "weak": set()}
                    buckets[key] = bucket
                    order.append(key)
                full = {"vendor": vendor, "product": product,
                        "version_update": "", "platform": 0}
                full.update(row)
                row_key = _row_key(full)
                if row_key in bucket["keys"]:
                    continue
                bucket["keys"].add(row_key)
                bucket["rows"].append(full)
                if row_weak and full["version"] == "-":
                    bucket["weak"].add(row_key)
    out = []
    for key in order:
        bucket = buckets[key]
        rows = bucket["rows"]
        if bucket["weak"] and any(
            row["version"] != "-" for row in rows
        ):
            # The weak unsure rows go: another entry gave readable rows.
            rows = [
                row for row in rows
                if row["version"] != "-" or _row_key(row) not in bucket["weak"]
            ]
        if len(rows) > _MAX_ROWS_PER_PRODUCT:
            vendor, product = key
            rows = [{"vendor": vendor, "product": product,
                     **_unsure_row(), "version_update": "", "platform": 0}]
        out.extend(rows)
    return out