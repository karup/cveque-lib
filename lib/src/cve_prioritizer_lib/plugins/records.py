"""The record kinds a plugin can write, and how their pairs are cleaned.

A record is a ``(kind, cve, key, value)`` row a plugin writes during a
refresh; every kind is stored in the one table ``source_records``. A kind
says what its key and value are and how to clean them: ``clean(key,
value)`` returns the cleaned pair or raises ``ValueError``, which the
runner counts as a bad value, the way a bad metric value is counted. Only
``packages`` for now: the package names a CVE affects, each with its own
ecosystem.
"""

import re

# The control characters (C0, DEL, C1) are removed from text, and the only
# characters UTF-8 cannot encode (lone surrogates) become U+FFFD; the same
# rules clean_value follows for text metrics.
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")

NAME_MAX = 214  # a package name over this is skipped and counted
ECOSYSTEM_MAX = 64  # an ecosystem is short; the bound is a safety net


def _clean_text(value, maximum):
    """Cleaned text of at most `maximum` characters, or a ValueError."""
    if not isinstance(value, str):
        raise ValueError("must be text")
    text = _SURROGATE_RE.sub("\ufffd", _CONTROL_RE.sub("", value.strip()))
    if not text:
        raise ValueError("must not be empty")
    if len(text) > maximum:
        raise ValueError(f"over {maximum} characters")
    return text


def _clean_packages(key, value):
    """key = the ecosystem, value = the package name, up to 214 characters."""
    return _clean_text(key, ECOSYSTEM_MAX), _clean_text(value, NAME_MAX)


class RecordKind:
    """One kind of record: its id, its label and how a pair is cleaned."""

    __slots__ = ("id", "label", "clean")

    def __init__(self, id, label, clean):
        self.id = id
        self.label = label
        self.clean = clean


PACKAGES = RecordKind("packages", "Package names", _clean_packages)

BY_ID = {PACKAGES.id: PACKAGES}


def kind(id):
    """The RecordKind of one id, or None when the kind is unknown."""
    return BY_ID.get(id)