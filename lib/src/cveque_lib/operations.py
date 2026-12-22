"""The operations table: what the library can do, and the checks on its input.

One table. Each operation has a ``name``, a ``summary``, its ``fields`` (name,
type, required, default, limits, help) and the name of the :class:`Library`
method that runs it. ``Library.run(name, values)`` takes plain values — also
as text, because a query string has nothing else — checks them against the
fields and calls the method. The keyword methods go through the same checks,
so they exist once, here.

``operation.json_schema()`` gives a JSON Schema for the input, which is what
an MCP tool needs. Unknown fields are ignored, as the HTTP API ignores them.

The checks raise :class:`~cveque_lib.errors.LibraryError` with a
contract code and a message that never quotes what the user sent.
"""

import math
import re

from .errors import LibraryError

# POST /lookup bounds, from the contract.
MAX_SYSTEMS = 100
MAX_REF_LEN = 64
# A product can carry many cpe names (Microsoft Office has 17), so one
# system must be able to name them all; the environment checker refuses a
# product with more names than this, reading the same constant.
MAX_PRODUCTS = 40
MAX_VERSION_LEN = 64

# The GET /overview periods, from the contract.
OVERVIEW_PERIODS = ("week", "month", "year")

# The only characters UTF-8 cannot encode are lone surrogates; replace them
# with U+FFFD so the answer stays encodable.
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _utf8_safe(text):
    return _SURROGATE_RE.sub("\ufffd", text)


# ---------------------------------------------------------------- the fields


class Field:
    """One input of an operation: its name, type and limits."""

    __slots__ = ("name", "type", "required", "default", "lo", "hi",
                 "allowed", "max_items", "help", "where")

    def __init__(self, name, type, required=False, default=None, lo=None,
                 hi=None, allowed=None, max_items=None, help="", where="body"):
        self.name = name
        self.type = type  # "number", "int", "bool", "string", "list"
        self.required = required
        self.default = default
        self.lo = lo
        self.hi = hi
        self.allowed = allowed
        self.max_items = max_items
        self.help = help
        self.where = where  # "body", "query" or "path": where the value comes from

    def json_schema(self):
        types = {"number": "number", "int": "integer", "bool": "boolean",
                 "string": "string", "list": "array"}
        schema = {"type": types.get(self.type, "string")}
        if self.type == "list":
            schema["items"] = {"type": "string"}
        if self.lo is not None:
            schema["minimum"] = self.lo
        if self.hi is not None:
            schema["maximum"] = self.hi
        if self.allowed is not None:
            schema["enum"] = sorted(self.allowed)
        if self.max_items is not None:
            schema["maxItems"] = self.max_items
        if self.help:
            schema["description"] = self.help
        return schema


class Operation:
    """One thing the library does: its name, summary, fields and method."""

    __slots__ = ("name", "summary", "fields", "method")

    def __init__(self, name, summary, fields, method):
        self.name = name
        self.summary = summary
        self.fields = tuple(fields)
        self.method = method

    def field_names(self):
        return {field.name for field in self.fields}

    def json_schema(self):
        """A JSON Schema for the input, for an MCP tool."""
        properties = {field.name: field.json_schema() for field in self.fields}
        required = [f.name for f in self.fields if f.required]
        schema = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            schema["required"] = required
        return schema


# The scoring options POST /score and POST /lookup share.
_SCORE_FIELDS = (
    Field("cvss_threshold", "number", lo=0.0, hi=10.0,
          help="The CVSS base score at or above which a CVE is more urgent"),
    Field("epss_threshold", "number", lo=0.0, hi=1.0,
          help="The EPSS score (0 to 1) at or above which a CVE is more urgent"),
    Field("cvss_version", "int", allowed=(3, 4),
          help="Which CVSS version to score with"),
    Field("metrics", "list", max_items=20,
          help="Plugin metrics to add to each result"),
    Field("facts", "bool", help="Add the CISA decision table facts to each result"),
)


OPERATIONS = (
    Operation("health", "Whether the snapshot is available", (), "health"),
    Operation("meta", "When the snapshot was built and the defaults", (), "meta"),
    Operation("sources", "Where the data comes from and what it adds", (), "sources"),
    Operation("environment", "The decision table and the building blocks", (),
              "environment"),
    Operation("overview", "The newest CVEs, ranked",
              (Field("period", "string", default="week",
                     allowed=OVERVIEW_PERIODS, where="query",
                     help="The window: week (7 days), month (30) or year (365)"),),
              "overview"),
    Operation("score", "Rank a list of CVEs",
              (Field("cves", "list", required=True, max_items=None,
                     help="The CVE ids to score"),) + _SCORE_FIELDS, "score"),
    Operation("lookup", "Which CVEs affect the products and versions someone runs",
              (Field("systems", "list", required=True,
                     help="The systems to look up"),) + _SCORE_FIELDS, "lookup"),
    Operation("products", "Find a product by name",
              (Field("q", "string", required=True, where="query",
                     help="Two to 64 characters, matched in vendor and product"),
               Field("limit", "int", default=20, lo=1, hi=50, where="query",
                     help="How many products to return")), "products"),
    Operation("cve", "One CVE in full",
              (Field("cve_id", "string", required=True, where="path",
                     help="The CVE id"),
               Field("cvss_threshold", "number", lo=0.0, hi=10.0, where="query"),
               Field("epss_threshold", "number", lo=0.0, hi=1.0, where="query"),
               Field("cvss_version", "int", allowed=(3, 4), where="query")), "cve"),
)

_BY_NAME = {operation.name: operation for operation in OPERATIONS}


def operation(name):
    """The Operation of one name, or None."""
    return _BY_NAME.get(name)


def operations():
    """The whole table, in order."""
    return OPERATIONS


# ---------------------------------------------------------------- the checks

def _coerce_option(raw, key, *, as_int=False, lo=None, hi=None, allowed=None):
    """Validate one threshold/version option. Raises LibraryError validation."""
    label = f"'{key}'"
    if isinstance(raw, bool):
        raise LibraryError("validation", f"{label} must be a number")
    if isinstance(raw, str):
        text = raw.strip()
        try:
            value = float(text)
        except ValueError:
            raise LibraryError("validation", f"{label} must be a number")
    elif isinstance(raw, (int, float)):
        try:
            value = float(raw)
        except OverflowError:
            raise LibraryError("validation", f"{label} must be a number")
    else:
        raise LibraryError("validation", f"{label} must be a number")
    if not math.isfinite(value):
        raise LibraryError("validation", f"{label} must be finite")
    if as_int:
        if value != int(value):
            raise LibraryError("validation", f"{label} must be an integer")
        value = int(value)
    if lo is not None and value < lo:
        raise LibraryError("validation", f"{label} must be between {lo} and {hi}")
    if hi is not None and value > hi:
        raise LibraryError("validation", f"{label} must be between {lo} and {hi}")
    if allowed is not None and value not in allowed:
        raise LibraryError("validation", f"{label} must be one of {sorted(allowed)}")
    return value


def score_options(values, settings):
    """The options POST /score and POST /lookup share.

    Returns (cvss_threshold, epss_threshold, cvss_version, metrics, facts);
    metrics is None when the request names none, else the distinct names in
    request order. facts is a boolean, False by default. Raises LibraryError
    for anything that does not fit.
    """
    cvss_threshold = _coerce_option(
        values.get("cvss_threshold", settings.cvss_threshold),
        "cvss_threshold", lo=0.0, hi=10.0,
    )
    epss_threshold = _coerce_option(
        values.get("epss_threshold", settings.epss_threshold),
        "epss_threshold", lo=0.0, hi=1.0,
    )
    cvss_version = _coerce_option(
        values.get("cvss_version", settings.cvss_version),
        "cvss_version", as_int=True, allowed={3, 4},
    )
    metrics_option = values.get("metrics")
    metrics = None
    if metrics_option is not None:
        if not isinstance(metrics_option, list):
            raise LibraryError(
                "validation", "'metrics' must be a list of strings"
            )
        if len(metrics_option) > 20:
            raise LibraryError("validation", "at most 20 metrics per request")
        for item in metrics_option:
            if not isinstance(item, str):
                raise LibraryError(
                    "validation", "'metrics' must be a list of strings"
                )
        metrics = list(dict.fromkeys(metrics_option))
    facts = values.get("facts", False)
    if not isinstance(facts, bool):
        raise LibraryError("validation", "'facts' must be a boolean")
    return cvss_threshold, epss_threshold, cvss_version, metrics, facts


def coerce_limit(raw, *, lo, hi, default):
    """One small integer query parameter; LibraryError for anything else."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise LibraryError("validation", "'limit' must be an integer")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, str):
        try:
            value = int(raw.strip())
        except ValueError:
            raise LibraryError("validation", "'limit' must be an integer")
    else:
        raise LibraryError("validation", "'limit' must be an integer")
    if value < lo or value > hi:
        raise LibraryError("validation", f"'limit' must be between {lo} and {hi}")
    return value


def lookup_systems(submitted):
    """Validate and normalise the "systems" list; LibraryError for anything
    else. Nothing a user sent ever comes back in an error text."""
    if not isinstance(submitted, list):
        raise LibraryError("validation", "'systems' must be a list")
    if not submitted:
        raise LibraryError("validation", "'systems' must not be empty")
    if len(submitted) > MAX_SYSTEMS:
        raise LibraryError(
            "validation", f"at most {MAX_SYSTEMS} systems per request"
        )
    from . import service, versions

    systems = []
    refs = set()
    for item in submitted:
        if not isinstance(item, dict):
            raise LibraryError("validation", "each system must be an object")
        ref = item.get("ref")
        if not isinstance(ref, str):
            raise LibraryError("validation", "'ref' must be a string")
        ref = ref.strip()
        if not ref or len(ref) > MAX_REF_LEN:
            raise LibraryError(
                "validation", f"'ref' must be 1 to {MAX_REF_LEN} characters"
            )
        if ref in refs:
            raise LibraryError("validation", "'ref' must be unique")
        refs.add(ref)
        products = item.get("products")
        if not isinstance(products, list):
            raise LibraryError(
                "validation", "'products' must be a list of strings"
            )
        if not products or len(products) > MAX_PRODUCTS:
            raise LibraryError(
                "validation", f"each system needs 1 to {MAX_PRODUCTS} products"
            )
        clean = []
        seen = set()
        for product in products:
            if not isinstance(product, str):
                raise LibraryError(
                    "validation", "'products' must be a list of strings"
                )
            product = product.strip()
            if not product:
                raise LibraryError("validation", "'products' must not be empty")
            if product in seen:
                continue
            seen.add(product)
            clean.append(product)
        version = item.get("version")
        if version is not None and not isinstance(version, str):
            raise LibraryError("validation", "'version' must be a string or null")
        if version is not None and len(version.strip()) > MAX_VERSION_LEN:
            raise LibraryError(
                "validation", f"'version' must be up to {MAX_VERSION_LEN} characters"
            )
        systems.append({
            "ref": service.utf8_safe(ref),
            "products": [service.utf8_safe(product) for product in clean],
            "version": versions.normalize_version(version),
        })
    return systems


def products_query(q, limit):
    """The GET /products input checks; returns (text, limit)."""
    if q is None:
        raise LibraryError("validation", "'q' is required")
    if not isinstance(q, str):
        raise LibraryError("validation", "'q' must be 2 to 64 characters")
    text = q.strip()
    if not 2 <= len(text) <= 64:
        raise LibraryError("validation", "'q' must be 2 to 64 characters")
    return text, coerce_limit(limit, lo=1, hi=50, default=20)


def overview_period(raw):
    """The GET /overview period; LibraryError for anything else. Absent
    means week."""
    if raw is None:
        return "week"
    if raw not in OVERVIEW_PERIODS:
        raise LibraryError(
            "validation", "'period' must be week, month or year"
        )
    return raw