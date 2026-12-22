"""The API only passes through.

It imports the public names of the library and nothing else, never sqlite3
and never the core, and it names no database table and no CVE field: it has
no SQL, no rows and no fields, only requests, library calls and status
codes.
"""

import ast
import re
from pathlib import Path

API_SRC = Path(__file__).resolve().parent.parent / "src" / "cve_prioritizer_serve"

# The public library names the API may import: the front door
# (cve_prioritizer_lib.__all__) and the configuration module.
FRONT_DOOR = frozenset({"Library", "Settings", "LibraryError"})
CONFIG_PUBLIC = frozenset({"Settings", "ConfigError", "load_settings"})

# The database tables (the schema in store.py) and the CVE data fields. The
# API must never name one of these; only the library touches the snapshot.
TABLES = frozenset({
    "cves", "epss", "kev", "meta", "sources", "source_metrics",
    "source_values", "products", "affects",
})
CVE_FIELDS = frozenset({
    "cvss", "vector", "severity", "cwe", "basescore", "baseseverity",
    "kev_added", "feed_year", "vendor_project", "ransomware", "percentile",
    "metrics", "published", "modified", "vendor", "product", "vkey", "pkey",
    "nrows",
})
FORBIDDEN = TABLES | CVE_FIELDS

# Roots the API must not import at all: the database and the core (the core
# belongs to the library alone, in rules.py).
NEVER = frozenset({"sqlite3", "scripts"})


def _api_files():
    return sorted(API_SRC.rglob("*.py"))


def _identifiers(tree):
    """Every name the code uses: variables, attributes, arguments, defs."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.arg):
            yield node.arg
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node.name


def _exempt_strings(tree):
    """String constants this test does not judge, by node id.

    Docstrings are prose, not code references. The strings of the ROUTES
    table are endpoint URLs and operation names: the route table is where
    the API legitimately mirrors endpoint names, which sometimes coincide
    with table names ("meta", "sources", "products").
    """
    exempt = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef,
                             ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", None) or []
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                exempt.add(id(body[0].value))
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "ROUTES"
                for t in node.targets):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    exempt.add(id(sub))
    return exempt


def test_api_imports_only_the_public_library_names():
    problems = []
    for path in _api_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    if name.split(".")[0] in NEVER:
                        problems.append(f"{path.name}: imports {name}")
                    elif name.split(".")[0] == "cve_prioritizer_lib":
                        if name not in ("cve_prioritizer_lib",
                                        "cve_prioritizer_lib.config"):
                            problems.append(f"{path.name}: imports {name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                module = node.module or ""
                root = module.split(".")[0]
                if root in NEVER:
                    problems.append(f"{path.name}: imports from {module}")
                elif root == "cve_prioritizer_lib":
                    if module == "cve_prioritizer_lib":
                        allowed = FRONT_DOOR
                    elif module == "cve_prioritizer_lib.config":
                        allowed = CONFIG_PUBLIC
                    else:
                        problems.append(f"{path.name}: imports from {module}")
                        continue
                    for alias in node.names:
                        if alias.name not in allowed:
                            problems.append(
                                f"{path.name}: {alias.name!r} of {module} "
                                "is not public"
                            )
    assert not problems, (
        "API reaches outside the library's public names: " + "; ".join(problems)
    )


def test_api_names_no_table_and_no_cve_field():
    problems = []
    for path in _api_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        exempt = _exempt_strings(tree)
        for name in _identifiers(tree):
            if name.lower() in FORBIDDEN:
                problems.append(f"{path.name}: identifier {name!r}")
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in exempt):
                for token in FORBIDDEN:
                    if re.search(rf"\b{re.escape(token)}\b",
                                 node.value, re.IGNORECASE):
                        problems.append(
                            f"{path.name}: string {node.value!r} names {token!r}"
                        )
    assert not problems, (
        "API names a table or a CVE field: " + "; ".join(problems)
    )