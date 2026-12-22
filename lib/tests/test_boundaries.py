"""The library does all the work and knows nothing of HTTP.

No file of the library imports fastapi, starlette, uvicorn or the API
package, and the library imports and answers in a fresh interpreter where
those names are blocked. No library file outside plugins/ names a shipped
plugin (task 25, 1a): the plugin framework is generic, the plugins own
their names.
"""

import ast
import re
import subprocess
import sys
from pathlib import Path

LIB_SRC = Path(__file__).resolve().parent.parent / "src" / "cve_prioritizer_lib"

BLOCKED = ("fastapi", "starlette", "uvicorn", "cve_prioritizer_serve")

# The core (CVE_Prioritizer) installs itself as the package ``scripts``;
# rules.py is the one file of the library that may import it.
CORE = "scripts"
CORE_OWNER = "rules.py"

# The shipped plugin ids: only files inside plugins/ may name one.
SHIPPED_PLUGIN_IDS = ("nvd_extra", "metasploit", "osv")


def _imported_roots(tree):
    """The top-level package each import statement in `tree` reaches for."""
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            # level 0 is an absolute import; relative ones stay in the library
            if node.module is not None and node.level == 0:
                roots.add(node.module.split(".")[0])
    return roots


def test_no_library_file_imports_the_web_or_the_api():
    offenders = {}
    for path in sorted(LIB_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        hit = _imported_roots(tree) & set(BLOCKED)
        if hit:
            offenders[path.relative_to(LIB_SRC).as_posix()] = sorted(hit)
    assert not offenders, f"library files reaching for the web: {offenders}"


def test_only_rules_py_imports_the_core():
    owners = {}
    for path in sorted(LIB_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if CORE in _imported_roots(tree):
            owners[path.name] = True
    assert set(owners) <= {CORE_OWNER}, (
        f"the core must be imported in one file only ({CORE_OWNER}): {sorted(owners)}"
    )
    assert CORE_OWNER in owners, f"{CORE_OWNER} no longer imports the core"


def test_no_library_file_outside_plugins_names_a_shipped_plugin():
    """The framework is generic: facts, storage, the runner and the config
    never name a shipped plugin; only the plugins package does. A place
    that cannot be freed is reported, not weakened."""
    offenders = {}
    for path in sorted(LIB_SRC.rglob("*")):
        rel = path.relative_to(LIB_SRC)
        if not path.is_file() or "__pycache__" in rel.parts:
            continue
        if rel.parts[0] == "plugins":
            continue  # the plugins package owns the names
        text = path.read_text(encoding="utf-8", errors="ignore")
        hits = [
            plugin_id
            for plugin_id in SHIPPED_PLUGIN_IDS
            if re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(plugin_id)}(?![A-Za-z0-9_])",
                text,
            )
        ]
        if hits:
            offenders[rel.as_posix()] = hits
    assert not offenders, (
        "library files outside plugins/ must not name a shipped plugin: "
        f"{offenders}"
    )


def test_library_imports_and_answers_with_the_web_blocked():
    # A fresh interpreter: the web names are poisoned in sys.modules, so any
    # import of them fails. The library must still import and answer.
    script = "\n".join([
        "import sys",
        "for name in " + repr(BLOCKED) + ":",
        "    sys.modules[name] = None",
        "from cve_prioritizer_lib import Library, Settings",
        "lib = Library(Settings(data_dir='definitely-not-here'))",
        "answer = lib.health()",
        "assert answer['status'] == 'no_data', answer",
        "assert answer['refreshing'] is False",
        "print('ok')",
    ])
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout