"""The library does all the work and knows nothing of HTTP.

No file of the library imports fastapi, starlette, uvicorn, the API
package or the old core package, and the library imports and answers in
a fresh interpreter where the web names are blocked. No library file
outside plugins/ names a shipped plugin: the plugin framework is
generic, the plugins own their names. The install texts hold no git
address.
"""

import ast
import re
import subprocess
import sys
from pathlib import Path

LIB_SRC = Path(__file__).resolve().parent.parent / "src" / "cveque_lib"

BLOCKED = ("fastapi", "starlette", "uvicorn", "cveque_api")

# The priority rules live in rules.py; the old core package (CVE_Prioritizer,
# imported as ``scripts``) is gone from the install.
CORE = "scripts"

# The shipped plugin ids: only files inside plugins/ may name one.
SHIPPED_PLUGIN_IDS = ("nvd_extra", "metasploit", "osv")

# The files that tell a newcomer how to install: none may name a git
# address, the packages come from PyPI and this repository alone.
INSTALL_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "start.py",
    ".github/workflows/test.yml",
)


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


def test_no_library_file_imports_the_core_package():
    # the priority rules live in rules.py; nothing imports the old core
    # package any more, in any file of the library
    offenders = []
    for path in sorted(LIB_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if CORE in _imported_roots(tree):
            offenders.append(path.name)
    assert not offenders, (
        "the old core package is gone, no library file may import it: "
        f"{offenders}"
    )


def test_the_install_texts_hold_no_git_address():
    root = Path(__file__).resolve().parents[2]
    offenders = {}
    for rel in INSTALL_DOCS:
        text = (root / rel).read_text(encoding="utf-8")
        if "git+https" in text:
            offenders[rel] = True
    assert not offenders, (
        "the install texts must hold no git+https address: "
        f"{sorted(offenders)}"
    )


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
        "from cveque_lib import Library, Settings",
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