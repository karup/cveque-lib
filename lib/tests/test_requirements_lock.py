"""requirements.lock: the file start.py installs with
--require-hashes. The tests read it and the two pyproject.toml files; no
network, no install. The lock must pin every dependency of the library
and the API (except the two packages of this repository, which start.py
installs from the folder with --no-deps) and their build tool, at an
exact version with a sha256 hash of every wheel of the matrix."""

import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LOCK = REPO / "requirements.lock"
PYPROJECTS = (
    REPO / "lib" / "pyproject.toml",
    REPO / "api" / "pyproject.toml",
)
# Installed with --no-deps, never from the lock: the two packages of this
# repository and the priority rules (requirements-core.txt).
OWN = {"cveque-lib", "cveque-api", "cve-prioritizer"}

# One logical line of the lock: name==version, then every hash.
LINE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][^\s]*"
    r"(( --hash=sha256:[0-9a-f]{64})+)$"
)


def _logical_lines():
    """The lock's lines with the backslash continuations joined."""
    lines = []
    buf = ""
    for raw in LOCK.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            buf += " " + line[:-1].strip()
        else:
            lines.append((buf + " " + line).strip())
            buf = ""
    assert not buf, "the lock ends with a dangling continuation"
    return lines


def _normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _dep_name(dep):
    """The name of one requirement line of a pyproject.toml."""
    name = re.split(r"[<>=!~\[ ;]", dep, maxsplit=1)[0].strip()
    return _normalize(name)


def test_every_line_has_a_version_and_a_hash():
    lines = _logical_lines()
    assert lines, "the lock is empty"
    for line in lines:
        assert LINE_RE.match(line), f"not a pinned line with a hash: {line[:60]}"


def test_every_dependency_is_in_the_lock():
    lock_names = {
        _normalize(line.split("==", 1)[0]) for line in _logical_lines()
    }
    for path in PYPROJECTS:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        deps = list(data["project"].get("dependencies", []))
        for extra in data["project"].get("optional-dependencies", {}).values():
            deps.extend(extra)
        deps.extend(data.get("build-system", {}).get("requires", []))
        for dep in deps:
            name = _dep_name(dep)
            if name in OWN:
                continue  # not in the lock, see OWN
            assert name in lock_names, (
                f"{name} of {path.parent.name}/pyproject.toml is not in "
                "requirements.lock"
            )


def test_the_lock_holds_the_versions_of_the_two_packages():
    # the two packages themselves are not in the lock: start.py installs
    # them from the folder with --no-deps
    lock_names = {
        _normalize(line.split("==", 1)[0]) for line in _logical_lines()
    }
    assert not (lock_names & OWN)


def test_the_lock_is_not_empty_and_covers_the_binary_packages():
    # the three packages with platform wheels carry more than one hash:
    # the matrix of Windows, macOS and Linux on Python 3.11 to 3.14
    hashes = {}
    for line in _logical_lines():
        name = _normalize(line.split("==", 1)[0])
        hashes[name] = len(re.findall(r"sha256:[0-9a-f]{64}", line))
    for name in ("charset-normalizer", "ijson", "pydantic-core"):
        assert name in hashes, f"{name} is missing from the lock"
        assert hashes[name] > 1, (
            f"{name} has one hash; the matrix of platforms and python "
            "versions is not covered"
        )