"""Make ``requirements.lock`` new. One command, needs the
network, run it by hand once in a while, never in a test:

    .venv\\Scripts\\python tools\\make_lock.py

It uses only what the .venv's pip gives (``pip download`` and ``pip
hash``) plus the standard library; no new tool is installed. The lock
holds the exact version and the sha256 of every wheel of this matrix:

- Windows: win32, win_amd64, win_arm64
- macOS: x86_64, arm64 and universal2, any minimum version
- Linux: glibc (manylinux) and musl (musllinux), x86_64 and aarch64,
  any minimum version
- Python 3.11 to 3.14: the cp311 to cp314 wheels, the abi3 wheels of
  those, and the pure py3 wheels

Out of the matrix, on purpose: free-threaded builds (the ``t`` tag),
PyPy, Android, iOS, wasm, and the other Linux architectures (i686,
armv7l, ppc64le, s390x, riscv64); a machine outside the matrix gets the
one-sentence pip failure of start.py and the lock is made wider by hand.

What the script does: it resolves the versions of everything the library
and the API need (the two ``pyproject.toml`` files, minus the two
packages of this repository, plus their build tool setuptools, and the
dev extras the tests need) with one ``pip download`` over the matrix; it
then reads the wheel list of every distribution from PyPI, picks the
wheels of the matrix, downloads the ones missing with ``pip download``,
hashes every file with ``pip hash`` and writes one line per
distribution: ``name==version`` with every hash on it.
"""

import json
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCK = REPO / "requirements.lock"
PYPROJECTS = (REPO / "lib" / "pyproject.toml", REPO / "api" / "pyproject.toml")

PYTHON_VERSIONS = ("3.11", "3.12", "3.13", "3.14")
PLATFORMS = (
    "win32", "win_amd64", "win_arm64",
    "macosx_10_12_x86_64", "macosx_11_0_arm64", "macosx_10_9_universal2",
    "manylinux2014_x86_64", "manylinux_2_17_x86_64",
    "manylinux2014_aarch64", "manylinux_2_17_aarch64",
    "musllinux_1_1_x86_64", "musllinux_1_2_x86_64",
    "musllinux_1_1_aarch64", "musllinux_1_2_aarch64",
)
# Installed with --no-deps, never from the lock: the two packages of this
# repository and the priority rules (requirements-core.txt).
OWN_PACKAGES = {"cveque-lib", "cveque-api", "cve-prioritizer"}

_PLATFORM_RE = re.compile(
    r"^(?:win32|win_amd64|win_arm64"
    r"|macosx_\d+_\d+_(?:x86_64|arm64|universal2)"
    r"|(?:manylinux|musllinux)[\d_.]*_(?:x86_64|aarch64))$"
)


def _wheel_in_matrix(py_tag, abi_tag, platform):
    """True when pip on a Windows, macOS or Linux system with Python 3.11
    to 3.14 could install this wheel, and so the lock must carry its
    hash: a pure wheel, an exact cp311-cp314 wheel, or an abi3 wheel of a
    minimum version at most 3.14 (forward compatible with the range)."""
    tags = platform.split(".")
    if not any(tag == "any" or _PLATFORM_RE.match(tag) for tag in tags):
        return False
    if py_tag in ("py3", "py2.py3"):
        return abi_tag == "none"
    if re.match(r"^cp31[1-4]$", py_tag):
        return abi_tag == py_tag
    match = re.match(r"^cp(\d+)$", py_tag)
    return bool(match) and abi_tag == "abi3" and int(match.group(1)) <= 314


def _run(cmd):
    """Run a command of the venv's pip; fail loudly, this is by hand."""
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit(f"{cmd[0]} {cmd[1]} failed")
    return result.stdout


def requirements_from_pyproject():
    """The requirement lines of the two packages: their dependencies,
    their dev extras, and their build tools (setuptools)."""
    specs = []
    for path in PYPROJECTS:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        project = data["project"]
        for dep in project.get("dependencies", []):
            name = dep.split(";", 1)[0]
            name = re.split(r"[<>=!~\[ ]", name, maxsplit=1)[0].lower()
            if name not in OWN_PACKAGES:
                specs.append(dep)
        for extra, deps in project.get("optional-dependencies", {}).items():
            if extra == "dev":
                specs.extend(deps)
        for tool in data.get("build-system", {}).get("requires", []):
            specs.append(tool)
    return specs


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def download_matrix(dest, specs):
    """One pip download over the matrix; returns name -> version from the
    files it saved."""
    dest = Path(dest)
    cmd = [
        sys.executable, "-m", "pip", "download", "--only-binary=:all:",
        "-d", str(dest),
    ]
    for version in PYTHON_VERSIONS:
        cmd += ["--python-version", version]
    for platform in PLATFORMS:
        cmd += ["--platform", platform]
    cmd += specs
    _run(cmd)
    versions = {}
    for path in dest.iterdir():
        match = re.match(r"([A-Za-z0-9_.]+)-([0-9][^-]*)-", path.name)
        if match:
            versions[normalize(match.group(1))] = match.group(2)
    return versions


def wheel_urls(name, version):
    """The matrix's wheels of one distribution version, read from PyPI's
    own file list; returns (url, python tag, platform tags) tuples."""
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = json.load(response)
    wheels = []
    for entry in data.get("urls", []):
        filename = entry.get("filename", "")
        if not filename.endswith(".whl"):
            continue
        parts = filename[:-4].split("-")
        if len(parts) < 5:
            continue
        py_tag, abi_tag = parts[2], parts[3]
        platform = "-".join(parts[4:])
        if not _wheel_in_matrix(py_tag, abi_tag, platform):
            continue
        wheels.append((entry["url"], py_tag, platform.split(".")))
    return wheels


def _py_version_of(py_tag):
    """The matrix python version an exact wheel's tag names ("3.11" for
    cp311), or None for the abi3 and pure tags, which match every
    version of the matrix."""
    match = re.match(r"^cp31([1-4])$", py_tag)
    if match:
        return f"3.1{match.group(1)}"
    return None


def download_urls(dest, wheels):
    """pip download of the exact file addresses. pip checks a wheel
    against every platform and every python version named on its command
    line, and it resolves a single version of a package per command, so
    the wheels go in slots: one per platform and python version, holding
    at most one wheel per package (an exact cp311-cp314 wheel in the
    slot of its own version, an abi3 wheel in the slot of the first
    version, a pure wheel in a slot without a platform). Files already
    in the folder are skipped."""
    have = {path.name for path in dest.iterdir()}
    slots = {}
    for url, py_tag, tags in wheels:
        filename = url.rsplit("/", 1)[-1]
        if filename in have:
            continue
        package = filename.split("-")[0].lower()
        if tags == ["any"]:
            key = ("any", "any")
        elif _py_version_of(py_tag):
            key = (tags[0], _py_version_of(py_tag))
        else:
            key = (tags[0], "abi3")
        slots.setdefault(key, {}).setdefault(package, url)
    for (platform, version), slot in sorted(
        slots.items(), key=lambda item: str(item[0])
    ):
        cmd = [
            sys.executable, "-m", "pip", "download", "--no-deps",
            "--only-binary=:all:", "-d", str(dest),
        ]
        if platform != "any":
            named = PYTHON_VERSIONS[0] if version == "abi3" else version
            cmd += ["--platform", platform, "--python-version", named]
        urls = list(slot.values())
        for start in range(0, len(urls), 40):  # pip's command line has a limit
            _run(cmd + urls[start:start + 40])


def hash_file(path):
    """The sha256 of one file, from pip hash itself."""
    out = _run([sys.executable, "-m", "pip", "hash", str(path)])
    match = re.search(r"sha256:([0-9a-f]{64})", out)
    if match is None:
        raise SystemExit(f"pip hash gave no sha256 for {path.name}")
    return match.group(1)


def main():
    specs = requirements_from_pyproject()
    print(f"resolving {len(specs)} requirement lines over the matrix")
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work) / "wheels"
        dest.mkdir()
        versions = download_matrix(dest, specs)
        print(f"resolved {len(versions)} distributions")
        all_urls = []
        for name in sorted(versions):
            urls = wheel_urls(name, versions[name])
            if not urls:
                raise SystemExit(f"no matrix wheel for {name}=={versions[name]}")
            all_urls += urls
        print(f"downloading the {len(all_urls)} matrix wheels")
        download_urls(dest, all_urls)

        lines = []
        for path in sorted(dest.iterdir(), key=lambda p: p.name.lower()):
            match = re.match(r"([A-Za-z0-9_.]+)-([0-9][^-]*)-", path.name)
            if match is None:
                continue
            name, version = normalize(match.group(1)), match.group(2)
            digest = hash_file(path)
            lines.append((name, version, digest))
        # one line per distribution: name==version with every hash
        by_name = {}
        for name, version, digest in lines:
            by_name.setdefault(name, {"version": version, "hashes": []})
            by_name[name]["hashes"].append(digest)
        header = [
            "# requirements.lock: the packages start.py installs, at the",
            "# exact versions and hashes this repository was tested with",
            "# Made by tools/make_lock.py; see CONTRIBUTING.md.",
            "# Every wheel of the matrix it documents, one line per",
            "# distribution. Do not edit by hand.",
            "",
        ]
        body = []
        for name in sorted(by_name):
            entry = by_name[name]
            hashes = " \\\n    ".join(
                f"--hash=sha256:{digest}" for digest in entry["hashes"]
            )
            body.append(f"{name}=={entry['version']} \\\n    {hashes}")
        LOCK.write_text("\n".join(header + body) + "\n", encoding="utf-8")
        print(f"wrote {LOCK} with {len(by_name)} distributions and "
              f"{len(lines)} hashes")


if __name__ == "__main__":
    main()