#!/usr/bin/env python3
"""One command to start (task 24).

    python start.py            # first time: makes .venv, installs, then
                               # starts; later: starts at once
    python start.py --check    # says what is there and what is missing,
                               # changes nothing

Standard library only: it works with the system's Python because it only
creates ``.venv`` and hands over to it. The server it starts always has
automatic refresh, writes the data files after every refresh (THREAT_EXPORT
on) and serves them at /data/.

The site: --site, else THREAT_SITE_DIR, else ../cveque-view/site or
../cve_prioritizer_view/site when it has an index.html, else API only,
and it says so. An existing .venv with the old package names is
migrated: the two old distributions are uninstalled and the new names
installed, without deleting .venv. Binds to
127.0.0.1 only; --host with anything else warns that there is no login.
Errors are one sentence each: Python too old, no network, disk full,
folder not writable.
"""

import argparse
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

REPO = Path(__file__).resolve().parent
MIN_PYTHON = (3, 11)
NEEDED_BYTES = 2 * (1024 ** 3)  # about 2 GB: the feeds, the builds, the export
DEFAULT_PORT = 8765
PORT_TRIES = 10  # the wanted port and the next nine
CORE_DIR = REPO.parent / "CVE_Prioritizer"
CORE_URL = "https://github.com/karup/CVE_Prioritizer"  # the address the README gives
SITE_CANDIDATES = (
    REPO.parent / "cveque-view" / "site",            # the new name, first
    REPO.parent / "cve_prioritizer_view" / "site",   # the folder before the rename
)
NETWORK_TARGET = ("pypi.org", 443)
NETWORK_TIMEOUT = 3
ANSWER_TIMEOUT = 60
STOP_GRACE = 1.0  # the child got the same Ctrl+C; this is the second chance
DATA_DIR = REPO / "data"
OLD_DIST_NAMES = ("cve-prioritizer-lib", "cve-prioritizer-serve")


# ---------------------------------------------------------------- the errors

def python_too_old(version_info=None):
    """One sentence when the interpreter is too old, else None."""
    vi = sys.version_info if version_info is None else version_info
    if tuple(vi[:3]) < MIN_PYTHON:
        return (
            f"Python 3.11 or newer is required; this is "
            f"{vi[0]}.{vi[1]}.{vi[2]}."
        )
    return None


def disk_problem(free=None, needed=NEEDED_BYTES):
    """One sentence when the disk is too full for the start, else None."""
    if free is None:
        free = disk_free_bytes()
    if free < needed:
        return (
            f"Not enough disk space: the start needs about "
            f"{needed / (1024 ** 3):.0f} GB, "
            f"{free / (1024 ** 3):.1f} GB are free."
        )
    return None


def disk_free_bytes(path=None):
    return shutil.disk_usage(str(path or REPO)).free


def writable_problem(path=None):
    """One sentence when the folder cannot hold .venv, else None. Checked
    without writing anything, so --check stays true to its name."""
    path = Path(path or REPO)
    if not os.access(str(path), os.W_OK):
        return f"The folder is not writable: {path}."
    return None


def network_ok(host=NETWORK_TARGET[0], port=NETWORK_TARGET[1],
               timeout=NETWORK_TIMEOUT):
    """True when the package index answers a connection; the first start
    and the first refresh download, so it is checked before them."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- the venv

def venv_python():
    if os.name == "nt":
        return REPO / ".venv" / "Scripts" / "python.exe"
    return REPO / ".venv" / "bin" / "python"


def venv_ready():
    return venv_python().is_file()


def create_venv():
    subprocess.run(
        [sys.executable, "-m", "venv", str(REPO / ".venv")], check=True,
    )


def packages_installed():
    """True when the venv imports the core, the library and the API; it
    runs the venv's own python, so it is honest about the venv. -B keeps
    the check from writing bytecode anywhere."""
    py = venv_python()
    if not py.is_file():
        return False
    code = "import scripts, cveque_lib, cveque_api"
    result = subprocess.run(
        [str(py), "-B", "-c", code], capture_output=True,
    )
    return result.returncode == 0


def core_source():
    """(what, where) for the core: the neighbour folder when it is there,
    else the address the README gives."""
    if (CORE_DIR / "pyproject.toml").is_file() or (CORE_DIR / "setup.py").is_file():
        return "the folder ../CVE_Prioritizer", str(CORE_DIR)
    return "the address in the README", f"git+{CORE_URL}"


def install_packages(log=print):
    what, where = core_source()
    log(f"installing the core from {what}")
    subprocess.run(
        [str(venv_python()), "-m", "pip", "install", "-e", where], check=True,
    )
    log("installing the library and the API")
    subprocess.run(
        [str(venv_python()), "-m", "pip", "install", "-e",
         str(REPO / "lib"), "-e", str(REPO / "api")], check=True,
    )


# ---------------------------------------------------------------- the rename
# The two packages were renamed (the library cveque_lib, the API
# cveque_api). An existing .venv can still hold the old distributions;
# start.py notices, uninstalls the two old ones and installs the new
# names, without deleting .venv: the core, the dependencies and the
# download cache all stay. The old editable installs also left an
# egg-info in the source folders the venv's path entries point at; it
# goes with the names, or the old names would be "installed" forever.

def _log_line(line):
    print(line, flush=True)


STALE_EGG_INFO = (
    REPO / "lib" / "src" / "cve_prioritizer_lib.egg-info",
    REPO / "api" / "src" / "cve_prioritizer_serve.egg-info",
)


def old_packages_installed():
    """True when the venv still holds the two old distributions (the
    names before the rename), installed, broken, or as stale egg-info."""
    py = venv_python()
    if not py.is_file():
        return False
    code = (
        "import importlib.metadata as m\n"
        "names = {(d.metadata['Name'] or '').lower().replace('_', '-')\n"
        "         for d in m.distributions()}\n"
        f"raise SystemExit(0 if names & {set(OLD_DIST_NAMES)!r} else 1)\n"
    )
    result = subprocess.run([str(py), "-B", "-c", code], capture_output=True)
    return result.returncode == 0


def uninstall_old_packages(log=_log_line):
    """The two old distributions out of the .venv, and the stale egg-info
    they left in the source folders; nothing else of the venv goes."""
    log("uninstalling the old package names (the rename)")
    subprocess.run(
        [str(venv_python()), "-m", "pip", "uninstall", "-y", *OLD_DIST_NAMES],
    )
    for stale in STALE_EGG_INFO:
        if stale.is_dir():
            shutil.rmtree(stale, ignore_errors=True)


def prepare_venv(log=_log_line):
    """The .venv ready for the new names: created when missing, the old
    names uninstalled when they are still there (the rename), the
    packages installed when they are not. Returns the one-sentence
    network error, or None."""
    if not venv_ready():
        log("creating .venv (the first time only)")
        create_venv()
    elif old_packages_installed():
        uninstall_old_packages(log)
    if not packages_installed():
        if not network_ok():
            return ("No network: the first start must download the packages; "
                    "connect and try again.")
        install_packages(log)
    return None


# ---------------------------------------------------------------- the site

def find_site(cli_site=None, env=None, candidates=None):
    """(folder or None, what was found): the --site argument, else
    THREAT_SITE_DIR, else the web page repository next door when it has
    an index.html (the new name first, then the folder before the
    rename), else None (API only)."""
    env = os.environ if env is None else env
    if cli_site:
        return Path(cli_site), "the --site argument"
    from_env = (env.get("THREAT_SITE_DIR") or "").strip()
    if from_env:
        return Path(from_env), "THREAT_SITE_DIR"
    for candidate in candidates or SITE_CANDIDATES:
        if (Path(candidate) / "index.html").is_file():
            return Path(candidate), "the web page repository next door"
    return None, "no site folder found: API only"


# ---------------------------------------------------------------- the port

def port_free(port, host="127.0.0.1"):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
        return True
    except OSError:
        return False


def pick_port(preferred, log=print):
    """The preferred port, or the next free one, nine tries in all; says
    so when it moves. None when all ten are taken."""
    port = preferred
    for _ in range(PORT_TRIES - 1):
        if port > 65535:
            return None
        if port_free(port):
            return port
        log(f"port {port} is taken, trying {port + 1}")
        port += 1
    return port if port <= 65535 and port_free(port) else None


def wanted_port(cli_port=None):
    if cli_port is not None:
        return cli_port
    raw = (os.environ.get("THREAT_PORT") or "").strip()
    if raw:
        try:
            return int(raw)
        except ValueError:
            return DEFAULT_PORT
    return DEFAULT_PORT


def host_warning(host):
    """One sentence when the bind address is not the local default, else
    None: there is no login, everyone who can reach the address can use
    the server."""
    if host != "127.0.0.1":
        return (
            f"warning: there is no login; everyone who can reach this "
            f"address can use the server ({host})."
        )
    return None


# ---------------------------------------------------------------- the server

def start_server(port, site, host):
    """The server process: the venv's python, automatic refresh always,
    the data files on (THREAT_EXPORT, unless the operator set it)."""
    env = dict(os.environ)
    env.setdefault("THREAT_EXPORT", "on")
    cmd = [
        str(venv_python()), "-m", "cveque_api",
        "--host", host, "--port", str(port), "--auto-refresh",
    ]
    if site is not None:
        cmd += ["--site", str(site)]
    return subprocess.Popen(cmd, cwd=str(REPO), env=env)


def wait_for_answer(port, process, timeout=ANSWER_TIMEOUT,
                    probe=None, sleep=time.sleep):
    """True when the server answers on the port, any answer (no_data
    included); False when it stops first or the time runs out."""
    url = f"http://127.0.0.1:{port}/api/v1/health"
    deadline = time.monotonic() + timeout

    def probe_url():
        with urllib.request.urlopen(url, timeout=2) as response:
            response.read()

    probe = probe or probe_url
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            probe()
            return True
        except urllib.error.HTTPError:
            return True  # a 503 no_data is an answer: the server is up
        except OSError:
            sleep(0.2)
    return False


# ---------------------------------------------------------------- the sweep

def remove_quietly(path):
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass  # a live process holds it: the next refresh cleans it


def has_built_at(path):
    """True when the build's meta table carries built_at, the last thing
    a successful build writes; the library's own rule for a half-built
    file."""
    try:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'built_at'"
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return False
    return bool(row and row[0])


def sweep_orphans(data_dir=DATA_DIR):
    """Delete what a stopped run may have left: half-built downloads and
    half-built builds. The current build is never touched, and a file a
    live process holds open cannot be deleted on Windows, so it keeps its
    place; the next refresh cleans it."""
    data_dir = Path(data_dir)
    cache = data_dir / "cache"
    if cache.is_dir():
        for part in cache.glob("*.part"):
            remove_quietly(part)
    named = None
    try:
        named = (data_dir / "current.txt").read_text(
            encoding="utf-8").strip()
    except OSError:
        pass
    for build in data_dir.glob("threat-*.db"):
        if build.name == named:
            continue
        if not has_built_at(build):
            remove_quietly(build)


def stop(process, data_dir=DATA_DIR):
    """Ctrl+C ends it: the child got the same signal and is on its way
    out; give it a moment, then end it, then clean what a killed run may
    have left. Within two seconds."""
    try:
        process.wait(timeout=STOP_GRACE)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    sweep_orphans(data_dir)
    return 0


# ---------------------------------------------------------------- --check

def run_check(args, network_probe=None):
    """Say what is there and what is missing; change nothing."""
    network_probe = network_probe or network_ok
    vi = sys.version_info
    print(f"python {vi.major}.{vi.minor}.{vi.micro}: "
          f"{'ok, 3.11 or newer' if tuple(vi[:3]) >= MIN_PYTHON else 'too old'}")
    free = disk_free_bytes()
    enough = free >= NEEDED_BYTES
    print(f"disk: {free / (1024 ** 3):.1f} GB free, "
          f"{'ok' if enough else 'not enough, about 2 GB needed'}")
    writable = os.access(str(REPO), os.W_OK)
    print(f"folder writable: {'ok' if writable else 'no'}")
    print(f".venv: {'present' if venv_ready() else 'missing, start.py will create it'}")
    if venv_ready():
        old = old_packages_installed()
        installed = packages_installed()
        print("packages: " + (
            "the old names are installed; start.py will replace them" if old
            else "core, library and API installed" if installed
            else "missing, start.py will install them"))
    else:
        print("packages: missing, start.py will install them")
    what, where = core_source()
    print(f"core: {what}")
    reachable = network_probe()
    print("network: " + ("reachable" if reachable else
                         "not reachable, the first start and the first "
                         "refresh need it"))
    named = None
    try:
        named = (DATA_DIR / "current.txt").read_text(
            encoding="utf-8").strip()
    except OSError:
        pass
    snapshot = bool(named) and (DATA_DIR / named).is_file()
    print("snapshot: " + ("present" if snapshot else
                          "missing, the first start downloads it, "
                          "about 10 minutes"))
    export = (DATA_DIR / "files" / "index.json").is_file()
    print("data files: " + ("present" if export else
                            "missing, the server writes them after the "
                            "refresh"))
    site, note = find_site(args.site)
    print(f"site: {note}" + (f" ({site})" if site else ""))
    return 0 if (tuple(vi[:3]) >= MIN_PYTHON and enough and writable) else 1


# ---------------------------------------------------------------- the start

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python start.py",
        description="One command to start: the page with real data, or "
                    "--check to say what is there and what is missing.",
    )
    parser.add_argument("--check", action="store_true",
                        help="say what is there and what is missing, "
                             "change nothing")
    parser.add_argument("--site", default=None,
                        help="folder to serve at / (default: THREAT_SITE_DIR, "
                             "else ../cve_prioritizer_view/site)")
    parser.add_argument("--host", default=None,
                        help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None,
                        help="bind port (default: THREAT_PORT, else 8765)")
    parser.add_argument("--no-open", action="store_true",
                        help="do not open the browser")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    # the errors of the task, one sentence each, the disk checked first
    for problem in (python_too_old(), disk_problem(), writable_problem()):
        if problem:
            print(problem, file=sys.stderr, flush=True)
            return 2

    if args.check:
        return run_check(args)

    problem = prepare_venv()
    if problem:
        print(problem, file=sys.stderr, flush=True)
        return 2

    site, note = find_site(args.site)
    if site is not None and not (site / "index.html").is_file():
        print(f"The site folder has no index.html: {site}.",
              file=sys.stderr, flush=True)
        return 2
    print(f"site: {note}", flush=True)

    host = args.host or "127.0.0.1"
    warning = host_warning(host)
    if warning:
        print(warning, flush=True)

    port = pick_port(wanted_port(args.port))
    if port is None:
        print("No free port: every port from the wanted one up is taken.",
              file=sys.stderr, flush=True)
        return 2

    process = start_server(port, site, host)
    if not wait_for_answer(port, process):
        print(
            "The server did not answer; its lines are above, and the "
            "cause is in them.",
            file=sys.stderr, flush=True,
        )
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        return 1

    shown_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    address = f"http://{shown_host}:{port}"
    if site is not None:
        print(f"The page is at {address}", flush=True)
    else:
        print(f"The API is at {address} (no site folder)", flush=True)
    if not args.no_open:
        try:
            webbrowser.open(address)
        except Exception:  # noqa: BLE001 - no browser is no failure
            pass

    try:
        return process.wait()
    except KeyboardInterrupt:
        return stop(process)


if __name__ == "__main__":
    raise SystemExit(main())
