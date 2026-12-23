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
127.0.0.1 only; --host with anything else: the server warns, through its
one function, that there is no login and everyone who can reach the
address can use it. Errors are one sentence each: Python too old, no
network, disk full, folder not writable, a failed pip.
"""

import argparse
import os
import shutil
import socket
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
# The commit of the fork this repo pins. It is not public yet, so the
# address install below fails until the folder ../CVE_Prioritizer is
# next door; check this commit again when the fork is published.
CORE_COMMIT = "0cdb60a14dcaf4c2186e02481466300d5a7924c5"
# pip needs a name with a git address: a bare git+https URL fails with
# "not a valid requirement". This is the named, pinned, non-editable form.
CORE_REQUIREMENT = f"cve-prioritizer @ git+{CORE_URL}@{CORE_COMMIT}"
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
    else the named, pinned requirement of the address the README gives."""
    if (CORE_DIR / "pyproject.toml").is_file() or (CORE_DIR / "setup.py").is_file():
        return "the folder ../CVE_Prioritizer", str(CORE_DIR)
    return "the address in the README", CORE_REQUIREMENT


def install_packages(log=print):
    """The core (the folder next door when it is there, else the pinned
    requirement of the address, never editable), then the locked packages
    of ``requirements.lock`` with ``--require-hashes`` (task 59: the
    exact versions and hashes we tested, nothing newer), then the library
    and the API with ``--no-deps`` (their dependencies are the locked
    ones; ``--no-build-isolation`` builds them with the setuptools the
    lock just installed). None when all went well; one plain sentence
    when pip fails, never a traceback."""
    what, where = core_source()
    log(f"installing the core from {what}")
    if where == CORE_REQUIREMENT:
        cmd = [str(venv_python()), "-m", "pip", "install", CORE_REQUIREMENT]
    else:
        cmd = [str(venv_python()), "-m", "pip", "install", "-e", where]
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError:
        if where != CORE_REQUIREMENT:
            return "Could not install the core from the folder ../CVE_Prioritizer."
        return (
            "Could not install the core from the address in the README: "
            "the commit is not public yet, so for now the folder "
            "../CVE_Prioritizer next door is needed."
        )
    log("installing the locked packages (requirements.lock)")
    try:
        subprocess.run(
            [str(venv_python()), "-m", "pip", "install", "--require-hashes",
             "-r", str(REPO / "requirements.lock")],
            check=True,
        )
    except subprocess.CalledProcessError:
        return (
            "Could not install the locked packages from "
            "requirements.lock: the file and the package index do not "
            "agree."
        )
    log("installing the library and the API")
    try:
        subprocess.run(
            [str(venv_python()), "-m", "pip", "install", "--no-deps",
             "--no-build-isolation", "-e", str(REPO / "lib"),
             "-e", str(REPO / "api")], check=True,
        )
    except subprocess.CalledProcessError:
        return (
            "Could not install the library and the API from this "
            "repository."
        )
    return None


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
    problem (no network, a failed pip), or None."""
    if not venv_ready():
        log("creating .venv (the first time only)")
        create_venv()
    elif old_packages_installed():
        uninstall_old_packages(log)
    if not packages_installed():
        if not network_ok():
            return ("No network: the first start must download the packages; "
                    "connect and try again.")
        problem = install_packages(log)
        if problem:
            return problem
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

# The address the server's own checks ask when it binds a wildcard:
# 0.0.0.0 means every interface, and the loopback one is the safe probe.
PROBE_FOR = {"0.0.0.0": "127.0.0.1", "::": "::1"}


def probe_host(host):
    """The address to ask when the server binds `host`: the loopback of
    the family when it binds a wildcard, the bind address itself else."""
    return PROBE_FOR.get(host, host)


def url_host(host):
    """An IPv6 address in brackets, as a URL needs it."""
    return f"[{host}]" if ":" in host else host


def port_free(port, host="127.0.0.1"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
        return True
    except OSError:
        return False


def pick_port(preferred, host="127.0.0.1", log=print):
    """The preferred port, or the next free one, nine tries in all; says
    so when it moves. None when all ten are taken. The checks ask the
    probe address of `host` (the loopback of a wildcard bind)."""
    host = probe_host(host)
    port = preferred
    for _ in range(PORT_TRIES - 1):
        if port > 65535:
            return None
        if port_free(port, host):
            return port
        log(f"port {port} is taken, trying {port + 1}")
        port += 1
    return port if port <= 65535 and port_free(port, host) else None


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


# The no-login warning of a wildcard bind is not written here: the server
# this script starts prints it itself, through the one function in
# cveque_api.web (task 59), so `python start.py --host <address>` and
# `python -m cveque_api --host <address>` say the same sentence. This
# script stays standard library only, so it cannot import that function
# before the packages are installed; the server is the one place both go
# through.


# ---------------------------------------------------------------- the machine names

def machine_hosts():
    """This machine's name and its addresses: the Host names a server on
    0.0.0.0 or :: must also accept, because a visitor on the network
    reaches it under one of them. Empty when the names cannot be read."""
    hosts = []
    try:
        name = socket.gethostname().strip().lower()
    except OSError:
        name = ""
    if name:
        hosts.append(name)
        try:
            for info in socket.getaddrinfo(name, None):
                address = info[4][0]
                if address not in hosts:
                    hosts.append(address)
        except OSError:
            pass
    return hosts


def announce_hosts(extra_hosts, log=print):
    """Say which Host names a wildcard bind also allows."""
    if extra_hosts:
        log("also allowed as Host names: " + ", ".join(extra_hosts))


# ---------------------------------------------------------------- the server

def start_server(port, site, host, extra_hosts=()):
    """The server process: the venv's python, automatic refresh always,
    the data files on (THREAT_EXPORT, unless the operator set it). The
    machine names a wildcard bind must accept go to the server through
    THREAT_ALLOWED_HOSTS, beside any the operator set."""
    env = dict(os.environ)
    env.setdefault("THREAT_EXPORT", "on")
    if extra_hosts:
        names = [
            part.strip()
            for part in (env.get("THREAT_ALLOWED_HOSTS") or "").split(",")
            if part.strip()
        ]
        for name in extra_hosts:
            if name not in names:
                names.append(name)
        env["THREAT_ALLOWED_HOSTS"] = ",".join(names)
    cmd = [
        str(venv_python()), "-m", "cveque_api",
        "--host", host, "--port", str(port), "--auto-refresh",
    ]
    if site is not None:
        cmd += ["--site", str(site)]
    return subprocess.Popen(cmd, cwd=str(REPO), env=env)


def wait_for_answer(port, process, timeout=ANSWER_TIMEOUT, host="127.0.0.1",
                    probe=None, sleep=time.sleep):
    """True when the server answers on the port at the probe address, any
    answer (no_data included); False when it stops first or the time runs
    out."""
    url = f"http://{url_host(probe_host(host))}:{port}/api/v1/health"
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
# Task 35 removed the sweep from start.py: a stopped start used to delete
# half-built files without holding the refresh lock, so stopping one
# start could delete the running build of another. The library removes
# half-built builds and stale temp files at the next refresh, under the
# lock, so the copy here is gone and the next refresh does the work.


def check_data_dir():
    """The data folder the server really uses: THREAT_DATA_DIR when it is
    set, the repo's own folder else."""
    raw = (os.environ.get("THREAT_DATA_DIR") or "").strip()
    return Path(raw) if raw else DATA_DIR


def stop(process):
    """Ctrl+C ends it: the child got the same signal and is on its way
    out; give it a moment, then end it. Within two seconds. Nothing is
    deleted here: the library removes half-built files at the next
    refresh, under the refresh lock."""
    try:
        process.wait(timeout=STOP_GRACE)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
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
    data_dir = check_data_dir()
    named = None
    try:
        named = (data_dir / "current.txt").read_text(
            encoding="utf-8").strip()
    except OSError:
        pass
    snapshot = bool(named) and (data_dir / named).is_file()
    print("snapshot: " + ("present" if snapshot else
                          "missing, the first start downloads it, "
                          "about 10 minutes"))
    export = (data_dir / "files" / "index.json").is_file()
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
    # the no-login warning of a non-default bind is printed by the server
    # itself (the one function in cveque_api.web), so it is said whatever
    # the entry point (task 59)
    extra_hosts = machine_hosts() if host in ("0.0.0.0", "::") else []
    announce_hosts(extra_hosts)

    port = pick_port(wanted_port(args.port), host=host)
    if port is None:
        print("No free port: every port from the wanted one up is taken.",
              file=sys.stderr, flush=True)
        return 2

    process = start_server(port, site, host, extra_hosts)
    if not wait_for_answer(port, process, host=host):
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
