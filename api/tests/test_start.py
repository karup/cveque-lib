"""start.py: one command to start (task 24). The tests never touch the
network and never start a server: the functions take their inputs as
parameters, and the few that run a process run one this suite started.
The script is loaded from the repo root by path; it is not a package."""

import importlib.util
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

import pytest

START_PY = Path(__file__).resolve().parents[2] / "start.py"
WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "test.yml"


def load_start():
    """The start.py module, loaded by path."""
    spec = importlib.util.spec_from_file_location("start_under_test", START_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def start():
    return load_start()


# ---------------------------------------------------------------- old Python

def test_python_too_old(start):
    problem = start.python_too_old(version_info=(3, 9, 13))
    assert problem and "3.11" in problem and "3.9.13" in problem
    assert start.python_too_old(version_info=(3, 10, 0))
    assert start.python_too_old(version_info=(3, 11, 0)) is None
    assert start.python_too_old(version_info=(3, 13, 1)) is None


# ---------------------------------------------------------------- disk full

def test_disk_problem(start):
    problem = start.disk_problem(free=500 * (1024 ** 2))  # 500 MB
    assert problem and "2 GB" in problem and "0.5 GB" in problem
    assert start.disk_problem(free=3 * (1024 ** 3)) is None


def test_writable_problem(start, tmp_path):
    assert start.writable_problem(tmp_path) is None
    # a read-only folder: chmod does not work on Windows the unix way,
    # so the check is exercised through a path that cannot be written
    missing = tmp_path / "no" / "such" / "folder"
    # os.access on a missing path is False: the sentence is the same
    assert start.writable_problem(missing) is not None


# ---------------------------------------------------------------- the network

def test_network_ok_without_network(start, monkeypatch):
    def refused(*args, **kwargs):
        raise OSError("no network")

    monkeypatch.setattr(start.socket, "create_connection", refused)
    assert start.network_ok() is False


def test_network_ok_with_network(start, monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(
        start.socket, "create_connection", lambda *a, **k: FakeSocket()
    )
    assert start.network_ok() is True


# ---------------------------------------------------------------- missing core

def test_core_source_from_the_folder(start, monkeypatch, tmp_path):
    core = tmp_path / "CVE_Prioritizer"
    core.mkdir()
    (core / "pyproject.toml").write_text("[project]", encoding="utf-8")
    monkeypatch.setattr(start, "CORE_DIR", core)
    what, where = start.core_source()
    assert what == "the folder ../CVE_Prioritizer"
    assert Path(where) == core


def test_core_source_from_the_address(start, monkeypatch, tmp_path):
    monkeypatch.setattr(start, "CORE_DIR", tmp_path / "not-there")
    what, where = start.core_source()
    assert what == "the address in the README"
    assert where == start.CORE_REQUIREMENT


def test_the_core_requirement_is_named_and_pinned(start):
    # pip needs a name with a git address; check the text with pip's own
    # requirement parser (the packaging project pip vendors)
    from packaging.requirements import Requirement

    req = Requirement(start.CORE_REQUIREMENT)
    assert req.name == "cve-prioritizer"
    assert req.url == f"git+{start.CORE_URL}@{start.CORE_COMMIT}"
    assert not req.extras
    assert f"@{start.CORE_COMMIT}" in start.CORE_REQUIREMENT


# ---------------------------------------------------------------- the workflow

def test_every_action_is_named_by_a_commit_hash(start):
    # task 59: every action of the workflow is named by its commit hash,
    # the version in the comment next to it
    uses_lines = [
        line.strip() for line in WORKFLOW.read_text(encoding="utf-8").splitlines()
        if "uses:" in line
    ]
    assert uses_lines, "the workflow has no action"
    for line in uses_lines:
        name, _, ref = line.partition("uses:")
        name, _, comment = ref.partition("#")
        pin = name.strip()
        assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", pin), (
            f"the action is not pinned by a 40-hex commit hash: {pin}"
        )
        version = comment.strip()
        assert re.fullmatch(r"v\d+\.\d+(\.\d+)?", version), (
            f"the comment names no version: {line}"
        )


def test_the_workflow_checks_out_the_core_commit_the_start_pins(start):
    # task 59: the core repository is checked out at the commit start.py
    # pins (CORE_COMMIT), so CI tests what the start installs
    text = WORKFLOW.read_text(encoding="utf-8")
    assert f"ref: {start.CORE_COMMIT}" in text
    assert f"@{start.CORE_COMMIT}" in start.CORE_REQUIREMENT


def test_the_workflow_installs_the_two_packages(start):
    # the workflow installs the same packages start.py installs (task 59)
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "./CVE_Prioritizer" in text
    assert "./cve_prioritizer_serve/lib[dev]" in text
    assert "./cve_prioritizer_serve/api[dev]" in text


def test_install_packages_from_the_address(start, monkeypatch, tmp_path):
    # no folder next door: pip gets the named requirement, not editable
    # (task 59: core, then the lock with --require-hashes, then the two
    # packages with --no-deps --no-build-isolation)
    seen = []

    class FakeResult:
        returncode = 0

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return FakeResult()

    monkeypatch.setattr(start, "CORE_DIR", tmp_path / "not-there")
    monkeypatch.setattr(start, "venv_python", lambda: Path(sys.executable))
    monkeypatch.setattr(start.subprocess, "run", fake_run)
    assert start.install_packages(log=lambda line: None) is None
    assert len(seen) == 3
    core_cmd = seen[0]
    assert "-e" not in core_cmd  # the address install is never editable
    assert start.CORE_REQUIREMENT in core_cmd
    lock_cmd = seen[1]
    assert "--require-hashes" in lock_cmd
    assert "-r" in lock_cmd and lock_cmd[lock_cmd.index("-r") + 1] == str(
        start.REPO / "requirements.lock"
    )
    own_cmd = seen[2]
    assert "--no-deps" in own_cmd
    assert "--no-build-isolation" in own_cmd
    assert str(start.REPO / "lib") in own_cmd
    assert str(start.REPO / "api") in own_cmd


def test_install_packages_from_the_folder(start, monkeypatch, tmp_path):
    # the folder next door stays an editable install of the path, and the
    # lock step runs between the core and the two packages
    seen = []

    class FakeResult:
        returncode = 0

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return FakeResult()

    core = tmp_path / "CVE_Prioritizer"
    core.mkdir()
    (core / "pyproject.toml").write_text("[project]", encoding="utf-8")
    monkeypatch.setattr(start, "CORE_DIR", core)
    monkeypatch.setattr(start, "venv_python", lambda: Path(sys.executable))
    monkeypatch.setattr(start.subprocess, "run", fake_run)
    assert start.install_packages(log=lambda line: None) is None
    assert len(seen) == 3
    core_cmd = seen[0]
    assert "-e" in core_cmd
    assert str(core) in core_cmd
    lock_cmd = seen[1]
    assert "--require-hashes" in lock_cmd
    own_cmd = seen[2]
    assert "--no-deps" in own_cmd
    assert "--no-build-isolation" in own_cmd


def test_install_packages_names_which_step_failed(start, monkeypatch):
    # task 59: each of the three pip steps has its own plain sentence
    def failing_on(step):
        calls = []

        class FakeResult:
            returncode = 0

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == step:
                raise subprocess.CalledProcessError(1, cmd)
            return FakeResult()

        return fake_run

    monkeypatch.setattr(start, "venv_python", lambda: Path(sys.executable))
    monkeypatch.setattr(start, "CORE_DIR", start.REPO.parent / "not-there")

    # the core fails: one sentence naming the address
    monkeypatch.setattr(start.subprocess, "run", failing_on(1))
    problem = start.install_packages(log=lambda line: None)
    assert problem and "core from the address" in problem

    # the core works, the lock fails: one sentence naming the lock
    monkeypatch.setattr(start.subprocess, "run", failing_on(2))
    problem = start.install_packages(log=lambda line: None)
    assert problem and "locked packages" in problem


def test_a_failing_pip_is_one_plain_sentence(start, monkeypatch):
    def boom(cmd, **kwargs):
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(start, "venv_ready", lambda: True)
    monkeypatch.setattr(start, "old_packages_installed", lambda: False)
    monkeypatch.setattr(start, "packages_installed", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: True)
    monkeypatch.setattr(start, "CORE_DIR", start.REPO.parent / "not-there")
    monkeypatch.setattr(start.subprocess, "run", boom)
    problem = start.prepare_venv(log=lambda line: None)
    assert problem is not None
    assert "\n" not in problem          # one sentence, no traceback
    assert "Traceback" not in problem
    assert "CVE_Prioritizer" in problem  # it names the folder next door
    assert "next door" in problem


# ---------------------------------------------------------------- the rename

def test_old_packages_detection(start, monkeypatch):
    seen = {}

    class FakeResult:
        def __init__(self, returncode):
            self.returncode = returncode

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        return FakeResult(seen.get("rc", 1))

    monkeypatch.setattr(start, "venv_python", lambda: Path(sys.executable))
    monkeypatch.setattr(start.subprocess, "run", fake_run)
    seen["rc"] = 0
    assert start.old_packages_installed() is True
    seen["rc"] = 1
    assert start.old_packages_installed() is False
    code = seen["cmd"][-1]
    assert "cve-prioritizer-lib" in code
    assert "cve-prioritizer-serve" in code


def test_old_packages_without_a_venv(start, monkeypatch):
    monkeypatch.setattr(
        start, "venv_python", lambda: start.REPO / "no-such-python.exe"
    )
    assert start.old_packages_installed() is False


def test_uninstall_old_packages(start, monkeypatch, tmp_path):
    seen = []

    class FakeResult:
        returncode = 0

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return FakeResult()

    stale = tmp_path / "cve_prioritizer_lib.egg-info"
    stale.mkdir()  # the old editable install's leftover metadata
    monkeypatch.setattr(start, "venv_python", lambda: Path(sys.executable))
    monkeypatch.setattr(start.subprocess, "run", fake_run)
    monkeypatch.setattr(start, "STALE_EGG_INFO", (stale,))
    start.uninstall_old_packages(log=lambda line: None)
    assert len(seen) == 1
    joined = " ".join(seen[0])
    assert "uninstall" in joined
    assert "cve-prioritizer-lib" in joined
    assert "cve-prioritizer-serve" in joined
    assert not stale.exists()  # the stale metadata goes with the names


def test_prepare_venv_migrates_the_old_names(start, monkeypatch):
    calls = []
    monkeypatch.setattr(start, "venv_ready", lambda: True)
    monkeypatch.setattr(start, "old_packages_installed", lambda: True)
    monkeypatch.setattr(
        start, "uninstall_old_packages",
        lambda log=None: calls.append("uninstall"),
    )
    monkeypatch.setattr(start, "packages_installed", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: True)
    monkeypatch.setattr(
        start, "install_packages", lambda log=None: calls.append("install")
    )
    assert start.prepare_venv(log=lambda line: None) is None
    assert calls == ["uninstall", "install"]


def test_prepare_venv_fresh_venv(start, monkeypatch):
    calls = []
    monkeypatch.setattr(start, "venv_ready", lambda: False)
    monkeypatch.setattr(start, "create_venv", lambda: calls.append("create"))
    monkeypatch.setattr(
        start, "old_packages_installed",
        lambda: calls.append("old") or True,
    )
    monkeypatch.setattr(
        start, "uninstall_old_packages",
        lambda log=None: calls.append("uninstall"),
    )
    monkeypatch.setattr(start, "packages_installed", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: True)
    monkeypatch.setattr(
        start, "install_packages", lambda log=None: calls.append("install")
    )
    assert start.prepare_venv(log=lambda line: None) is None
    assert calls == ["create", "install"]  # a fresh venv has no old names


def test_prepare_venv_up_to_date(start, monkeypatch):
    calls = []
    monkeypatch.setattr(start, "venv_ready", lambda: True)
    monkeypatch.setattr(
        start, "old_packages_installed",
        lambda: calls.append("old") or False,
    )
    monkeypatch.setattr(
        start, "uninstall_old_packages",
        lambda log=None: calls.append("uninstall"),
    )
    monkeypatch.setattr(start, "packages_installed", lambda: True)
    monkeypatch.setattr(
        start, "network_ok", lambda: calls.append("network") or True
    )
    monkeypatch.setattr(
        start, "install_packages", lambda log=None: calls.append("install")
    )
    assert start.prepare_venv(log=lambda line: None) is None
    assert calls == ["old"]  # checked, nothing old, nothing to do


def test_prepare_venv_no_network(start, monkeypatch):
    monkeypatch.setattr(start, "venv_ready", lambda: True)
    monkeypatch.setattr(start, "old_packages_installed", lambda: False)
    monkeypatch.setattr(start, "packages_installed", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: False)
    problem = start.prepare_venv(log=lambda line: None)
    assert problem and "No network" in problem


# ---------------------------------------------------------------- finding the site

def test_site_candidates_order(start):
    # rule 3 of the rename: the new name first, the folder before it second
    names = [path.parent.name for path in start.SITE_CANDIDATES]
    assert names == ["cveque-view", "cve_prioritizer_view"]


def test_find_site_the_argument_wins(start, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html></html>", encoding="utf-8")
    found, note = start.find_site(
        cli_site=str(site), env={"THREAT_SITE_DIR": str(tmp_path / "no")},
        candidates=[tmp_path / "no2"],
    )
    assert found == site
    assert note == "the --site argument"


def test_find_site_the_environment(start, tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html></html>", encoding="utf-8")
    found, note = start.find_site(env={"THREAT_SITE_DIR": str(site)})
    assert found == site
    assert note == "THREAT_SITE_DIR"


def test_find_site_the_new_name_first(start, tmp_path):
    # both page repositories next door: the new name wins
    new = tmp_path / "cveque-view" / "site"
    old = tmp_path / "cve_prioritizer_view" / "site"
    for site in (new, old):
        site.mkdir(parents=True)
        (site / "index.html").write_text("<html></html>", encoding="utf-8")
    found, note = start.find_site(env={}, candidates=[new, old])
    assert found == new
    assert "next door" in note


def test_find_site_the_old_name_second(start, tmp_path):
    # only the folder before the rename exists: it is found
    old = tmp_path / "cve_prioritizer_view" / "site"
    old.mkdir(parents=True)
    (old / "index.html").write_text("<html></html>", encoding="utf-8")
    missing = tmp_path / "cveque-view" / "site"
    found, _note = start.find_site(env={}, candidates=[missing, old])
    assert found == old


def test_find_site_the_default_candidates(start, monkeypatch, tmp_path):
    # the module's own candidates, in order
    new = tmp_path / "cveque-view" / "site"
    old = tmp_path / "cve_prioritizer_view" / "site"
    for site in (new, old):
        site.mkdir(parents=True)
        (site / "index.html").write_text("<html></html>", encoding="utf-8")
    monkeypatch.setattr(start, "SITE_CANDIDATES", (new, old))
    found, _note = start.find_site(env={})
    assert found == new


def test_find_site_without_one(start, tmp_path):
    found, note = start.find_site(env={},
                                  candidates=[tmp_path / "nothing"])
    assert found is None
    assert note == "no site folder found: API only"


def test_find_site_a_folder_without_index_html(start, tmp_path):
    # an empty folder is not a site: the neighbour rule looks for index.html
    found, _note = start.find_site(env={}, candidates=[tmp_path])
    assert found is None


# ---------------------------------------------------------------- the port

def test_probe_host_maps_the_wildcards(start):
    assert start.probe_host("0.0.0.0") == "127.0.0.1"
    assert start.probe_host("::") == "::1"
    assert start.probe_host("127.0.0.1") == "127.0.0.1"
    assert start.probe_host("192.168.1.5") == "192.168.1.5"


def test_port_free_follows_the_address_family(start):
    try:
        busy = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        busy.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback on this machine")
    with busy:
        port = busy.getsockname()[1]
        assert not start.port_free(port, "::1")   # the busy one
        assert start.port_free(port, "127.0.0.1")  # the other family


def test_pick_port_checks_the_bind_address(start, monkeypatch):
    seen = []
    monkeypatch.setattr(
        start, "port_free",
        lambda port, host="127.0.0.1": (seen.append((port, host)), True)[1],
    )
    assert start.pick_port(9000, host="::1") == 9000
    assert seen == [(9000, "::1")]


def test_wait_for_answer_asks_the_bind_address(start, monkeypatch):
    seen = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            pass

    def fake_urlopen(url, timeout=None):
        seen["url"] = url
        return FakeResponse()

    monkeypatch.setattr(start.urllib.request, "urlopen", fake_urlopen)
    assert start.wait_for_answer(8765, FakeProcess(), host="::1") is True
    assert seen["url"] == "http://[::1]:8765/api/v1/health"
    assert start.wait_for_answer(8765, FakeProcess(), host="0.0.0.0") is True
    assert seen["url"] == "http://127.0.0.1:8765/api/v1/health"


def test_port_taken_tries_the_next(start):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("127.0.0.1", 0))
        busy_port = busy.getsockname()[1]
        lines = []
        chosen = start.pick_port(busy_port, log=lines.append)
        assert chosen != busy_port
        assert start.port_free(chosen)
        assert any("is taken" in line for line in lines)


def test_port_all_taken(start):
    # ten ports in a row that are free, then held by this suite
    base = None
    for guess in range(20000, 40000):
        if not start.port_free(guess):
            continue  # one bind per guess until a free one is found
        if all(start.port_free(guess + i) for i in range(1, 10)):
            base = guess
            break
    assert base is not None
    held = []
    try:
        for i in range(10):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", base + i))
            held.append(sock)
        assert start.pick_port(base, log=lambda line: None) is None
    finally:
        for sock in held:
            sock.close()


def test_wanted_port(start, monkeypatch):
    assert start.wanted_port(cli_port=9001) == 9001
    monkeypatch.delenv("THREAT_PORT", raising=False)
    assert start.wanted_port() == start.DEFAULT_PORT
    monkeypatch.setenv("THREAT_PORT", "9123")
    assert start.wanted_port() == 9123
    monkeypatch.setenv("THREAT_PORT", "not a number")
    assert start.wanted_port() == start.DEFAULT_PORT


def test_start_leaves_the_warning_to_the_server(start):
    # task 59: start.py stays stdlib-only and has no warning of its own;
    # the server child prints the sentence for both entry points
    assert not hasattr(start, "host_warning")


# ---------------------------------------------------------------- the machine names

def test_machine_hosts_name_and_addresses(start, monkeypatch):
    monkeypatch.setattr(start.socket, "gethostname", lambda: "MyPC")
    monkeypatch.setattr(
        start.socket, "getaddrinfo",
        lambda name, port: [
            (None, None, None, None, ("127.0.0.1", 0)),
            (None, None, None, None, ("192.168.1.5", 0)),
            (None, None, None, None, ("fe80::1", 0, 0)),
            (None, None, None, None, ("192.168.1.5", 0)),  # a repeat
        ],
    )
    hosts = start.machine_hosts()
    assert hosts == ["mypc", "127.0.0.1", "192.168.1.5", "fe80::1"]


def test_machine_hosts_without_addresses(start, monkeypatch):
    monkeypatch.setattr(start.socket, "gethostname", lambda: "MyPC")

    def refused(*args, **kwargs):
        raise OSError("no names")

    monkeypatch.setattr(start.socket, "getaddrinfo", refused)
    assert start.machine_hosts() == ["mypc"]


def test_machine_hosts_without_a_name(start, monkeypatch):
    def refused(*args, **kwargs):
        raise OSError("no name")

    monkeypatch.setattr(start.socket, "gethostname", refused)
    assert start.machine_hosts() == []


def test_start_server_passes_the_machine_names(start, monkeypatch, tmp_path):
    seen = {}

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            seen["cmd"] = cmd
            seen["env"] = kwargs.get("env")

    monkeypatch.setattr(start.subprocess, "Popen", FakePopen)
    monkeypatch.setenv("THREAT_ALLOWED_HOSTS", "app.example")
    start.start_server(8765, None, "0.0.0.0",
                       extra_hosts=["mypc", "192.168.1.5", "app.example"])
    allowed = seen["env"]["THREAT_ALLOWED_HOSTS"]
    assert allowed == "app.example,mypc,192.168.1.5"  # the operator's kept
    assert seen["env"]["THREAT_EXPORT"] == "on"


def test_start_server_without_machine_names(start, monkeypatch):
    seen = {}

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            seen["env"] = kwargs.get("env")

    monkeypatch.setattr(start.subprocess, "Popen", FakePopen)
    monkeypatch.delenv("THREAT_ALLOWED_HOSTS", raising=False)
    start.start_server(8765, None, "127.0.0.1")
    assert "THREAT_ALLOWED_HOSTS" not in seen["env"]


def test_announce_hosts_names_them(start):
    lines = []
    start.announce_hosts(["mypc", "192.168.1.5"], log=lines.append)
    assert len(lines) == 1
    assert "mypc" in lines[0] and "192.168.1.5" in lines[0]
    lines.clear()
    start.announce_hosts([], log=lines.append)
    assert lines == []  # nothing extra to say for the local default


# ---------------------------------------------------------------- the answer

class FakeProcess:
    def __init__(self, exit_code=None):
        self.exit_code = exit_code

    def poll(self):
        return self.exit_code


def test_wait_for_answer_a_503_is_an_answer(start):
    def probe():
        raise urllib.error.HTTPError(
            "http://x", 503, "Service Unavailable", {}, None
        )

    assert start.wait_for_answer(1, FakeProcess(), probe=probe) is True


def test_wait_for_answer_a_200_is_an_answer(start):
    assert start.wait_for_answer(1, FakeProcess(), probe=lambda: None) is True


def test_wait_for_answer_retries_then_answers(start):
    calls = []

    def probe():
        calls.append(1)
        if len(calls) < 3:
            raise urllib.error.URLError("refused")

    assert start.wait_for_answer(
        1, FakeProcess(), probe=probe, sleep=lambda _: None
    ) is True
    assert len(calls) == 3


def test_wait_for_answer_a_dead_server(start):
    def probe():
        raise AssertionError("must not be asked of a dead server")

    assert start.wait_for_answer(1, FakeProcess(exit_code=1), probe=probe) \
        is False


# ---------------------------------------------------------------- the sweep
# Task 35 removed the sweep from start.py: a stopped start used to delete
# half-built files without holding the refresh lock, which could delete
# the running build of another server. The library removes half-built
# builds and stale temp files at the next refresh, under the lock, so the
# copy in start.py is gone. The tests below pin the new rule.

def test_stop_leaves_the_files_to_the_next_refresh(start, tmp_path, monkeypatch):
    monkeypatch.setattr(start, "STOP_GRACE", 0.2)  # the mechanism, not the wait
    data = tmp_path / "data"
    (data / "cache").mkdir(parents=True)
    (data / "cache" / "x.part").write_bytes(b"left")
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"]
    )
    began = time.monotonic()
    code = start.stop(child)
    elapsed = time.monotonic() - began
    assert code == 0
    assert elapsed < 2.0
    # nothing is deleted: the library cleans at the next refresh, under
    # the refresh lock, so another server's running build is safe
    assert (data / "cache" / "x.part").exists()


def test_there_is_no_sweep_left(start):
    # the cleanup copy is removed from start.py, not kept and guarded
    assert not hasattr(start, "sweep_orphans")
    assert not hasattr(start, "remove_quietly")
    assert not hasattr(start, "has_built_at")


def test_check_reports_the_env_data_dir(start, monkeypatch, tmp_path, capsys):
    # --check must look at the data folder the server really uses
    db = tmp_path / "threat-20261222T000000Z.db"
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
        conn.execute("INSERT INTO meta VALUES ('built_at', '2026-12-22T00:00:00Z')")
        conn.commit()
    finally:
        conn.close()
    (tmp_path / "current.txt").write_text(db.name, encoding="utf-8")
    (tmp_path / "files").mkdir()
    (tmp_path / "files" / "index.json").write_text("{}", encoding="utf-8")

    monkeypatch.setenv("THREAT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(start, "DATA_DIR", tmp_path / "repo-default")
    monkeypatch.setattr(start, "disk_free_bytes", lambda *a, **k: 3 * (1024 ** 3))
    monkeypatch.setattr(start, "venv_ready", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: True)
    args = start.parse_args(["--check"])
    start.run_check(args)
    out = capsys.readouterr().out
    assert "snapshot: present" in out
    assert "data files: present" in out


def test_check_without_the_env_uses_the_repo_data_dir(start, monkeypatch, tmp_path, capsys):
    # no THREAT_DATA_DIR: the report is about the repo's own data folder
    monkeypatch.delenv("THREAT_DATA_DIR", raising=False)
    monkeypatch.setattr(start, "DATA_DIR", tmp_path / "no-data")
    monkeypatch.setattr(start, "disk_free_bytes", lambda *a, **k: 3 * (1024 ** 3))
    monkeypatch.setattr(start, "venv_ready", lambda: False)
    monkeypatch.setattr(start, "network_ok", lambda: True)
    args = start.parse_args(["--check"])
    start.run_check(args)
    out = capsys.readouterr().out
    assert "snapshot: missing" in out
    assert "data files: missing" in out


def test_venv_paths(start):
    py = start.venv_python()
    expected = "python.exe" if os.name == "nt" else "python"
    assert py.name == expected
    assert ".venv" in str(py)
