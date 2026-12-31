# Contributing

Thanks for your interest in improving this project.

## Setup

The steps are the README's [Setup, "By hand"](README.md#by-hand): a
`.venv`, then this repository's two packages with the `[dev]` extras:

```
.venv\Scripts\python -m pip install -e ".\lib[dev]" -e ".\api[dev]"
```

The `[dev]` extras add the test tools. On macOS/Linux use
`.venv/bin/python` for every command below.

## Tests

The whole run from the repository root:

```
.venv\Scripts\python -m pytest
```

The parts side by side: the library tests are in `lib/tests`, the API
tests in `api/tests`, and each part also runs alone
(`.venv\Scripts\python -m pytest lib/tests`,
`.venv\Scripts\python -m pytest api/tests`); the parts can run in
separate shells at the same time. Tests never use the network.
Downloads in tests go through a fake HTTP session, and all fixtures are
inline. If you add a feature, add a test that fails without it.

No linter or formatter is configured; style is checked in review. To
run the server locally for manual testing, follow the README's "Setup".

## Rules that matter to outsiders

- The library (`lib/`, `cveque_lib`) does all work; the API
  (`api/`, `cveque_api`) only passes through. The API imports
  only the public library names and names no database table or CVE field.
- The API contract in `docs/api-contract.md` is fixed. Do not change request
  or response shapes in a pull request. Open an issue first; contract
  changes are decided before code.
- The priority rules are not in this repository: they come from our fork
  of CVE_Prioritizer (`scripts/scoring.py` in
  <https://github.com/karup/CVE_Prioritizer>), and only
  `lib/src/cveque_lib/rules.py` imports them. A change there changes
  priorities, open an issue first. To take a newer commit, change it in
  `requirements-core.txt` and `lib/pyproject.toml` together.
- Every CVE id a user submits gets exactly one row back, with a status.
  Never drop one silently.
- Never log request bodies or CVE lists.
- The API never calls outside services while answering a request. Only the
  refresh job downloads.

## Reporting a security problem

Do not open a public issue for one. [SECURITY.md](SECURITY.md) explains
how to report: GitHub's private vulnerability reporting for this
repository.

## What a contribution carries

- A contribution is under this repository's licence (`AGPL-3.0-or-later`, see
  [LICENSE](LICENSE)): by sending it you agree that it may be used
  under that licence. You keep the copyright of what you wrote.
- Reports and examples must not contain a real company's CVE list or
  system names: use a public CVE and a made-up system instead.
- Code made with an AI tool is welcome when the sender has read it and
  tested it.

## Proposing a change

1. Open an issue describing the change. For anything that touches the API
   contract, describe the exact request and response first.
2. Fork, make the change with tests, and open a pull request against `main`.
3. Keep changes small and focused. Mention in the pull request which tests
   you ran and their output.

## The lock file (`requirements.lock`)

`start.py` installs the dependencies from `requirements.lock` with
`--require-hashes`: the exact versions and sha256 hashes this repository
was tested with, not whatever PyPI holds today. The two packages of this
repository are installed separately, from the folder, with `--no-deps`,
and so are the priority rules, from `requirements-core.txt`.
The lock holds every wheel of this matrix: Windows (win32, win_amd64,
win_arm64), macOS (x86_64, arm64, universal2), Linux (glibc manylinux and
musl, x86_64 and aarch64), Python 3.11 to 3.14 (the cp311-cp314 wheels,
the abi3 wheels of those, and the pure py3 wheels). Left out on purpose:
free-threaded builds, PyPy, Android, iOS, wasm and the other Linux
architectures (i686, armv7l, ppc64le, s390x, riscv64).

To make the file new, the one command is (needs the network; run it once
by hand, never in a test, and commit the result):

```
.venv\Scripts\python tools\make_lock.py
```

On macOS/Linux use `.venv/bin/python`. The script resolves the versions
with `pip download` over the matrix, reads each distribution's wheel list
from PyPI, downloads the matrix's wheels with `pip download`, hashes every
file with `pip hash` and writes `requirements.lock`. It uses only what the
`.venv`'s pip gives plus the standard library; no new tool is installed.
