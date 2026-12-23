# Contributing

Thanks for your interest in improving this project.

## Setup

This service needs the core scoring library from the CVE_Prioritizer
repository installed next to it (the view repository is only needed to
try `--site` locally). From a parent folder that contains both
repositories:

```
cd cve_prioritizer_serve
python -m venv .venv
.venv\Scripts\python -m pip install -e ..\CVE_Prioritizer   # Windows
.venv/bin/python -m pip install -e ../CVE_Prioritizer       # macOS/Linux
.venv\Scripts\python -m pip install -e ".\lib[dev]" -e ".\api[dev]"
```

On macOS/Linux use `.venv/bin/python` for every command below.

## The lock file (`requirements.lock`)

`start.py` installs the dependencies from `requirements.lock` with
`--require-hashes`: the exact versions and sha256 hashes this repository
was tested with, not whatever PyPI holds today. The two packages of this
repository are installed separately, from the folder, with `--no-deps`.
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

## Tests

```
.venv\Scripts\python -m pytest
```

Both suites run from the repository root: the library tests are in
`lib/tests`, the API tests in `api/tests`; each also runs alone
(`.venv\Scripts\python -m pytest lib/tests`). Tests never use the network.
Downloads in tests go through a fake HTTP session, and all fixtures are
inline. If you add a feature, add a test that fails without it.

No linter or formatter is configured; style is checked in review. To run
the server locally for manual testing, follow the Quick start in README.md.

## Rules that matter to outsiders

- The library (`lib/`, `cveque_lib`) does all work; the API
  (`api/`, `cveque_api`) only passes through. The API imports
  only the public library names and names no database table or CVE field.
- The API contract in `docs/api-contract.md` is fixed. Do not change request
  or response shapes in a pull request. Open an issue first; contract
  changes are decided before code.
- Priority rules live in the core repository's `scripts/scoring` module.
  Never copy or reimplement them here.
- Every CVE id a user submits gets exactly one row back, with a status.
  Never drop one silently.
- Never log request bodies or CVE lists.
- The API never calls outside services while answering a request. Only the
  refresh job downloads.

## Proposing a change

1. Open an issue describing the change. For anything that touches the API
   contract, describe the exact request and response first.
2. Fork, make the change with tests, and open a pull request against `main`.
3. Keep changes small and focused. Mention in the pull request which tests
   you ran and their output.
