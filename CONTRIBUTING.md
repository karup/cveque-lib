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

- The library (`lib/`, `cve_prioritizer_lib`) does all work; the API
  (`api/`, `cve_prioritizer_serve`) only passes through. The API imports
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
