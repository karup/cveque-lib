# CVEQue (cveque-lib)

A read-only HTTP API and a library that rank a list of CVEs by patch priority, from a local snapshot of NVD, EPSS and CISA KEV data. Python 3.11 or newer. `lib/` is `cveque_lib` (the library, no web framework); `api/` is `cveque_api` (the thin HTTP layer).

## Setup and tests

The steps are in README.md ("Setup", "By hand"). From the repository root:

- Windows: `.venv\Scripts\python -m pytest`
- Linux/macOS: `.venv/bin/python -m pytest`

Unit tests never use the network. Each suite also runs alone: `.venv\Scripts\python -m pytest lib/tests` or `api/tests`.

## Where things are

- `lib/src/cveque_lib/`: the library. `rules.py` brings in the priority rules (from our fork of CVE_Prioritizer, the commit in `requirements-core.txt`), `store.py` the snapshot database, `refresh.py` the download job, `sources.py` the feed downloads and parsing, `service.py` the operations (score, lookup, overview, environment, sources), `export.py` the static files at /data/, `plugins/` the per-CVE values, `environment/` the decision table data.
- `api/src/cveque_api/`: the HTTP layer. `app.py` the route table, `web.py` the server and its headers, `data_files.py` the /data/ serving and the export scheduling, `__main__.py` the command.
- `start.py`: the one-command start (standard library only).
- `docs/api-contract.md`: the fixed API contract; `docs/data-files.md`: the data files.
- `tools/`: maintainer scripts (the lock file, the recorded responses, the reported names).

## Rules

- The library does all work; the API only passes through: a request becomes one library call (`lib.run`) and the library's answer goes out. No `if` about a value, no database, no loop over results in the API.
- The API imports only the public library names (`Library`, `LibraryError`, the config); the library imports no web name. Both are kept by tests: `lib/tests/test_boundaries.py`, `api/tests/test_boundaries.py`.
- A refactor never changes an answer: the recorded requests in `api/tests/fixtures/recorded_responses.json` stay byte-identical; if one differs, the code is wrong, not the fixture.
- `docs/api-contract.md` is fixed. Do not change it or drift from it; report problems instead.
- The priority rules live in the fork of CVE_Prioritizer (`scripts/scoring.py`), only `rules.py` imports them; a new commit in `requirements-core.txt` and `lib/pyproject.toml` can change priorities, open an issue first.
- The API never calls outside services while answering a request; only the refresh job downloads.
- Every submitted CVE gets a row. Never log request bodies or CVE lists.
- No secrets in code, logs, commits or prompts; no CVE lists in logs.
- Commit or push only when the person you work for asks.
