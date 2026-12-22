# cve_prioritizer_serve

HTTP API over a local snapshot of NVD, EPSS and CISA KEV data. Python 3.11 or newer, FastAPI, SQLite. Two packages: `lib/` is `cve_prioritizer_lib` (the library, no web framework), `api/` is `cve_prioritizer_serve` (the thin HTTP layer).

- The library does all work; the API only passes through: a request becomes one library call (`lib.run`) and the library's answer goes out. No `if` about a value, no database, no loop over results in the API.
- The API imports only the public library names (`Library`, `LibraryError`, the config); the library imports no web name. Both are kept by tests: `lib/tests/test_boundaries.py`, `api/tests/test_boundaries.py`.
- A refactor never changes an answer: the recorded requests in `api/tests/fixtures/recorded_responses.json` stay byte-identical; if one differs, the code is wrong, not the fixture.
- `docs/api-contract.md` is fixed. Do not change it or drift from it; report problems instead.
- Priority rules come from the installed `scripts.scoring` library. Never reimplement them here.
- The API never calls outside services while answering a request; only the refresh job downloads.
- Every submitted CVE gets a row. Never log request bodies or CVE lists.
- Tests: `.venv\Scripts\python -m pytest`, no network. Do not commit or push.
