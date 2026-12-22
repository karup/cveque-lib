# cve_prioritizer_serve

HTTP API over a local snapshot of NVD, EPSS and CISA KEV data. Python 3.11 or newer, FastAPI, SQLite.

- `docs/api-contract.md` is fixed. Do not change it or drift from it; report problems instead.
- Priority rules come from the installed `scripts.scoring` library. Never reimplement them here.
- The API never calls outside services while answering a request; only the refresh job downloads.
- Every submitted CVE gets a row. Never log request bodies or CVE lists.
- Tests: `.venv\Scripts\python -m pytest`, no network. Do not commit or push.
