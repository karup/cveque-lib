# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Added

- Product and version lookup: `GET /api/v1/products` finds a product by
  name, `POST /api/v1/lookup` answers which CVEs affect the products and
  versions someone runs, from the NVD feeds every refresh already reads.
  The snapshot grows a `products` and an `affects` table, filled in the same
  pass that imports a feed year and rebuilt with it; a CVE the data cannot
  decide is a `maybe` (`platform`, `update` or `version`), never dropped,
  and a list is never cut. `SCHEMA_VERSION` is 4, so an old snapshot is
  rebuilt before the new endpoints answer; one built with the first version
  3 never errors, it answers as if it had no product data until it is rebuilt.
- Data plugins: a plugin adds values per CVE while the snapshot is
  refreshed and writes into it; requests read the snapshot and never load
  or run plugin code, and plugin data never changes a priority. Shipped:
  `nvd_extra` (CISA assessment and links, the default) and `metasploit`
  (module counts). Every `<data dir>/custom/*.csv` becomes a source of
  its own. New `GET /api/v1/sources`; `POST /score` accepts `metrics`;
  Results carry `published` and `extra`. `THREAT_PLUGINS` selects the
  plugins; a failing plugin keeps the older data and the refresh goes on.
- Read-only HTTP API over a local snapshot of NVD, EPSS and CISA KEV data.
  Endpoints: `GET /api/v1/health`, `GET /api/v1/meta`, `POST /api/v1/score`,
  `GET /api/v1/cves/{id}`.
- Refresh job that downloads the bulk feeds, builds a SQLite snapshot, and
  swaps it in through a pointer file. Fast path re-imports only feed years
  whose checksum changed.
- Priority rules come from the installed `scripts.scoring` library of
  CVE_Prioritizer; they are never reimplemented here.
- Optional background auto-refresh, optional static site serving, gzip
  compression, security headers, and per-request CVSS/EPSS thresholds.
- `facts`: each Result and each `cves` entry carries the CISA decision
  table inputs (automatable, impact, network, weakness) under `facts`, with
  `estimated` naming the ones worked out from the CVSS vector because CISA
  has not assessed them; `POST /score` and `POST /lookup` accept
  `"facts": true`, and `GET /api/v1/cves/{id}` always carries them.
- `update`: each `POST /lookup` system also carries `update`, the highest
  `fixed_in` of its `affected` with how many affected CVEs it repairs and
  the count it was measured against.
- `GET /api/v1/environment` serves the CISA decision table and building
  blocks, with an ETag and 304 revalidation; the data ships in the package
  and is checked by `python -m cve_prioritizer_lib check-environment`.

### Changed

- The code split into a library and a thin API. `lib/` (package
  `cve_prioritizer_lib`) does all the work: snapshot, refresh, scoring,
  facts, decision table, plugins and the operations table; it has no web
  framework and works without one. `api/` (package
  `cve_prioritizer_serve`) only passes through: a route table, one
  dispatcher, the error map and the HTTP middleware. The answers do not
  change: the 61 recorded requests of
  `api/tests/fixtures/recorded_responses.json` are byte-identical after
  the split. `python -m cve_prioritizer_serve.refresh` is now
  `python -m cve_prioritizer_lib refresh`, the checker is
  `python -m cve_prioritizer_lib check-environment`, and the plugins
  import from `cve_prioritizer_lib.plugins`. The library can be used
  without a server: `from cve_prioritizer_lib import Library, Settings`.
