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
