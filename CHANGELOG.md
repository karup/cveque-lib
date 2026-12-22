# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Added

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
