# cve_prioritizer_serve

A read-only HTTP API that answers "which of these CVEs should I patch
first?" from a local snapshot of NVD, EPSS and CISA KEV data. A companion
web page lives in the [cve_prioritizer_view](https://github.com/karup/cve_prioritizer_view)
repository and is served with `--site`. To get daily updates, run the
server with `--auto-refresh`: it refreshes the snapshot in the background
whenever it is over 24 h old.

There is no login. The server binds to 127.0.0.1 by default so only your
own machine can reach it. If you need other machines to reach it, put it
behind a reverse proxy with access control and rate limits; do not expose
it directly.

## Quick start

You need two repositories side by side (a third if you also want the web
page), and Python 3.11 or newer.

### Windows

From a folder that will hold the repositories:

```
git clone https://github.com/karup/CVE_Prioritizer
git clone https://github.com/karup/cve_prioritizer_serve
git clone https://github.com/karup/cve_prioritizer_view

cd cve_prioritizer_serve
python -m venv .venv
.venv\Scripts\python -m pip install -e ..\CVE_Prioritizer
.venv\Scripts\python -m pip install -e .
.venv\Scripts\python -m cve_prioritizer_serve.refresh
.venv\Scripts\python -m cve_prioritizer_serve --site ..\cve_prioritizer_view\site
```

### macOS and Linux

From the same parent folder:

```
git clone https://github.com/karup/CVE_Prioritizer
git clone https://github.com/karup/cve_prioritizer_serve
git clone https://github.com/karup/cve_prioritizer_view

cd cve_prioritizer_serve
python3 -m venv .venv
.venv/bin/python -m pip install -e ../CVE_Prioritizer
.venv/bin/python -m pip install -e .
.venv/bin/python -m cve_prioritizer_serve.refresh
.venv/bin/python -m cve_prioritizer_serve --site ../cve_prioritizer_view/site
```

Then open http://127.0.0.1:8765. The server answers `no_data` until the
refresh step has completed.

Notes on the first run:

- For a small development build instead of the full snapshot:
  `python -m cve_prioritizer_serve.refresh --years 2024 --data-dir data-test`.

- The refresh downloads about 300 MB of public feeds and takes a few
  minutes (measured: about 95 s on a fast connection). It writes the
  snapshot into `data/`.
- Disk use grows to about 1.1 GB after the first two refreshes: the
  current build (about 445 MB), the previous build (about 445 MB, kept so
  the swap can fail safely) and the download cache (about 253 MB).
  Measured total: 1,101 MB.
- `--site` serves the web page from the view repository. The folder must
  exist and contain an `index.html`; otherwise the server exits with a
  message. Without `--site`, only the API is served.

## How ranking works

Each CVE gets a priority. The rules come from the core scoring library of
CVE_Prioritizer and are the same as in its command line tool.

| Priority | Meaning |
|---|---|
| P1+ | Listed in the CISA KEV catalogue, or the CVSS vector shows active exploitation (E:A, CVSS 4 mode) |
| P1 | CVSS meets the threshold and EPSS meets the threshold |
| P2 | CVSS meets the threshold, EPSS is below it |
| P3 | EPSS meets the threshold, CVSS is below it |
| P4 | Neither threshold is met |
| Unscored | No CVSS score of any version in the snapshot, or no EPSS score |

The defaults are CVSS 6.0 and EPSS 0.2. You can change both per request.
A CVE that is in KEV or EPSS but not in the NVD snapshot still gets a row,
with status `not found`.

Which CVSS score is used: a CVE can carry several CVSS versions. A
version-3 request uses the 3.1 score, then 3.0, then 4.0, then 2.0; a
version-4 request uses 4.0, then 3.1, 3.0, 2.0. Within one version, NVD's
own score comes first, then the "Primary" rating, then the highest score.
The first version list that holds a numeric score wins, so a CVE with
only a 2.0 score is scored, not Unscored. The rules live in
`scripts.scoring` in the core repository and are never copied here.

The three data sources in one line each:

- CVSS: a 0-10 severity number for the vulnerability itself, from NVD.
- EPSS: the probability (0-1) that the vulnerability will be exploited
  in the wild within 30 days.
- KEV: CISA's catalogue of vulnerabilities known to be exploited now.

"E:A" in the table is a CVSS v4 vector component that marks confirmed
active exploitation; it only counts when you ask for `cvss_version: 4`
("CVSS 4 mode").

## Options

Environment variables (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `THREAT_DATA_DIR` | `data` | snapshot directory (databases, `current.txt`, `cache/`) |
| `THREAT_HOST` | `127.0.0.1` | bind address |
| `THREAT_PORT` | `8765` | bind port |
| `THREAT_AUTO_REFRESH` | off | `1` refreshes in the background at startup when data is missing or over 24 h old, then checks every hour (every 5 minutes while there is no data) |
| `THREAT_CORS_ORIGINS` | empty (CORS off) | comma-separated `http(s)://host[:port]` origins; no wildcard, no credentials |
| `THREAT_MAX_CVES` | `10000` | maximum ids per `/score` request |
| `THREAT_CVSS_THRESHOLD` | `6.0` | default CVSS threshold |
| `THREAT_EPSS_THRESHOLD` | `0.2` | default EPSS threshold |
| `THREAT_CVSS_VERSION` | `3` | default CVSS version (3 or 4) |
| `THREAT_SITE_DIR` | unset | folder with an `index.html` served at `/` |

Command line flags for `python -m cve_prioritizer_serve`: `--site DIR`,
`--host`, `--port`, `--auto-refresh`. Flags override the environment.

Request bodies are limited to 1 MiB. Responses over 1 KB are gzipped.
Every response carries security headers; API responses get
`Cache-Control: no-store`.

## API

The contract is in [docs/api-contract.md](docs/api-contract.md). Endpoints
under `/api/v1`: `GET /health`, `GET /meta`, `POST /score`,
`GET /cves/{id}`. There is no endpoint that triggers a refresh.

Example:

```
curl -s -X POST http://127.0.0.1:8765/api/v1/score -H "Content-Type: application/json" -d "{\"cves\": [\"CVE-2021-44228\"]}"
```

Shortened answer:

```json
{
  "meta": {"built_at": "2026-12-22T02:58:26Z", "epss_date": "2026-12-21",
           "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3},
  "summary": {"submitted": 1, "P1+": 1, "P1": 0, "P2": 0, "P3": 0,
               "P4": 0, "Unscored": 0},
  "invalid": [],
  "results": [
    {"cve": "CVE-2021-44228", "priority": "P1+",
     "reason": "Listed in CISA KEV: attackers are known to use it",
     "status": "ok",
     "cvss": {"score": 10.0, "version": "3.1", "severity": "CRITICAL",
               "vector": "CVSS:3.1/...", "source": "nvd@nist.gov"},
     "epss": {"score": 0.99999, "percentile": 1.0},
     "kev": {"added": "2021-12-10", "due": "2021-12-24",
              "ransomware": true, "name": "Apache Log4j2 Remote Code Execution Vulnerability"},
     "vendor": "Apache", "product": "Log4j2"}
  ]
}
```

Every valid unique ID gets exactly one row, in request order, even when
the snapshot does not know it. Malformed ids are listed under `invalid`
and get no row.

## Data sources

- NVD CVE feeds 2.0, 2002 to the current year:
  <https://nvd.nist.gov/feeds/json/cve/2.0/>
- EPSS: <https://epss.empiricalsecurity.com/>
- CISA Known Exploited Vulnerabilities catalogue:
  <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

This product uses data from the NVD API but is not endorsed or certified
by the NVD.

## Privacy

What is sent: only what you send to the server yourself (CVE ids and
thresholds). While answering requests the server contacts nothing
external. The refresh job downloads public feeds; your data is never part
of those requests.

What is stored: the snapshot databases and the downloaded feeds under the
data directory (default `./data`). The access log is disabled, and request
bodies or CVE lists are never logged.

## Development

```
.venv\Scripts\python -m pip install -e .[dev]
.venv\Scripts\python -m pytest
```

Tests use inline fixtures and never touch the network. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the rules that matter, and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Third-party licences

Direct dependencies and their licences:

| Package | Licence |
|---|---|
| FastAPI | MIT |
| Starlette | BSD-3-Clause |
| Uvicorn | BSD-3-Clause |
| requests | Apache-2.0 |
| ijson | BSD-3-Clause AND ISC |

Development extras: pytest (MIT), httpx (BSD-3-Clause).

## Licence and credit

This project is released under the BSD 3-Clause licence, see
[LICENSE](LICENSE).

Priority rules come from CVE_Prioritizer by TURROKS,
<https://github.com/TURROKS/CVE_Prioritizer>. This project uses the fork
at <https://github.com/karup/CVE_Prioritizer>, under its BSD 3-Clause
licence.
