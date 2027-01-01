# CVEQue

CVEQue ranks a list of CVEs by patch priority, from a local snapshot of
NVD, EPSS and CISA KEV data. It is for anyone who wants to answer "which
of these CVEs should I patch first?" on their own machine. The work is
done by the library `cveque_lib` (snapshot, refresh, scoring,
facts, decision table, plugins); `cveque_api` is a thin HTTP
layer over it, and the library works on its own, without a web server. A
companion web page lives in the
[cveque](https://github.com/karup/cveque)
repository and is served with `--site`. To get daily updates, run the
server with `--auto-refresh`: it refreshes the snapshot in the background
whenever it is over 24 h old.

There is no login. The server binds to 127.0.0.1 by default so only your
own machine can reach it. It also answers only requests whose Host name
the server serves: 127.0.0.1, localhost, [::1], the bind address and the
names of `THREAT_ALLOWED_HOSTS`, with any port. Any other Host, also a
missing or malformed one, gets 403, so a website in your browser cannot
read the local API by pointing its own request at it. If you need other
machines to reach it, put it behind a reverse proxy with access control
and rate limits and list the public name in `THREAT_ALLOWED_HOSTS`; do not
expose it directly.

## Setup

### What you need

- Python 3.11 or newer.
- git, to clone the repository.
- About 2 GB of free disk: the feeds, the snapshot builds and the
  download cache (the measured numbers are under "Notes on the first
  run").
- Network for the first download: the packages at the first start and
  the feeds at the first refresh. While answering requests the server
  contacts nothing external; only the refresh job downloads.

### The short way

Clone this repository and start it:

```
git clone https://github.com/karup/cveque-lib
cd cveque-lib
python start.py
```

On Linux and macOS use `python3` where the text says `python`.

`python start.py` is the one command: the first time it makes `.venv` in
the repository folder, installs the packages and starts the server with
the page and automatic refresh; later it starts at once. It works with
the system's Python; `start.py` is standard library only. The packages
it installs are:

1. the locked dependencies of `requirements.lock`, with
   `--require-hashes`: the exact versions and hashes this repository
   was tested with.
2. the priority rules, our fork of CVE_Prioritizer at the commit named in
   `requirements-core.txt`, and this repository's `lib` and `api`, from
   the folder, with `--no-deps`.

Then it starts the server (automatic refresh on, the data files written
after every refresh), serves the page when it finds one, prints the
address when the server answers and opens the browser (unless
`--no-open`). Python, disk and folder are checked first, and every
problem is one plain sentence. `python start.py --check` says what is
there and what is missing and changes nothing.

The page: clone the [cveque](https://github.com/karup/cveque) repository
beside this one and `start.py` serves it when it finds `../cveque/site`
with an `index.html`. `--site DIR` and `THREAT_SITE_DIR` name the folder
yourself. Without a site folder only the API is served, and `start.py`
says so.

### By hand

For library users and developers who want the steps without `start.py`.
Windows:

```
git clone https://github.com/karup/cveque-lib
cd cveque-lib
python -m venv .venv
.venv\Scripts\python -m pip install -e ".\lib[dev]" -e ".\api[dev]"
.venv\Scripts\python -m cveque_lib refresh
.venv\Scripts\python -m cveque_api
```

macOS and Linux:

```
git clone https://github.com/karup/cveque-lib
cd cveque-lib
python3 -m venv .venv
.venv/bin/python -m pip install -e "./lib[dev]" -e "./api[dev]"
.venv/bin/python -m cveque_lib refresh
.venv/bin/python -m cveque_api
```

The install needs the network: it downloads the dependencies from
PyPI and the priority rules from GitHub. This way also brings what the
command line tool of CVE_Prioritizer needs (pandas among it); the short
way leaves that out, because the rules do not use it. `[dev]` adds the test tools; leave it out when you do not run
the tests.

Then open http://127.0.0.1:8765. The server answers `no_data` until the
refresh step has completed. With the page beside it, start with
`.venv\Scripts\python -m cveque_api --site ..\cveque\site` (on macOS and
Linux `../cveque/site`).

### Notes on the first run

- For a small development build instead of the full snapshot:
  `.venv\Scripts\python -m cveque_lib refresh --years 2024 --data-dir data-test`
  (macOS and Linux: `.venv/bin/python`).

- The refresh downloads about 280 MB of public feeds, and on its first
  run about 310 MB more for the `osv` plugin (eight ecosystem dumps,
  cached and re-checked at most weekly). A fast refresh with no feed
  change and no `osv` took 17.9 s; the first run with the `osv`
  downloads took 103.9 s. It writes the snapshot into `data/`.

- Disk use grows to about 1.8 GB after the first refreshes: two
  builds (about 623 MB each; the current one and the previous, kept so
  the swap can fail safely) and the download cache (about 590 MB: the
  feeds plus the `osv` dumps). Measured total: 1,835 MB.

- `--site` serves the web page from the `cveque` repository. The folder
  must exist and contain an `index.html`; otherwise the server exits with a
  message. Without `--site`, only the API is served.

## How ranking works

Each CVE gets a priority. The rules are those of CVE_Prioritizer by Mario
Rojas Chinchilla; the library installs them from
[our fork](https://github.com/karup/CVE_Prioritizer) of it. The table is
the same; four details differ from the original: NVD's own score comes first when several sources rate
a CVE, a CVE with only a CVSS 4.0 score is scored too, a missing
score gives "Unscored", and every answer has a reason.

| Priority | Meaning |
|---|---|
| P1+ | Listed in the CISA KEV catalogue, or the CVSS vector shows active exploitation (E:A, CVSS 4 mode) |
| P1 | CVSS meets the threshold and EPSS meets the threshold |
| P2 | CVSS meets the threshold, EPSS is below it |
| P3 | EPSS meets the threshold, CVSS is below it |
| P4 | Neither threshold is met |
| Unscored | No CVSS score of any version in the snapshot, or no EPSS score |

The defaults are CVSS 6.0 and EPSS 0.2. You can change both per request.
A CVE that CISA lists before NVD publishes it is in the snapshot too, with
CISA's description and status `awaiting analysis`. Any other CVE that is not
in the NVD snapshot still gets a row, with status `not found`.

Which CVSS score is used: a CVE can carry several CVSS versions. A
version-3 request uses the 3.1 score, then 3.0, then 4.0, then 2.0; a
version-4 request uses 4.0, then 3.1, 3.0, 2.0. Within one version, NVD's
own score comes first, then the "Primary" rating, then the highest score.
The first version list that holds a numeric score wins, so a CVE with
only a 2.0 score is scored, not Unscored. The code is
[scripts/scoring.py](https://github.com/karup/CVE_Prioritizer/blob/main/scripts/scoring.py)
in the fork.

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
| `THREAT_ALLOWED_HOSTS` | empty | comma-separated Host names the server also answers, beside 127.0.0.1, localhost, [::1] and the bind address; any other Host gets 403. `start.py --host 0.0.0.0` adds this machine's name and addresses and prints them |
| `THREAT_MAX_CVES` | `10000` | maximum ids per `/score` request |
| `THREAT_CVSS_THRESHOLD` | `6.0` | default CVSS threshold |
| `THREAT_EPSS_THRESHOLD` | `0.2` | default EPSS threshold |
| `THREAT_CVSS_VERSION` | `3` | default CVSS version (3 or 4) |
| `THREAT_SITE_DIR` | unset | folder with an `index.html` served at `/` |
| `THREAT_EXPORT` | off | write the data files to `<data>/files/` after every good refresh and serve them read-only at `/data/`; `start.py` sets it on |
| `THREAT_PLUGINS` | `nvd_extra,osv` | comma-separated plugin specs: a shipped name (`nvd_extra`, `osv`, `metasploit`) or `package.module:ClassName`; an empty value means none |

Command line flags for `python -m cveque_api`: `--site DIR`,
`--host`, `--port`, `--auto-refresh`. Flags override the environment.

Request bodies are limited to 1 MiB. Responses over 1 KB are gzipped.
Every response carries security headers; API responses get
`Cache-Control: no-store`.

## Use the API

The contract is in [docs/api-contract.md](docs/api-contract.md). Endpoints
under `/api/v1`: `GET /health`, `GET /meta`, `POST /score`,
`GET /environment`, `GET /overview`, `GET /products`, `POST /lookup`,
`GET /sources`, `GET /cves/{id}`. There is no endpoint that triggers a
refresh. With `THREAT_EXPORT` on, the server also serves the data files
at `/data/`, read-only: the export the library writes after every refresh
(`docs/data-files.md` describes the files).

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

## Use the library

The HTTP API is a thin layer over `cveque_lib`. Other projects
use the library without a web server, and an MCP server will be a second
thin layer on it. The front door:

```python
from cveque_lib import Library, Settings

lib = Library(Settings(data_dir="data"))  # or Settings.from_env()
lib.refresh(log=print)                    # build the snapshot once

answer = lib.score(cves=["CVE-2021-44228"], facts=True)
for row in answer["results"]:
    print(row["cve"], row["priority"], row["reason"])

lib.close()
```

The answers are the same dicts the API serves, ready for JSON: also
`lib.health()`, `lib.meta()`, `lib.environment()`, `lib.sources()`,
`lib.overview("week")`, `lib.products("nginx", limit=5)`,
`lib.cve("CVE-2021-44228")` and `lib.lookup(systems=[...])`.
`lib.run(name, values)` takes plain values
(also as text, because a query string has nothing else), checks them
against the operation's fields and calls it; `lib.operations()` is the
table of what the library can do, and `operation.json_schema()` a JSON
Schema of its input. Errors are `LibraryError(code, message)` with the
codes of the contract; the library never names an HTTP status. Importing
the library or making a `Library` starts nothing and reads no environment
variable; only `Settings.from_env()` does.

The example above is also a test file (`lib/tests/test_readme_library.py`
runs it against a small snapshot), so it keeps working.

## Export the data as files

A web page can rank a list of CVEs and look up products with no server:
the library writes the whole snapshot and the environment as plain
static files. The server does it for you when `THREAT_EXPORT` is on (the
default with `start.py`): after every good refresh the export is written
to `<data>/files/` and served read-only at `/data/`; a snapshot without
an export at the start is exported in the background while the page
answers.

```
python -m cveque_lib export out
```

or `lib.export("out")` from Python. The folder must be new, empty, or
one of ours: a folder that holds other files is refused before anything
is written or renamed. The set is `index.json`, the map of
everything (every file with its size and sha256, the dates, the counts,
the fixed defaults and the NVD notice); `scores.<hash>.bin` and
`weakness.<hash>.bin`, columnar binary files with one row per CVE;
`products.<hash>.txt` and the `p/` buckets, the product search and the
version ranges; the `c/` parts, the details of every CVE (description,
CVSS, priority reason, KEV entry, plugin values, records by kind); the
answers of the overview, environment and sources operations, unchanged;
and `cases.json`, 4,300 test cases for another implementation of the
priority, the version and the update rules. Every file over 1 KB gets a `.gz` sidecar
beside it (not listed in the index), so a server can send it
pre-compressed. The files always hold the default thresholds, whatever
the operator's `THREAT_*` settings are; only public data goes in, never
anything a user asked. Sources you add yourself and the plugins from
others stay in the local API and never reach the exported files: only
the plugins that ship with the server go into them. The set is built in
a temporary folder beside the target and swapped in, and an old set is
kept for one day so open pages go on working. A folder served while it changes (the server's `<data>/files/`)
is written in place instead: the new files go in beside the old, the index
is replaced last, and the files of the set before the change are kept for
the pages that still hold them. `docs/data-files.md` describes every
file, the binary layouts and the rules, complete on its own.

## Which CVEs affect what I run

"I run nginx 1.25.3" answered from the NVD feeds every refresh already
reads: offline, in one request, and honest about what the data cannot say.
`GET /api/v1/products?q=ngin` finds the product id (`f5:nginx`) first.

A CVE's product rows come from NVD's CPE matches. A CVE whose configurations
hold no cpeMatch takes them from the reporter's `affected` field of the same
feed instead, so a CVE NVD has not given a CPE to (all 1,907 Linux kernel
CVEs of December 2026) is still found; NVD's CPE data always wins and the two
are never mixed in one CVE.

```
curl -s -X POST http://127.0.0.1:8765/api/v1/lookup -H "Content-Type: application/json" -d "{\"systems\": [{\"ref\": \"web\", \"products\": [\"f5:nginx\"], \"version\": \"1.25.3\"}]}"
```

Shortened answer:

```json
{
  "meta": {"built_at": "2026-12-22T07:07:00Z", "epss_date": "2026-12-21",
           "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3,
           "without_products": 102403},
  "systems": [
    {"ref": "web", "unknown_products": [], "not_affected": 38,
     "update": {"version": "1.26.3", "later_than": false, "repairs": 1, "of": 1},
     "near": null,
     "affected": [{"cve": "CVE-2025-23419", "fixed_in": "1.26.3",
                   "last_affected": null}],
     "maybe": [{"cve": "CVE-2022-41742", "why": "version", "fixed_in": null},
               {"cve": "CVE-2022-41741", "why": "version", "fixed_in": null}]}
  ],
  "results": [{"cve": "CVE-2022-41742", "priority": "P2", "...": "..."}]
}
```

- `affected` applies to that version. `fixed_in` is the first version outside
  the range NVD names, `null` when the data does not name one;
  `last_affected` is the last version the range names when it ends
  inclusively, `null` otherwise.
- `update` is the bound of the `affected` that repairs the most: of the two
  kinds, the higher of each CVE's `fixed_in` and `last_affected`, the
  inclusive one winning a tie; with equal repairs the lowest version, and at
  the same version `fixed_in` before `last_affected`. `later_than` says
  whether that best is an inclusive end. Updating to it or later repairs
  `repairs` of the `of` affected CVEs. It says "repairs these", never "is
  safe": a newer version can have CVEs of its own. `null` when no affected
  CVE names a bound.
- `near` is the same answer, but only bounds in the version line of the
  system's own version: three numbers for a four number build (a Windows
  10.0.26100.x), two otherwise, one for a lone major. So a person on 8.0 is
  told about the 8.0 line, not about a jump to 8.4. `null` without a
  version, without a bound in the line, when it would repair nothing, or
  when it equals the `update`.
- `maybe` means the data cannot decide, and the answer says why:
  `platform` (the CVE applies only together with other software, such as an
  operating system), `update` (only a certain update or release candidate),
  `version` (no version was given, or the two versions cannot be compared).
  Show these, never hide them.
- A Linux distribution often repairs a CVE without changing the version number
  it shows (`1.22.1-9+deb12u1`), so `affected` can be wrong for packages of a
  distribution; for those the distribution's own tracker decides.
- `not_affected` counts the CVEs of those products that do not apply to that
  version. `unknown_products` lists ids no CVE in the snapshot names.
- `without_products` counts the CVEs that name no product at all: a lookup
  cannot find them, so the page shows how many there are. A large share of
  them are recent CVEs, which NVD has not analysed yet.
- `results` carries every CVE named by any system exactly once, with the
  same content `POST /score` gives, highest priority first. Inside P2 the
  CVEs CISA itself calls automatable with total impact come first (both
  said by CISA, never an estimate from the CVSS vector), each half as
  before; `affected` and `maybe` are ordered the same way, and the order
  is the same whether or not the request asked for `facts`.

Rejected CVEs are left out everywhere. A CVE the data cannot decide is
never dropped, it becomes a `maybe`. More than 10,000 different CVEs in one
answer is refused with 422 `too_many_results`: name a version or use fewer
systems. A list is never cut. Product names and versions of a user stay out
of the log and out of every error text, as CVE lists do.

## The decision table and what a CVE gets

People patch a system once, not CVE by CVE, and the page works out a deadline
for every CVE from the CISA decision table (BOD 26-04, table 1).
`GET /api/v1/environment` serves that table together with the building blocks
(the firewalls, databases and Linux systems a person can draw), the weakness
groups and the file parsers. It works without a snapshot and carries an ETag,
so the page revalidates it with a 304.

The table and the building blocks are data in
`lib/src/cveque_lib/environment/`, with a guide (`README.md`
there). After a change, run:

    python -m cveque_lib check-environment

It checks every field, runs the `stops` examples through the rules and reports
every problem at once.

For each CVE the table asks: is it in the KEV catalogue, can the attack be
automated, how bad is the impact, is it on the network. `POST /score` and
`POST /lookup` with `"facts": true` add these answers to each Result as
`facts`; `GET /cves/{id}` always carries them. Where CISA has not assessed a
CVE, `automatable` and `impact` are worked out from the CVSS vector and
`estimated` names them; a rejected or unknown CVE gets `facts: null`.

## The first page

`GET /api/v1/overview?period=day|week|month|year` (default week) is the data
of the first page: the newest CVEs, ranked. A CVE counts when it was
published, or added to CISA's list, in the 7, 30 or 365 days before the
newest date of the snapshot, not before today, so an old snapshot still
shows something; `day` is the 24 hours before the newest publication. The priorities come from the priority rules at the
default thresholds, the same as `POST /score` works them out.

`first` holds every P1+ and P1, most urgent first, at most 1,000
(`first_total` gives the full number), each with the kind of product it
is, its display name, the way in the CVSS vector, the packages it names
(at most 4, `packages_total` counts all), the plain words the weakness
allows (`can`, never invented) and the description. `dots` holds the
others, bucketed. The answer is computed once at the end of a refresh and
stored in the snapshot; the year answer is under 500 KB and sent
compressed.

`next` is a second short list for a quiet week: the P2 CVEs CISA itself
calls easy to automate with full control (automatable with total impact,
said by CISA, never estimated), highest EPSS first, then id, at most 40
(`next_total` gives the full number). Their entries are as in `first`,
and those CVEs stay counted in `dots` too. A reader that does not know
`next` can ignore it.

`GET /api/v1/environment` carries `layouts` too: pictures of a typical
setup (SaaS, app, office, by way) that arrange CVEs by kind or way. A
layout only arranges, it never changes a priority. A new layout is data;
it needs no code. It also carries `does`, the table of what each weakness
allows (a CWE number to the plain words an attacker can do with it), so
the page can write "Attackers can …" for a CVE's weakness where it knows
the weakness from `facts`.

## Data sources

- NVD CVE feeds 2.0, 2002 to the current year:
  <https://nvd.nist.gov/feeds/json/cve/2.0/>. Each feed also carries the
  reporter's `affected` field, which a refresh reads for a CVE NVD gives no
  CPE to.
- EPSS: <https://epss.empiricalsecurity.com/>
- CISA Known Exploited Vulnerabilities catalogue:
  <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- OSV (the `osv` plugin): <https://osv.dev>; the GitHub advisories it
  mirrors are CC-BY 4.0.

This product uses data from the NVD API but is not endorsed or certified
by the NVD.

## Add your own data

Plugins add values per CVE ("CISA says: exploited", "3 Metasploit
modules", "owner: Finance"). They run only while the snapshot is refreshed
and write into it; requests read the snapshot and never load or run plugin
code, and plugin data never changes a priority.

Three plugins ship with the server:

- `nvd_extra` (default): the CISA SSVC assessment, exploit and patch
  links, the attack vector and the first weakness, from the NVD record.
- `osv` (default): the package a CVE names, from the OSV database of
  npm, PyPI, Maven, Go, Packagist, RubyGems, NuGet and crates.io
  advisories (about 36,000 CVEs NVD does not name a package for). Each
  ecosystem is downloaded at most once a week, only when its ETag
  changed, and a failed download keeps the last good data.
- `metasploit`: how many Metasploit modules name the CVE. Not in the
  default list; use `THREAT_PLUGINS=nvd_extra,metasploit` to add it.

Everything works without `osv`: the first page then shows fewer
libraries. `GET /api/v1/sources` shows every source, its metrics and its
record kinds. `POST /score`
with `"metrics": ["nvd_extra.exploitation", ...]` (at most 20, plugin
metrics only) adds their values to each Result as `extra`;
`GET /cves/{id}` carries every plugin value known for that CVE.

### A Python plugin

A plugin is a class with an id, a name, metrics and exactly one of three
methods: `rows(ctx)` (its own download; yields `(cve_id, {metric id:
value})` and replaces everything it wrote before), `nvd_values(cve)`
(values from one NVD CVE object, worked out per feed year) or
`record_rows(ctx)` (records instead of metric values; yields
`(kind, cve, key, value)`, the first kind being `packages`: ecosystem
and name). A plugin may also set `refresh_hours` to keep younger good
data without calling the plugin. This complete example reads a file of product owners; put it somewhere on PYTHONPATH and
name it `owners:OwnerPlugin` in `THREAT_PLUGINS`:

```python
# owners.py: put it somewhere on PYTHONPATH, then use
# THREAT_PLUGINS=owners:OwnerPlugin
import cveque_lib.plugins as plugins


class OwnerPlugin(plugins.Plugin):
    id = "owners"
    name = "Asset owner"
    description = "Who owns each product, from our asset list"
    version = 1  # raise it when every CVE must be worked out again
    metrics = (plugins.Metric("owner", "Owner", "text",
                              help="The team responsible"),)

    def rows(self, ctx):
        # owners.txt holds one "CVE-2021-44228: Finance" line per CVE
        ctx.log("reading owners.txt")
        with open("owners.txt", encoding="utf-8") as handle:
            for line in handle:
                cve_id, _, owner = line.partition(":")
                yield cve_id.strip(), {"owner": owner.strip()}
```

The example above is also a test file (`lib/tests/test_readme_plugin.py`
runs it), so it keeps working. The `owners.txt` it opens is looked for in
the folder the server (or the refresh) was started from; put it there or
give an absolute path.

Rules a plugin must follow: ids match `^[a-z][a-z0-9_]{1,31}$`; 1 to 20
metrics; labels up to 40 characters; help up to 200; urls https-only. A
metric may declare the question it answers (`fact`: one of `automatable`,
`impact`, `network`, `weakness`); the facts of a Result then come from the
stored manifests, and the `THREAT_PLUGINS` order decides between several.
Values are checked per type: number (finite), percent (0 to 1), flag
(true/false only), date (a real YYYY-MM-DD), category (one of its values),
text (up to 200 characters). A single bad value is skipped and counted,
with one log line per plugin; more than half bad fails the plugin and
keeps the older data (`stale`). `ctx.download(url)` goes through the same
https-only download with its size limit, into `cache/plugins/<id>/`; it
takes general options: a cache `name` (URL basenames can collide), a
`max_bytes` cap, `etag` (sends If-None-Match, a 304 keeps the cached
file) and `keep_on_error` (any failure keeps the last good file). An
import that fails, or a plugin that is refused, is logged as one line and
does not stop the refresh. A plugin that crashes during the refresh logs
its traceback there as well; a traceback can hold values from the plugin's
data, so the refresh log can contain them.

### Settings

| Variable | Default | Meaning |
|---|---|---|
| `THREAT_PLUGINS` | `nvd_extra,osv` | comma-separated specs: a shipped name or `package.module:ClassName`; empty means none |

A plugin has the same rights as the server itself, so name only code you
trust: while the refresh runs, a plugin can read files and download
https URLs. On a server that others can reach, the values every plugin
adds are visible to them: they come back through the API. Plugin code
runs only in the refresh job; the API never imports or runs it.

## Privacy

What is sent: only what you send to the server yourself (CVE ids and
thresholds). While answering requests the server contacts nothing
external. The refresh job downloads public feeds; your data is never part
of those requests.

What is stored: the snapshot databases and the downloaded feeds under the
data directory (default `./data`). The access log is disabled, and request
bodies or CVE lists are never logged.

## Development

Set up by hand as [Setup, "By hand"](#by-hand) above describes (that
part gives the `[dev]` extras), then run the tests from the repository
root:

```
.venv\Scripts\python -m pytest
```

On Linux and macOS use `.venv/bin/python`. The two suites run from the
repository root: the library tests are in `lib/tests`, the API tests in
`api/tests`. Tests use inline fixtures and never touch the network. See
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

Copyright (C) 2026 CVEQue contributors. CVEQue-lib is free software under the
GNU Affero General Public License, version 3 or later (`AGPL-3.0-or-later`),
see [LICENSE](LICENSE). You may use, change and share it, at work too. Who
passes on a changed copy or a program built on it, or lets others use a
changed copy over a network, must offer them the source under the same
licence. Copies that were published under BSD 3-Clause before this change
stay under it.

**No AI training.** We do not want this code used to train AI models. Using AI
tools with it is welcome: they may read, run, explain and change it. The full
notice is in [NOTICE](NOTICE), and every copy and every changed version must keep it
(section 7(b) of the AGPL).

The priority rules are CVE_Prioritizer by Mario Rojas Chinchilla,
<https://github.com/TURROKS/CVE_Prioritizer>, under its BSD 3-Clause
licence. They are not part of this repository; the install brings them
from <https://github.com/karup/CVE_Prioritizer>.

CVE is a trademark of The MITRE Corporation. CVEQue is not affiliated
with MITRE or the CVE Program.
