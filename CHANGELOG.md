# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `GET /overview?period=day`, `lib.overview("day")` and the file
  `overview-day.<hash>.json`: the CVEs of the 24 hours before the newest
  publication, and what CISA listed on the days those hours touch.
- A CVE that CISA lists as attacked before NVD publishes it is in the data at
  once, as P1+ with CISA's description. Before, it was missing from the
  overview and the data files until NVD had it, which can take days.

### Fixed

- `GET /overview`: an attacked CVE without an EPSS score has `epss` null, as
  everywhere else. It said 0, which reads as "not likely".

### Changed

- The priority rules are no longer a copy in this repository. The library
  installs CVE_Prioritizer, from our fork at one exact commit
  (`requirements-core.txt`), and uses the rules from there. No priority
  changes.

## [1.0.1] - 2026-12-30

Repairs of names and versions that led to the wrong product or to a false
"nothing applies".

### Fixed

- "nodejs" finds Node.js; it led to npm, so the CVEs of Node.js were
  missing. "libssl" and "libcrypto" find OpenSSL.
- A model number is not a version: "FortiGate 60F", "Catalyst 9300" and
  "SMA 410" were read as versions newer than every repair, so the lookup
  said that nothing applies. A single number far above every version the
  records name now puts every CVE under "check by hand", with
  `version_form: "unknown"`. The exact rule is in `docs/api-contract.md`.
- Names whose words differ now lead to their product too: "Adobe Reader",
  "Ruby on Rails", "Junos OS", "Drupal core", "HashiCorp Vault", "Fedora
  Linux", "WatchGuard Firebox", "Sophos Firewall", Arista EOS, Plesk,
  Valkey and about 60 more. `joined.json` holds the names, and the
  environment data has thirteen more products of its own. Kong Gateway,
  Teleport and HashiCorp Boundary can be looked up now.
- "Microsoft Project" finds Microsoft Project; "project" was read as a part
  of the maker's name, so the biggest products of Microsoft came first.
- A release filed two ways is one product in the lookup: NVD names some
  records with the release product itself (`windows_server_2012_r2`) and
  others with the general product and the release as its exact version
  (`windows_server_2012`, version `r2`). The second kind now also files
  its CVE under the release product, so a lookup of the release product
  finds the CVEs it used to miss. The added rows say "check by hand" (a
  maybe, never "affected"), a release product keeps its own rows, no new
  product is made, and the overview and the export name a CVE with the
  products they named before.
- A package version (`2.4.52-1ubuntu4`, `2.4.52-3.el9`,
  `2.4.52-1~deb12u1`) is no longer read as newer than the version it
  packages: a CVE that names `2.4.52` is a "check by hand" (maybe) for it,
  never "not affected", because the part from the hyphen
  on is the number of the package and whether the package holds the repair
  cannot be known. The update advice still names a version after the one
  the person has.
- "iOS" finds the iPhone first: the product is named "iPhone (iOS)" and
  carries the aliases "ios" and "iphone os". People with a Cisco device
  write "Cisco IOS", and that still finds the Cisco device first.
- One product under two spellings is now one product. The records file the
  same product under names that differ only in signs, in the maker's own
  name, or in filler words (`cisco:ios` and `cisco:cisco_ios`,
  `trend_micro:trend_micro_antivirus` and `trendmicro:antivirus`), and a
  person who picks one name missed the CVEs of the other. At every refresh
  a rule now works out the groups of such names and keeps them in the
  snapshot, so a lookup of either name reads the CVEs of both, a search
  shows one hit, and the overview and the export name the group. The
  hand-written groups still decide: a name the file puts in two groups is
  never joined by the rule, a "see" name never enters a rule group, and a
  pair the file lists under "apart" is never put in one group. Every group
  id stands once and every name stands in at most one "same" group.

## [1.0.0] - 2026-12-29

The first release. The library ranks CVEs by patch priority from public data:

- One set of priority rules, those of CVE_Prioritizer by TURROKS: known
  attacks (CISA KEV), likelihood (EPSS) and severity (CVSS).
- A local snapshot of NVD, EPSS and CISA data that renews itself; answers
  never ask anybody outside.
- A lookup of your products and versions. What it cannot decide is "check by
  hand", never "safe".
- The data files the [CVEQue page](https://github.com/karup/cveque) reads, and
  a thin read-only HTTP API.

Everything below is the full list of what was built and repaired on the way.

### Added

- The short names administrators write now find their product.
  `joined.json` joins the leftover short NVD names of ten products to the
  product they belong to (the Synology DSM, the Cisco ASA, the Cisco FXOS,
  the Accellion FTA, the AlienVault OSSIM, the FAAD2, the Debian APT, the
  Mozilla NSS, the SonicWall GMS and the TerraMaster TOS short names), so
  a search and a lookup give one product with the CVEs of every name. The
  environment products gained the short names people type: every Windows
  Server release in the data (`w2k19`, `win srv 2016`, `win server 2019`,
  ...), `win10` and `win11` on the newest Windows 10 and Windows 11,
  `mssql` on SQL Server, `vcsa` on vCenter, `vmanage` on the Catalyst
  SD-WAN Manager and `ftd` on the Cisco Secure Firewall; and four new
  products: Cisco Unified CM (`cucm`, `call manager`), Cisco ISE
  (`cisco ise`), the Cisco Secure Firewall Management Center (`fmc`) and
  the Cisco Wireless LAN Controller (`cisco wlc`). Aliases and joins
  change no priority.
- The overview's `next`: the P2 CVEs CISA itself calls
  automatable with total impact (an estimate from the CVSS vector never
  leads), highest EPSS first, then id, at most 40, with `next_total` the
  full number. The entries are as in `first` and the CVEs stay counted in
  `dots`; an overview stored before the keys existed is computed again. A
  reader that does not know `next` can ignore it.
- The security header lets the page ask `api.github.com`,
  `raw.githubusercontent.com` and `api.osv.dev`: its "Check repos" asks them
  from the browser after a press of its button. This server never asks them
  for it, and every other host stays refused.
- Task 68: the fact "an exploit is public". A CVE's `facts` gain
  `exploit`: true when CISA's SSVC assessment says the exploitation is
  `poc` or `active`, or when an NVD reference is tagged `Exploit`, else
  null, never false, because nobody can say there is none. The new
  `nvd_extra.exploit_public` flag metric carries it and `exploit` joins
  `FACTS`; it is never estimated, not part of the decision table and
  changes no priority, no order. Every entry of an overview's `first`
  carries it between `kev_added` and `description`, and an overview stored
  before it is computed again; `scores.bin` carries it as flag bit 512 (the
  format stays 2, an old reader ignores the bit). `nvd_extra` goes to
  version 2, so the next refresh works every year out again.
- Task 67: a CVE whose configurations hold no cpeMatch takes its product
  rows from the reporter's `affected` field of the same NVD feed, so the
  Linux kernel CVEs of December 2026, which NVD gave no CPE to, now name
  `linux:linux_kernel` and a lookup finds them. NVD's CPE data always wins
  and the two are never mixed in one CVE; a rejected CVE gets none. The new
  `lib/src/cveque_lib/reported.py` reads the field into the same row dicts
  (exact, range, every version, or an unsure `"-"`), and
  `tools/learn_names.py` learns the `reported_names.json` name table from
  the CVEs that hold both a CPE and an `affected`. Round 2 read the field
  right where the raw records are rough, and dropped most of the unsure
  rows: a pre-release bound (`7.4-rc1`) is now compared by a release rule,
  so the kernel CVEs written with rc bounds are no longer unsure
  (CVE-2026-143204 gives its five ranges and an empty `[7.4,7.4-rc1)`);
  an `rpm`/`dpkg` version counts as a package version only with a package
  name, an epoch or a `-`; an entry that names the repaired versions with
  an open unaffected end reads as affected, not one unsure row; a bare
  "affected" whose CPE names the release becomes a row of that release
  (`version_update` "package", judged "no" for another release and "maybe"
  with reason "update" for this one); and the unsure row is dropped beside
  an "every version" row. The names too: a vendor is learned only from CVEs
  with at least 3 distinct reporter and 3 distinct CPE products, a second
  source tries simpler forms of the product name, and hand entries map the
  reporter's own names (iOS, the NetScaler ADC and Gateway, the Forti cloud
  products, the Cisco ASA, the SQL Server line, MediaWiki). The schema
  version goes from 4 to 7, so every feed year is imported once more.
- Task 66: every entry of an overview's `first` carries the `product`
  id, right after the name: one product the snapshot's product data
  names for that CVE (`vendor:product`, as `POST /lookup` and
  `GET /products` name it), or null when it names none, so the page can
  look the readable name up instead of guessing from it. An overview
  stored before this field existed (its first entries carry no `product`
  key) is computed again, in the API and in the export.
- Task 66: `GET /environment` and the exported environment file carry
  `places`: for each entity, the kinds and jobs that can stand in its
  box on the first page, from the new `boxes` table of `places.json`,
  else the one kind of its role, else no key.
- An image name `mariadb` is MariaDB, no longer MySQL, and the check of the
  environment table refuses an image name that belongs to another product.
- A refresh reads a feed again, once, when an older version of the library
  imported it without NVD's CISA fields; before, an unchanged feed was skipped.
- Task 59: `requirements.lock` pins every package the library and the API
  need at the exact versions and sha256 hashes this repository was tested
  with, every wheel of the matrix (Windows win32/win_amd64/win_arm64,
  macOS x86_64/arm64/universal2, Linux glibc and musl x86_64/aarch64,
  Python 3.11 to 3.14). `start.py` installs it with `--require-hashes`
  before the two packages, which go in with `--no-deps
  --no-build-isolation` (the build tool, setuptools, is in the lock too).
  `tools/make_lock.py` makes the file new with one command (only the
  `.venv`'s `pip download` and `pip hash`); CONTRIBUTING.md says how.
- Task 59: the export writes only into a folder that is its own: a new
  one, an empty one, or one holding nothing but its own set. A folder
  with other files is refused before anything is written or renamed
  ("This folder holds other files. Name an empty or a new one."; the
  command exits 2), and the sweep deletes an `.old-*` or `.tmp-*` folder
  only when its content is ours, never following a link.
- Task 59: every answer carries `cross-origin-resource-policy: same-origin`
  and `cross-origin-opener-policy: same-origin`, and no answer names the
  server (`server_header=False`).
- Task 59: `python -m cveque_api --host <address>` says what `start.py`
  says: the one function `cveque_api.web.host_warning` prints the no-login
  warning for both entry points. The server prints it itself, so
  `start.py` (standard library only, it cannot import the package before
  the packages are installed) says the same sentence.
- Task 58: one product under several names. A new `environment/joined.json`
  says which NVD names are one product: `same` (the very same product, working
  both ways) and `see` (a near relative, one way from the id, its rows capped
  at a maybe, never an affected). The lookup widens a system's products by
  their group before it judges anything, the verdicts, counts, version forms,
  update and near included; a search gives the names of one `same` group as one
  hit, the group id with `also` the other names and `cves` the number of
  different CVEs of the whole group; the exported environment file carries
  `joined` with the CVEs of each group, so a page without a server can do the
  same. `GET /environment` is unchanged. A CVE under two names is one CVE and
  the 40-product limit counts the products asked for.
- Task 58: a web page behind a firewall is still reachable. The `answers_web`
  trait is added to the roles whose products answer on the web themselves
  (build, vpn, shop, files, registry, ai, search, hyper, signin, manage), so a
  firewall that lets only web traffic through no longer holds a flaw back for
  them.
- Task 58: a CVE NVD's record marks as exploited (its CISA fields) that CISA's
  own file does not list is added to the KEV table, with `added`, `due` and
  `name` from NVD and no word on ransomware; CISA's file wins where both have
  the CVE. The refresh log says how many came this way and `GET /meta` carries
  `kev_count`, the number of the KEV table.
- The update advice holds what it says. "Later than X" is judged at the next
  real version the data names too; the advice walks on to the newest version of
  its line that still repairs as much, and leaves the line when that version has
  urgent CVEs of its own and another repairs as much with fewer; a version in
  another product's numbering is advised only when nothing else helps. `update`
  and `near` carry `own` and `own_urgent`: how many CVEs the advised version has
  itself, and how many of them are P1+ or P1.
- The NVD source in `GET /sources` can carry `skipped`: how many records
  the last import left out (records with a wrong id skipped, wrong scores
  or dates nulled), the way the plugin sources show theirs; null whenever
  nothing was left out. The refresh log and its summary carry the same
  counts.
- The server answers only the Host names it serves: 127.0.0.1, localhost,
  [::1], the bind address and the names of the new `THREAT_ALLOWED_HOSTS`
  (comma-separated), with any port. Any other Host, also a missing or
  malformed one, gets 403 `invalid_host` in the contract's error shape and
  never echoes the Host back, so a website in the user's browser can no
  longer read the local API by pointing its own request at it.
  `start.py --host 0.0.0.0` (or `::`) also allows this machine's name and
  addresses, passes them to the server and prints which. The contract's
  error list carries the new code.
- `tools/measure_versions.py` measures every product of the environment data
  at three versions of its own rows (an old, a middle and a new one) and
  reports how the public lookup answers each: affected, maybe or no. It gives
  the totals and every product over a 25% maybe share with its reason in one
  line, the broad companion to `check-known`.
- Task 32a made the update answer true. A CVE is repaired by a version only
  when judging that version against ALL the CVE's rows for these products
  gives "no"; a "maybe" is not a repair and is counted in its own field. The
  `update` and `near` answers are now `{"version", "later_than", "repairs",
  "maybe", "of"}` with `repairs + maybe <= of`; the best candidate is the
  most repairs, then fewest maybes, then the lowest version. Each affected
  CVE carries `repaired_by {update, near}`, and one bound (`fixed_in` or
  `last_affected`) is set per entry. `versions.judge` answers "maybe" when
  one version is a whole-number beginning of the other, so a more precise
  version no longer makes the CVEs disappear.
- `python -m cveque_lib check-updates` looks every product up and re-judges
  the rows at each advised version, failing when a counted repair or maybe
  is wrong; `python -m cveque_lib check-known` runs the hand-written known
  CVEs in `lib/tests/known.json`.
- The lookup gained a second update answer, `near`. Each system now
  carries `update` (the bound that repairs the most affected CVEs) and
  `near` (the same, but only bounds in the version line of the system's
  own version: three numbers for a four number build such as a Windows
  10.0.26100.x, two otherwise, one for a lone major). So a person on 8.0
  is told about the 8.0 line, not about a jump to 8.4. The `near` is null
  without a version, without a bound in the line, when it would repair
  nothing, or when it equals the `update`. The update rule changed from
  "the highest bound" to "the bound that repairs the most", which is the
  same answer whenever the versions compare, and the tie goes to the
  lowest version, then to `fixed_in` before `last_affected`.
- `cases.json` gained an `updates` section: 300 update cases, each
  `{"version", "affected", "update", "near"}`, from the structural edges
  of the rule, the 13 products of the update/near table (each over every
  CPE id the product names, merged) and real products of the snapshot.
- `GET /environment` and the exported environment file gained the `does`
  field: the table of what each weakness allows, as it is (a CWE number to
  the plain words an attacker can do with it). The page writes "Attackers
  can …" for a CVE's weakness from it, where it knows the weakness from
  `facts`; the rule of `can_of` is the first number in the weakness text,
  an unknown number or no number is no sentence.
- A test answers a lookup from the exported files alone, in plain Python
  with no library lookup, and proves it agrees with `Library.lookup` for
  every product of the fixture snapshot and five versions each. A test
  proves a refused lookup writes no ref to the log.

- The environment grew: 12 new entities (AI service, Browser, Calls, CMS,
  Helpdesk, Files, Manage, Network, Office, Phone, Shop, Windows) and 84
  new products, for 51 entities and 135 products in all. The products use
  the cpe names NVD writes today, each checked against the snapshot's
  product table and never guessed; the Windows line is one product per
  release in use (Windows 10 and 11, Windows Server 2012 to 2025), and the
  products with no snapshot match are left out. Every older entity also
  gained tags. Entities and products carry an optional `tags` field: what a
  person types or how a team groups things, at most 12 each, no marketing
  words; a tag that repeats the entry's own name or an alias is an error,
  a tag used only once is a hint. A product's `aliases` are unique across
  entities and products. Tags and aliases change no priority.
- `python -m cveque_lib check-products` reads the snapshot and, for every
  product, lists its cpe names with the CVEs each holds and every similar
  name no product covers yet; a product may decide such a name on purpose
  in a new `cpe_not` field (the cpe and the reason). The command is clean
  when every similar name is covered by some product or named in a
  `cpe_not`; the list is global, one product omitting a name decides it
  for all. A product covering under 5 CVEs is a note, never a failure.
- The search box of the environment: `lib.search.search(data, query)`
  finds an entity or a product by a name, an alias or a tag. The query is
  lower cased, and text in brackets in a name counts as a name of its own
  ("Web filter (WAF)" is found by "waf"). The rules, each better than the
  one after it: equal, then at the beginning, then at the beginning of a
  whole word inside one, then one typing error from five letters on,
  ranked last. A part inside a word never counts, so "ai" is not in
  "email" and "ad" is not in "load"; several words must all match, but
  they may match in different fields of one entry ("git self-hosted").
  Within one rank a product whose own name or alias is equal to the whole
  query comes first (the concrete thing a person meant); then the
  entities, a name before an alias before a tag; then the other products;
  then the name. `cases.json` gained a `search` section: 119 words, each
  with the first entry the search must give, a list that must all be among
  the first 8 (for a word several products legitimately match), or null
  with a why when the word has no honest answer.
- One command to start: `python start.py` makes `.venv`, installs the
  packages (the core from `../CVE_Prioritizer` when that folder exists,
  else from the address in the README), and starts the server with the
  page and automatic refresh; later it starts at once.
  `python start.py --check` says what is there and what is missing and
  changes nothing. Standard library only, it works with the system's
  Python. The site comes from `--site`, `THREAT_SITE_DIR` or
  `../cve_prioritizer_view/site` with an `index.html`, else it says
  API only. It prints the address when the server answers and opens the
  browser unless `--no-open`; a taken port says so and tries the next
  nine; Ctrl+C ends it within two seconds, also during a download, and
  sweeps what a killed run may have left. It binds to 127.0.0.1 only;
  `--host` with anything else warns that there is no login. Errors are
  one sentence each: Python too old, no network, disk full (about 2 GB,
  checked first), folder not writable.
- The data files belong to the start: with `THREAT_EXPORT` on (the
  default with `start.py`, off for the plain API server) the server
  writes the export to `<data>/files/` after every good refresh, and at
  the start when a snapshot has no export yet (in the background, the
  page answers meanwhile). An export that fails leaves the old set in
  place and is only logged. The API serves the folder read-only at
  `/data/`: `index.json` with no-cache and an ETag, the hashed files
  with `public, max-age=31536000, immutable`, files over 1 KB sent from
  the `.gz` sidecars the export now writes beside them, everything else
  404, no listing and no way out of the folder. The served folder is
  written in place (a folder with an open file cannot be renamed on
  Windows): the previous index is kept as `index.prev.json`, the index
  is replaced last, and files that neither index names are deleted, so a
  page that opened before the change still gets its files. The contract
  gained a short `/data/` section.
- The data as plain files: `lib.export(folder)`, also
  `python -m cve_prioritizer_lib export out`, writes the whole snapshot
  and the environment as static files, so a web page can rank a list and
  look up products with no server. `index.json` maps the set (every file
  with its size and sha256, the dates, the counts, the fixed defaults);
  `scores.<hash>.bin` and `weakness.<hash>.bin` are columnar binary files
  with one row per CVE (priority at the default thresholds, CVSS and EPSS
  as integers, flag bits); `products.<hash>.txt` and the `p/` buckets
  hold the product search and the version ranges; the `c/` parts hold the
  details of every CVE, records by kind without naming a plugin; the
  overview, environment and sources answers come along, unchanged; and
  `cases.json` carries 2,000 priorities and 2,000 version cases with
  their expected answers, for another implementation of the rules. The
  files always hold the default thresholds, only public data goes in, and
  the set is swapped in through a temporary folder with an old set kept
  for one day. `docs/data-files.md` describes every file and rule,
  complete on its own.
- The first page's data: `GET /api/v1/overview?period=week|month|year`
  counts the CVEs published, or added to CISA's list, in the 7, 30 or 365
  days before the newest date of the snapshot (not before today, so an old
  snapshot still shows something), ranks them with the core rules at the
  default thresholds, and serves the P1+ and P1 list (`first`, at most
  1,000, with `first_total`), the bucketed rest (`dots`), and per CVE the
  kind, the name, the way, the packages and the plain words of the
  weakness. Computed at the end of a refresh for all three periods and
  stored in the snapshot; computed once and kept for a snapshot that has
  none. `GET /api/v1/environment` gained `layouts`: the first page's
  pictures of a typical setup, as data; a new layout needs no code.
- `environment/places.json` (the kinds and jobs of things, with patterns),
  `environment/does.json` (the plain words a weakness allows) and
  `environment/layouts.json`; `check-environment` checks them too.
- Plugin records: a plugin may deliver records instead of metric values
  (`record_rows(ctx)` yields `(kind, cve, key, value)`), the first kind
  being `packages` (ecosystem, name). The snapshot grows a
  `source_records` table; `GET /api/v1/sources` lists a source's declared
  `records` next to its `metrics`. Records of any source reach
  `GET /overview`; the overview never names a plugin.
- Facts by question: a metric may declare the question it answers
  (`fact`: automatable, impact, network, weakness); the facts come from
  the stored manifests, the `THREAT_PLUGINS` order decides between
  several, and a manifest written before this change keeps its answers
  through a legacy table until its next refresh. `nvd_extra` keeps its
  version 1: its values do not change.
- Plugin freshness (`refresh_hours`) and general `ctx.download` options
  (cache filename, size cap, ETag with If-None-Match, keep the last good
  file on any error).
- The `osv` plugin (default, with `nvd_extra`): the package a CVE names,
  from the OSV database of npm, PyPI, Maven, Go, Packagist, RubyGems,
  NuGet and crates.io advisories, downloaded at most once a week per
  ecosystem and read entry by entry. Everything works without it: then
  there are only fewer libraries. The default `THREAT_PLUGINS` is
  `nvd_extra,osv`.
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
- The environment grew again, for 51 entities and 155 products: the cpe
  names the first round missed were added (Cisco ASA now covers
  `cisco:adaptive_security_appliance_software` and
  `cisco:adaptive_security_appliance`; Joomla covers `joomla:joomla!`;
  Zoom covers its rooms, meetings, workplace and controller names), and
  about 20 products were added (Linux kernel, iPad, Thunderbird,
  FortiProxy, SimpleHelp, PaperCut, BeyondTrust Remote Support, N-central,
  VMware Cloud Foundation, Cisco Secure Email, UniFi OS, TeamCity,
  ColdFusion, Mattermost, ImageMagick, FFmpeg, Open WebUI, Adobe
  Experience Manager, AIX, FreeRDP); Microsoft 365, Excel and Word went
  into the Office product. Every cpe was checked against the snapshot.
- `entities.json` gained a file-wide `not_offered`: `{"name", "reason"}`
  entries for a cpe name no product offers, a `name` being a prefix of a cpe
  id (`"qualcomm:"` a whole vendor, `"hikvision:ds-2cd"` a beginning). It is
  read only by `check-products`, never served.
- A product may carry `order`, an optional number, a tie-break only: a
  consumer shows the releases of one product (the Windows releases) newest
  first with it, used only when everything else is equal. It changes no
  priority and no placement.
- A kind layout (`saas`, `app`, `office`) may carry `start`, a small drawing
  of the way in and the dependencies: `{"systems": [{"id", "kind", "name"}],
  "uses": [["internet", "lb"], …]}`. `kind` is an entity id, `"internet"` is
  fixed and not listed. The checker tests the ids, the kinds, the double
  links and the links to a system not in the drawing; the database, the
  backup and the user directory are never linked straight to the internet.
  It goes out with the layouts in `GET /environment` and in the export. The
  `way` layout has no `start`.

### Changed

- The product search finds a maker's products by the maker's name:
  "mikrotik" gives RouterOS first, no longer a plugin of somebody else. The
  up to three biggest products of the maker, with 10 or more CVEs each,
  stand before small products and before names that only start with the
  word. `cases.json` has cases for the order.
- The product search reads a query the way people type a maker and a
  product: "oracle virtualbox" gives VirtualBox, "juniper networks" gives
  Junos, "red hat openshift" gives OpenShift, "docker desktop" gives
  Docker Desktop, "trend micro apex one" gives Apex One, "php group php"
  gives PHP, and "fortinet fortios" is Fortinet's FortiOS, no longer a
  small Siemens product. The company words (inc, incorporated, corp,
  corporation, co, company, ltd, limited, llc, gmbh, ag, ab, plc,
  software, networks, network, systems, technologies, technology, labs,
  communications, foundation, group, project) fall off the end of a
  maker's name and off the front of the rest of a query; a one-word query
  keeps its old answers, only a maker's other spellings may join in.
  `cases.json` has cases for the new order.
- A CVE that names "7.0" and "7.0.0" no longer rules out 7.0.2: these are
  one version, not a more precise one. ESXi 7.0.2 was missing
  CVE-2024-22252 and three more.
- The licence: AGPL 3.0 or later, before it was BSD 3-Clause (copies
  published until then stay under it). The priority rules keep the
  BSD 3-Clause licence of CVE_Prioritizer. `NOTICE` says
  no to AI training, and every copy must keep that notice.
- The priority rules live in the library now:
  `lib/src/cveque_lib/rules.py` carries them (from CVE_Prioritizer by
  Mario Rojas Chinchilla, BSD 3-Clause, `LICENSE-CVE_Prioritizer`
  beside it) and no second package is installed; `start.py` installs
  the locked packages, then `lib` and `api`. No answer changes.
- The user's own CSV files in `<data dir>/custom/` are no longer a data
  source; the Python plugins stay exactly as they are. A snapshot that
  still holds a `csv_...` source removes it at the next refresh; a
  `custom/` folder that holds files is ignored, never read or deleted.
- The update advice is the same in every run: the version texts were read
  from a set, so where the data spells one version in two ways, or names two
  that cannot be compared, the answer could change from one start to the
  next (Cisco Finesse 11.6(1): 3 or 0 to check by hand after the update).
  They are read in plain text order now.
- Task 77: inside P2 of a lookup answer the CVEs that lead come first:
  the ones CISA itself calls automatable with total impact and said both
  itself (neither name in `estimated`; an estimate from the CVSS vector
  never leads), each half as before (EPSS high to low, missing EPSS last,
  then id). The order is the same whether or not the request asked for
  `facts` (when it did not, the two facts the order needs are read in one
  batch), it changes no priority, and `POST /score` still answers in
  request order.
- Task 59: a download that is redirected to an address without https is
  refused before its content is read, at every step of the chain (and in
  the plugins that download through the same function); the refusal is
  final, never retried.
- Task 59: the workflow names its actions by commit hash, the version in
  a comment, and checks out the core at the commit `start.py` pins
  (`CORE_COMMIT`); a test keeps the two the same.
- Each rule that was written twice is now written once (task 37): a
  CVE's CVSS is chosen by `service.selected_cvss` (the score, the
  overview, the export and its cases all read through it), a CVSS vector
  is read by `facts.parse_vector` (the overview's way reads through it),
  the spec stored in a plugin manifest by `store.manifest_spec` (the
  facts and the plugin runner read through it), and the marker that a
  build is finished by `refresh.read_built_at` (the orphan cleanup and
  `needs_refresh` read through it). The environment checker's hardcoded
  exemption for the id "linux" is now a data field, `no_icon`, that any
  entity may carry (the Linux entity does), and the served environment
  drops the field. No answer changes: the recorded requests in
  `api/tests/fixtures/recorded_responses.json` are byte-identical.
- The data files are format 2, so a ranked list from the files gives the
  same rows as `POST /score` without opening each CVE: `scores.bin` carries
  EPSS exact at five decimals (`epss100000`) and the percentile
  (`percentile10000`), its flags are two bytes with an "awaiting analysis"
  bit, new `names.txt`/`names.bin` carry the vendor and product of every
  CVE, new `kev.json` carries CISA's list, and the `c/` parts gain
  `published`, `vendor` and `product`. The export reads 2,000 rows back
  from its own files and stops when they do not give the library's
  answers. `index.json` says `"format": 2`. `docs/data-files.md` describes
  the format in full.
- The export takes only public sources: the plugins that ship with the
  server carry `"public": true` in their manifest, and their names,
  labels and values go into the files; the CSV files in `custom/` and
  the plugins from others are not public, and none of their data reaches
  any exported file, while the API (`GET /sources`, `GET /cves/{id}`, ...)
  still shows every source. `docs/data-files.md` states the rule.
- `check-known` now judges the known CVEs through the public `Library.lookup`
  instead of judging the rows itself, so it proves what a user really sees
  (the version-form gate and the completion included); ProxyLogon
  "15.2.792.3" answers "maybe", which is right. It prints a table (CVE,
  product, version, answer) and ends with five numbers (right, maybe,
  wrong, NVD differs, known limit); a note never excuses an affected version that answers "no", else it never
  fails it. `lib/tests/known.json` is corrected to the vendors' own advisories
  and extended from 26 to 56 entries over 37 products; the 26 entries the
  writer is not completely sure of carry `"check": true` for the lead.
- The `update` of a lookup system is now the bound that repairs the most
  affected CVEs, not the highest bound; with equal repairs the lowest
  version wins, and at the same version `fixed_in` (an excluding end)
  before `last_affected` (an inclusive end). The answer is the same
  whenever the versions compare (the highest bound repairs the most), but
  the rule is now stated as "repairs the most", and the system also
  carries the new `near` answer (see Added). The version cases of
  `cases.json` gained an `updates` section for it.
- The `update` of a lookup system now reads the inclusive ends too. Each
  affected entry carries `last_affected` (the last version a range names,
  when it ends inclusively) beside `fixed_in` (the version that fixes it),
  and the update is the highest bound of both kinds, the inclusive one
  winning a tie, with `later_than` saying whether that best is an
  inclusive end. Before, a range ending with "up to and including" named
  no bound, so MySQL 8.0.34 was told 8.0.43, which repairs 2 of 220; it is
  now told the highest bound, which repairs all of them. The version cases
  of `cases.json` carry `last_affected` as well.
- The lookup bounds grew with the data. One system may name up to 40 cpe
  names (Microsoft Office has 17), and the environment checker refuses a
  product with more, reading the same constant, so no shipped product can
  be refused. An answer may name up to 30,000 CVEs (a normal company is
  about 20,000 and answers in about a second); over it the answer now names
  the systems with the most CVEs, so the page can say which one to remove.
- `check-products` counts the **different** CVEs a product covers, not the
  sum of its cpe names (BIG-IP is 756, not 3,851; RHEL 3,623, not 10,913),
  and compares the tenth with that number. Its candidate index meets the
  names of one vendor whatever the punctuation ("joomla!" and "joomla",
  letters and digits only), so a punctuated variant is no longer missed.
  Two lists are part of "clean": every cpe name with a CVE CISA added to
  its known exploited list in the last two years, and the 60 names with the
  most CVEs published in the last two years; each is decided by a product,
  a `cpe_not` or the file-wide `not_offered`.
- The search finds the entity for a whole-query phrase: "python library"
  finds the Library entity (tagged "python library") ahead of a product
  that carries "python" and "library" as two tags. A product's `order` is
  a tie-break, used when the rank, the group and the field are equal, so
  the Windows releases come newest first.
- The distributions (Rocky Linux, Amazon Linux) carry no cpe, so the page
  says "not looked up" rather than "nothing found"; a person with Amazon
  Linux never reads that there is nothing. Ubuntu, Debian and Alpine
  already carried none.
- The name: the product is **CVEQue**. The library package is
  `cveque_lib` (distribution `cveque-lib`, command
  `python -m cveque_lib`), the API package is `cveque_api`
  (distribution `cveque-api`, command `python -m cveque_api`), and the
  folders follow (`lib/src/cveque_lib`, `api/src/cveque_api`). The core
  (`CVE_Prioritizer`, imported as `scripts`) keeps its name: it is the
  fork of the original project. A pure rename, no change in behaviour:
  the settings (`THREAT_*`), the data folder, the snapshot files and the
  format of the exported files keep their names, so existing data keeps
  working, and the export of one snapshot is byte-identical before and
  after (the hashes in `index.json` compared). `start.py` finds the page
  in `../cveque-view/site` first and then in the folder before the
  rename, `../cve_prioritizer_view/site`. An existing `.venv` with the
  old packages is migrated: `start.py` uninstalls the two old
  distributions and installs the new names, without deleting `.venv`.
  The old names remain only in the GitHub addresses, the repository
  folder paths, the history entries of this file and `REVIEWS.md`, the
  licence texts, and the places `api/tests/test_names.py` lists with
  their reasons.
- The recorded requests of `api/tests/fixtures/recorded_responses.json`
  were re-recorded for `GET /overview`'s arrival: only the four
  environment-derived entries changed (`environment`,
  `environment_head`, `environment_304`, `environment_bad_etag`), with
  the new `layouts` key and its ETag; the snapshot recipe and the request
  list are unchanged.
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

### Fixed

- Debian and Ubuntu are looked up. Both had no name of the records, so
  "Debian 12.5" showed no CVE at all, though the records hold 10,024 CVEs
  for Debian and 4,185 for Ubuntu.
- "Not affected" no longer follows from a precise version of another
  product: a CVE that lists `7` on one product and `7.6` on another (the
  long-support edition of Red Hat Enterprise Linux, say) no longer reads
  `7.9` of the first as outside, because the `7.6` of the second says
  nothing about it. The set of exact versions the "more precise version"
  exception reads is kept per CVE and per product name, the names of one
  `same` group of `joined.json` sharing one set; within one name and
  within one joined group the exception works as before. The patch bases
  stay per CVE and no stored data changed.
- The second names of a product lead to the product: "vlc" once found
  `videolan:vlc`, an old name with 10 CVEs, and showed none of those of
  VLC Media Player. `joined.json` now holds 513 groups of names instead of 129,
  among them VirtualBox, Nextcloud, Roundcube, Dolibarr, Joomla, Oracle
  Database and MySQL. "httpd" finds Apache HTTP and "citrix adc" finds
  NetScaler.
- An old record that names no versions is "check by hand",
  not "affected". A CVE id below 2018 whose CPE match has `"*"` as its
  version, no range and no update ("Exim before 4", CVE-2004-0399) only
  means nobody wrote the versions down, so the row becomes `"-"` and a
  lookup answers maybe, with the priority unchanged; a CVE never becomes
  "not affected" by it. From 2018 on the same shape is written on
  purpose, for "all versions, no repair", and stays affected. The schema
  version goes from 7 to 8, so every feed year is imported once more.
- A "7.0" in a record of Red Hat Enterprise Linux means all of 7. NVD
  names a release line of a Linux distribution by its first number
  (`redhat:enterprise_linux:7.0` for RHEL 7, `debian:debian_linux:12.0`
  for Debian 12), but the rows read "7.0" as the one release 7.0, so a
  person on 7.9 got "not affected" for CVEs that may be theirs. A row of
  these products with the exact version `N.0`, no range and no update now
  reads as the release line `N`: affected for the line, a "check by hand"
  maybe above it. The long-support kinds that name a minor release on
  purpose (`_eus`, `_aus`, `_tus`, `_els`, `_e4s` in the name) and every
  other product keep their `N.0`. The schema version goes from 8 to 9, so
  every feed year is imported once more.
- Versions with a patch are compared: `9.7p1` is newer than `9.6`, and
  `4.2.8p15`, `2.4.7-p3` or `13.2-p4` are read against rows that name a
  patch. A patch below the one a row names stays "check by hand".
- A CVE without a named product took its name from inside longer words of its
  description: "crafted" became "Craft", "modify" became "Dify", "controller"
  became "Roller" and "Unified" became "Unifi". Only whole words count now, and
  "named" in a sentence is no longer the BIND server.

- A version in another numbering (a build such as `11305` against the version `11.3` it is a build of) is a maybe, never a wrong "no"; a build number is no update candidate for a version, a leading `build` or `version` word is removed, letter case no longer decides a comparison, and the version texts an answer gives out lose the CPE backslashes and a trailing separator.
- The nearest update in the same version line is the one that repairs the most CVEs, also when a CVE names several exact versions.
- One odd record no longer stops every later export: the import checks
  the CVE id form, the CVSS score (finite, 0 to 10) and the dates,
  skipping a record with a wrong id and nulling a wrong score or date
  (the CVE stays), and the export skips and counts the rows it cannot
  hold instead of failing.
- A damaged download no longer replaces the good cached file: the OSV
  zips, the NVD feeds (against the .meta hash), the KEV json and the EPSS
  gz are checked before they replace the good file and before the ETag is
  stored; a failed check keeps the old file and the old ETag, and the
  source's status says the update failed.
- `start.py` without the `../CVE_Prioritizer` folder gave pip an address
  without a name, which fails: the core now installs as
  `cve-prioritizer @ git+https://github.com/karup/CVE_Prioritizer@<commit>`,
  the commit in one constant (`CORE_COMMIT`), not editable. A failing pip
  ends the start with one plain sentence (no traceback) that says the
  folder next door is needed for now, because the commit is not public yet.
- `start.py --host <address>` could not see its own healthy server: the
  port check and the answer probe always asked 127.0.0.1. They now ask the
  bind address (127.0.0.1 for 0.0.0.0, ::1 for ::, the address itself
  else), in the right address family.
- Stopping one `start.py` could delete the running build of another: the
  sweep ran without the refresh lock and always in the repo's `data`
  folder. The sweep is removed from `start.py`; the library removes
  half-built builds and stale temp files at the next refresh, under the
  refresh lock. `--check` reports the data folder the server really uses
  (`THREAT_DATA_DIR`, the repo folder when unset).

- `/data/` is never stale after a start: `index.json` carries
  `environment_version` beside `built_at`, and the start exports again
  when either differs from today's (in the background, the page answers
  meanwhile), so the data files never answer older data than the API.
- Old export folders are deleted at once or never: their age comes from
  the time stamp in the folder name, not from an mtime anything can
  move, and both ways of writing (the swap and the in-place one) sweep
  the `.old-*` and `.tmp-*` siblings, keeping an old set for one day.
- The first parallel requests to `/data/` no longer get a false 404: the
  index cache builds its whole state (key, names, bytes, etag) as one
  tuple and assigns it last, so a reader never sees half of it.
- Every Windows release and Java now carries a version form: a version in
  another form answers maybe with the product's example, never "not
  affected" (Windows Server 2022 "2022" no longer says 5,010 CVEs are
  safe, and Java "1.8.0_301" no longer gets "later than 7"). A version a
  form completes (an `add` text put in front of it) is judged, and the
  update advised, as the completed text, which the system reports as
  `version_used`; `check-products` warns about products whose row versions
  fall into groups that cannot be compared and checks every version form
  against the snapshot, and `check-updates` fails when an advised version
  is older than the version judged.
- "update to" ignored a range that ends with "up to and including": it
  named no bound, so MySQL 8.0.34 was told 8.0.43, which repairs 2 of 220,
  although 135,960 rows of the snapshot have such an end. The update reads
  the inclusive ends now (see Changed), so those ranges name a bound and
  the answer repairs what it can.
- macOS also used the old cpe name `apple:mac_os_x`, whose entries without
  an end match every new version: 60 CVEs that no update repairs for macOS
  15.0 and 26.1. It moved to `cpe_not` with the reason; the 60 are gone.
- The `check-products` candidate index was built from whole words, so a
  punctuated cpe name ("joomla!") was never compared with the covered one
  ("joomla") and the Cisco ASA and Joomla cpe names the reviewer listed
  were missed; the index now meets every name of one vendor, letters and
  digits only.
- "python library" found the FastAPI product first; a person expects the
  Library entity, which the whole-query phrase now finds.
- Wrong types no longer raise `AttributeError` when the library is used
  directly: `lib.cve(5)` and a `limit` that is not a number answer
  `LibraryError("validation", ...)`, like every operation field already
  did through `lib.run`.
- A download interrupted by Ctrl+C no longer leaves its `.part` file
  behind: the temp file is removed on every path, an interruption
  included, so a killed run leaves nothing half-built.
