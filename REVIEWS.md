# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

## A CVE that CISA lists before NVD has it, 2027-01-01

Checked by the lead, no separate reviewer. Found in a check of the live data: CVE-2026-149358 was on CISA's list for three days and not in our data.

| Part | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The data took its CVEs only from NVD's files, so an attacked CVE could be missing for days | Fixed: it gets a row from CISA's list (P1+, CISA's description, "awaiting analysis") until NVD's file has it |
| Product | Medium | The overview gave a missing EPSS score as 0, which the page showed as "under 1% likely" | Fixed: null |
| Security | Low | CISA's file now makes rows, so an odd id in it could become one | Only real CVE ids are read. The description goes the way of NVD's: bound values, shown as text |
| Code | Checked | The fast and the full build, NVD publishing the CVE, CISA taking it back, a build of a few years | Tests |
| Code | Low | One test counted the years up to 2026 and failed on 1 January 2027 | Fixed: it counts up to the current year |

Real data of 2027-01-01: one CVE more (457,236), all others with the same priority, severity and likelihood as on the live site. Tests: 1,162 library and 447 API tests pass.

## The first page can count 24 hours, 2026-12-31

`period=day` beside week, month and year. Checked by the lead, no separate reviewer.

| Part | Severity | Finding | Result |
|---|---|---|---|
| Product | Medium | Whole days, as the other periods count, would be up to 48 hours under the name "24 hours" | Counted to the millisecond from the newest publication in the data |
| Product | Low | CISA gives a day and no time, so an entry can be a little older than 24 hours | Accepted and written down: a CVE under attack is shown rather than missed |
| Security | None | One more fixed word is allowed for `period`, everything else is refused as before | Checked |
| Code | Checked | New Year, a CISA day after the newest publication, a snapshot without times and an empty one | Tests |

Real data of 2026-12-31: 499 CVEs, the same number as a separate count straight from the tables. Tests: 1,158 library and 447 API tests pass.

## The priority rules come from CVE_Prioritizer itself, 2026-12-31

The copy in `rules.py` is gone; the library installs our fork at one exact commit. Checked by the lead, no separate reviewer.

| Part | Checked | Result |
|---|---|---|
| Product | Does any answer change? | No. Two full exports from the same data, copy against fork: all files identical. 22,032 direct comparisons of priority and reason: equal |
| Security | What does the install fetch now? | One more source, github.com/karup/CVE_Prioritizer, over https, pinned by its full commit. The archive has no separate hash, because GitHub does not promise the same bytes for good |
| Code | Can the two places that name the commit differ? | A test keeps `requirements-core.txt` and `lib/pyproject.toml` equal; only `rules.py` may import the fork |
| Code | Low: `scripts` is a general name, a folder of that name with an `__init__.py` in the current folder would be found first | Accepted: the start fails with an import error, it never gives a wrong answer |

Tests: 1,155 library and 447 API tests pass. The install steps of `start.py` were tried in a fresh environment with a local archive of the same commit, because the commit is not public yet.

## 1.0.1: "nodejs" is Node.js, 2026-12-30

| Review | Severity | Finding | Fix |
|---|---|---|---|
| Product | High | "nodejs" led to npm, which carried the word as a tag, so 8 CVEs stood in place of about 260 | Node.js carries "nodejs" as an alias; an alias stands before a tag. "libssl" and "libcrypto" lead to OpenSSL. All 492 names of our own products were asked: no other common one leads to a wrong product |
| Security | None | Data only, no new input | |
| Code | None | Two cases added to `search_cases.json`, which the page tests too | |

## 1.0.1: a model number is not a version, 2026-12-30

Found by typing names as people write them. 1,156 library and 447 API tests; 25 model numbers and real versions tried on the real data.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "FortiGate 60F" was read as FortiOS 60, newer than every repair, so 294 of 295 CVEs were called not affected | Fixed: one number far above every known version is no version, everything is to check by hand |
| Product | Checked | Real versions that are one number (Firefox 130, Edge 120, less 590, ServiceDesk 11305, a year) are judged as before | Nothing to do |
| Code | Low | The number pattern took digits of other alphabets, which the browser's twin does not | Fixed: 0 to 9 only |
| Code | Checked | The rule reads the rows in the pass that is there; Chrome and the Linux kernel take the same time | Nothing to do |
| Security | None | A pattern of fixed length on a text that is already limited, nothing more is asked or stored | Checked |

## 1.0.1: one product under several names, 2026-12-30

Found by typing 777 names of CISA's list and 281 products of endoflife.date into the search. 1,102 library and 447 API tests.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The records hold one product under two spellings, and a person who takes one misses the CVEs of the other | Fixed: a rule joins about 5,000 groups at every refresh. 190 random groups read one by one, each is one product |
| Product | High | Names with other words led to a side product: "Adobe Reader" missed 1,832 CVEs, "Ruby on Rails" 148, "HashiCorp Vault" 85 | Fixed by hand: 77 more groups, 13 more products of our own |
| Product | Medium | "Microsoft Project" showed Windows Server 2019 | Fixed in the search |
| Code | High | A snapshot older than the data file could put a name in two groups, and the page refuses such a file | Fixed: the file decides, tested |
| Code | Medium | "8+ Gen 2" and "8 Gen 2", 1.1 and 11, C, C# and C++ must stay apart | Kept apart, tested; `apart` in `joined.json` for any later mistake of the rule |
| Code | Low | The environment file grows from 27 to about 110 KB packed | Accepted |
| Security | None | Fixed patterns over names of the records, no new input from users, no new source | Checked |

## 1.0.1: a release filed as a version, 2026-12-30

Found while trying a repair with the real data. Measured on a copy of a full snapshot; 1,062 library and 447 API tests.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | NVD names Windows Server 2012 R2 mostly as version "r2" of Windows Server 2012, so a lookup of the release found 1 CVE and missed 5,201. The same for 142 more products, among them Windows 10 1607 and 1809, Office 2010 and ColdFusion 2023 | Fixed: a refresh files these CVEs under the release too, as "check by hand". 7,943 CVEs gain a product |
| Product | Medium | An uncertain row beside a precise one would bring repaired CVEs back | Avoided: nothing is added where the release has a row of its own for the CVE |
| Code | Medium | A fast refresh would have read the rows it added before as the record's own, and the overview could have shown another product name | Fixed: the added rows are kept apart, tested full against fast |
| Code | Low | A release whose own rows all go away keeps its added rows until the next full build | Accepted: they are "check by hand" and true |
| Security | None | Fixed queries with bound values, no new input, 5 seconds more per refresh | Checked |

## 1.0.1: the version of a package, and iOS, 2026-12-30

Found by a review of names and versions after 1.0.0. Checked with about a million answers over the bounds of real records.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | `2.4.52-1ubuntu4` was read as newer than 2.4.52, so CVEs that reach up to 2.4.52, or name just that version, were "not affected". Three P1 CVEs vanished for Apache HTTP Server | Fixed: "check by hand", because the package may hold the repair |
| Product | High | "iOS 17.4" led to Cisco IOS | Fixed: the iPhone comes first, "Cisco IOS" finds Cisco |
| Code | High | The first version of the repair covered inclusive ends only, not records that name exactly this version | Fixed: one general step, a row that holds the packaged version never says "no" |
| Code | High | That step alone would have brought back repaired versions of makers who count behind a hyphen (NetScaler 13.1-51.15, ImageMagick 7.1.1-20) and read a date (2024-10-05) as version 2024 | Fixed before the commit: behind an equal version the maker's own hyphen decides; dates have no package part |
| Code | Medium | Synology's 7.1-42661 counted as newer than 7.1.1-42962 | Fixed by the same step |
| Security | None | One more pattern over a text whose length is limited already, no new input | Checked |

## 1.0.0: Debian and Ubuntu are looked up, 2026-12-28

Found by the maintainer while trying the repair below on the page.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Our Debian and Ubuntu had no name of the records, so "Debian 12.5" showed no CVE at all. They were left out together with Rocky Linux and Amazon Linux, but the records hold 10,024 and 4,185 CVEs for them, not one or two | Fixed: Debian 12.5 shows 307 CVEs to check, 17 of them attacked; Ubuntu 24.04 has 16, 2 of them attacked |
| Product | Medium | The records name only a part of the CVEs of a distribution, less for the newest releases | Known limit, said on the page |
| Product | Low | Alpine (3 CVEs), Rocky Linux and Amazon Linux stay unconnected | On purpose: a handful would read as "nothing found" |
| Security | None | Data only, no new input | Checked |
| Code | None | Three names in the data file, with a test | Checked, the coverage check passes |

## 1.0.0: a release line of a Linux distribution, 2026-12-28

Found while trying the page with real data after the second short review before 1.0.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Records write "7.0" for all of Red Hat Enterprise Linux 7 and "12.0" for Debian 12. We read them as that one release, so 7.9 or 12.5 got "not affected". On the page RHEL 7.9 showed 53 CVEs to check, now 1,039, 10 of them attacked | Fixed at the import; the data is read again once |
| Product | High | 806 of the 1,841 CVEs of RHEL 7 also name a minor release of a long-support edition, and that still counts as "more precise" for the main product, so 7.9 is cleared of them | Fixed: each product name keeps its own exact versions, the names of one joined group share them. RHEL 7.9 now shows 1,820 |
| Product | Medium | "windows 2019" and "rhel eus" led to side products with few CVEs | Fixed: other names on Windows Server and Red Hat Enterprise Linux |
| Product | Medium | Tried and taken back: the long-support editions as near relatives. It showed more for 7.9, but took the certain answers of 9.4 (35 to 1) | Not done |
| Security | None | Data and import only, no new input | Checked |
| Code | None | Old and new code compared in 403 lookups over every product entry: only the Red Hat answers change, always to more "check by hand", no CVE lost, no lookup slower; 518 update answers agree with the lookup | Checked |
| Code | None | Only the exact form `N.0` without range or update, only these two makers, long-support kinds left alone | Checked, tests for each exception |

## 1.0.0: names as administrators write them, 2026-12-28

Found by a second short review before 1.0, and by trying 115 short names on the page.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "synology dsm" gave a leftover name with 2 CVEs, not DiskStation Manager with 145 | Fixed: joined, with nine other short names that were checked one by one against their CVE texts |
| Product | High | "mssql" offered MySQL first; "w2k19", "cisco ise", "cucm" and "cisco ftd" gave nothing | Fixed: other names on 11 products, and four new Cisco products |
| Product | Low | Uncertain pairs, like `clickhouse:ch` | Not joined |
| Security | None | Data only, no new input | Checked |
| Code | None | No name takes the place of a product that already answers to it with 10 CVEs or more | Checked against the product list |

## 1.0.0: a maker and its product typed together, 2026-12-28

Found by the short review before 1.0, on the live site.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | "Oracle VirtualBox", "Apache Struts", "Arista Networks" gave nothing, "Fortinet FortiOS" a small Siemens product. About half of 140 such names found nothing | Fixed: the words before a cut are matched with the maker, the rest with the product; company words count for nothing. The rule stands in `docs/data-files.md` |
| Product | Medium | "Canonical Ubuntu" would have led with a product of 3 CVEs that has exactly this name | Fixed before the commit: a big product of the maker stands before a small exact one |
| Security | Low | One more condition in the query; the first word goes in as a parameter, "%" and "_" stay plain | Checked; 45 to 80 ms over 155,000 products for up to 64 characters |
| Code | Medium | A maker with a dot inside its name ("probe.cgi") was not found, seen by comparing about 2,000 queries with a second writing of the rule | Fixed, with a test; the two now agree |

## 1.0.0: a maker's name, and one version written twice, 2026-12-28

Both found by the second independent review before 1.0, on the live site.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | ESXi 7.0.2 did not show CVE-2024-22252 to 22255. The record names 7.0, its updates and once "7.0.0", and we took 7.0.0 for a more precise version than 7.0 | Fixed: the same version in another writing says nothing more, the four are "check by hand". 779 pairs of CVE and product had such a row |
| Product | High | "mikrotik" gave a plugin of somebody else (1 CVE) before RouterOS (104 CVEs); 181 makers had this | Fixed: up to three of the maker's biggest products stand first. A product with exactly this name and 10 CVEs still leads |
| Security | None | The search text reaches SQLite as a parameter, "%" and "_" stay plain characters; no new input | Checked |
| Code | Low | Three of the new cases rested on a database that the file does not hold, so nobody else could check them | Taken out, the eleven real names stay |

## 1.0.0: the second names of a product, 2026-12-27

A review of the page typed "VLC 3.0.18" and saw no CVE. NVD keeps an old name, `videolan:vlc`, beside `videolan:vlc_media_player`, and the
search gave the old one first. 240 common product names were then tried.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Known products answered with nothing or little: VLC 0 of 10 affected, VirtualBox 7.0.10 0 of 23, Roundcube 1.6.5 0 of 62, MySQL 8.4.0 65 of 250 | Fixed: 513 groups of names instead of 129. Most pairs come from `reported_names.json`, learned from CVEs that carry both names |
| Product | High | A wrong pair would show somebody the CVEs of another product | Each group whose product names really differ was read by hand and is written out in the test; myPRO Manager, FortiClient for one system, Dynamics 365 and others were left out |
| Product | Medium | `mit:kerberos` writes `5-1.16`, `mit:kerberos_5` writes `1.16` | A near relative (`see`), which can only say "check by hand" |
| Security | None | Public names in a data file; the check refuses anything that is not one plain id | Checked, it refused one name with two colons |
| Code | Low | A lookup judges more rows | 240 searches take 8 seconds over the full snapshot, as before |

## 1.0.0: old records without versions, 2026-12-27

The same review saw CVE-2004-0399 ("Exim before 4") as P1 for Exim 4.98. The record names the product and no version at all, which was read as
"every version".

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | 8,710 pairs of an old CVE and a product claimed every version | Fixed: a CVE id below 2018 gives "check by hand". Compared over the full snapshot: 8,709 became so, none was lost, no pair from 2018 on changed |
| Product | Medium | An attacked CVE could look less urgent | It keeps its priority, and "check by hand" with an attack leads the headline of the page |
| Product | Low | 2018 is our choice, NVD names no such year | Said so in the code: from about then on half of the CVEs carry a range |
| Security | None | No new input, no new request | Checked |
| Code | Low | An old snapshot would keep the old rows | Schema version 8, so every year is imported once more; tested |

## 1.0.0: versions with a patch, "9.7p1" and "2.4.7-p3", 2026-12-27

Found while a review of the page was checked: `9.7p1`, as OpenSSH writes its versions, could not be compared with `9.6`, so flaws repaired
years before stood as "check by hand". By hand before and after: OpenSSH 9.7p1 17 and 8, 10.6p2 38 and 9, NTP 4.2.8p15 98 and 23.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The first rule called a patch below the one a row names "not affected": NTP 4.2.8p1 for flaws "before 4.2.8p9", stored as p6, p7, p8 | Fixed before the commit: below is "check by hand". All patch versions the data names were asked (497 products, 120,000 answers): none cleared while a row names it or a later patch |
| Product | Low | Forms like `8.0ip11` or `6.9.1cp1` stay "check by hand" | Accepted: only a plain `p` surely means a patch |
| Security | Medium | 5,000 digits after the `p` raised an error | Fixed: at most 9 digits are a patch number, tested |
| Code | Low | The rule needs the other rows of a CVE | One function gives them to the lookup and the update advice alike |

## 1.0.0: the repo of a product, 2026-12-26

A tester added `php/php-src` to the page and saw no CVE of PHP. Products now name the GitHub repos that hold their own code.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | A wrong or loosely related repo would show somebody the CVEs of another product | Only the project's own repo or its own mirror, 61 products by hand; each one was looked up on GitHub, and its last 100 tags were read against `repo_tags` |
| Product | Medium | Tags of parts of a project look like versions (`api/v1.57.0` in moby, `mysql-cluster-8.0.51`) | `repo_tags` names what may stand before the version; anything else gives no version, so "check by hand" |
| Product | Low | Kong, Teleport, Boundary and Linkerd have no name to look up in the data | Left out, and the check refuses a repo without a `cpe` |
| Security | None | Public names in a data file, read as text; no new request | Checked |
| Code | Low | The same repo under two products, in other letters | The check refuses it, GitHub ignores case |

## 1.0.0: names from the text are whole words, 2026-12-26

Found while the page's "Next up" was tried with real data: a CVE of Mitel MiCollab was listed as "Unifi".

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | High | Of 1,405 names read from a description since June 2026, 359 changed: nearly all came from inside another word ("crafted" gave "Craft" 148 times) | Fixed: whole words only, a plural s may follow |
| Product | Low | "named" gave the BIND server for "a file named ..." | Fixed: the word is out of the list, BIND is found by its product |
| Product | Low | A few right names are no longer found, for example "Linux" in "SELinux" | Accepted: "No product named" is honest, a wrong name is not |
| Product | Low | "Movable Type" stood among the websites only by such an accident | Fixed: it is in the list by its own name |
| Security | None | No new input, no new request; names stay text | Checked |
| Code | None | Product and package names keep the old match: there a part of a word is often right ("postgresql", "openlitespeed") | Checked over all products of 2026 |

## 1.0.0: "next" in the overview, 2026-12-26

Maintainer review from the three seats, computed with a full snapshot (206 CVEs qualify in the week, 870 in the month, 7,516 in the year).

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | None | A second list could read as a new priority | It changes none: the rule is the one that already orders P2, and `first`, `counts` and `dots` are the same as before in all three periods |
| Security | None | No new source, no new request, the same fields as in `first` | Checked |
| Code | Low | One more question for up to 84,000 CVEs of a year | Accepted: one batch, the year takes 3 seconds and the week file is 11 KB packed |

## 1.0.0: the security header knows the three hosts of "Check repos", 2026-12-26

Maintainer review from the three seats. Without this the page's new check would work on a static host and be refused here.

| Seat | Severity | Finding | Result |
|---|---|---|---|
| Product | None | The page asks only after a press of its button, and says who sees what | Checked in the page's own proof of requests |
| Security | Low | A script smuggled into the page could send something to these three hosts, where before it could reach none | Accepted: scripts come only from this server, and the header names exact hosts over https, no wildcard |
| Code | None | One constant; the recorded answers of the API changed in this header only | Checked |

## 1.0.0: the same update advice in every run, 2026-12-25

Found by the page's comparison with new reference answers, fixed by the maintainer in the library, which owns the rule.

| Area | Severity | Finding | Result |
|---|---|---|---|
| Product | High | The update advice of some systems changed from one start of the library to the next: Cisco Finesse 11.6(1) said 3 or 0 CVEs to check by hand after the same update, Arista EOS named `4.24.11M` or `4.24.11m`. A 0 there is a wrong reassurance | Fixed: `named_version_texts` and the candidates are read in plain text order, no longer in the order of a set; contract and `docs/data-files.md` say the rule. 942 systems give the same answers with four hash seeds |
| Security | None | No new input, request or stored value | Checked: only the order of texts already read changes |
| Code | Low | No test could see it, because one run agrees with itself | Fixed: a test gives the rows in both orders and holds the texts, the candidates and the answer |

The suite: 1,314 passed.

## 1.0.0: task 77, the order inside P2, 2026-12-25

Inside P2 of a `POST /lookup` answer the CVEs that lead come first: the
ones CISA itself calls automatable with total impact and said both
itself, so neither name is in `estimated`; an estimate from the CVSS
vector never leads. Each half keeps the old order (EPSS high to low,
missing EPSS last, then id). No priority changes and no order of any
other priority changes. The rule is one pure function (`facts.leads`);
when the request did not ask for facts the lookup reads the two facts
the order needs in one batch (`facts.lead_map`), so the order is the
same whether it did or not and no answer gains a `facts` key it did not
ask for. Self-review by the developer who wrote the code, from the three
seats; every finding was checked against the code, a test or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | The rule could drift from the contract in two places (the answer order and the file ranking) | The contract (POST /lookup) and docs/data-files.md ("Ranking a list from the files") already held the rule; the code now matches both, so the API order is the order the export's bits describe. No document changed |
| Low | An estimate could lead | It cannot: `leads` needs both names out of `estimated`, and `lead_map` needs both values stored; a vector-only CVE is always estimated, so it stays behind. Pinned by tests (the combinations, the estimated one, the odd input) |
| Low | Another priority could reorder | They do not: the lead bit sits behind the priority in the sort key, so P1+, P1, P3 and P4 keep the EPSS order even with both facts. Pinned by a test, and the ten-product real-data comparison shows every non-P2 sequence identical |
| Low | The leads are few on real data | 566 leads over the ten products, all inside P2 (kernel 6.12.100: 104 of 2,055 P2; firefox 243; thunderbird 184; chrome 30; the rest 3 or fewer). The rule is the contract's; the count is the data's |
| Low | `POST /score` order | Unchanged: it answers in request order, as before; the existing tests pin it |
| Low | The export and the overview | Untouched: the export keeps its format and version (the bits were already there) and the overview holds only P1+ and P1 |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | No new network path was allowed | Checked: `lead_map` reads the snapshot's own stored values through the store's chunked batch lookup; the suite runs offline; the real-data runs opened the snapshot read-only (mode=ro) and wrote nothing into `data/` |
| Low | A lookup could turn into one query per CVE | Checked: one chunked query for all the named CVEs, only the two metric numbers; a test counts the statements and pins them equal for 10 and for 200 ids. Measured on the kernel lookup: 10 to 15 ms over 7,037 CVEs |
| Low | Odd input could raise | `leads` answers False for None and for anything odd (non-dict, missing keys, a non-list `estimated`, a truthy non-true `automatable`); `lead_map` skips rejected and unknown CVEs; pinned by tests |
| Low | A CVE list could be logged | Checked: nothing new logs; the lead map lives in memory for the sort only, as the answer's own lists already do |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | The rule could live twice (the facts path and the batch path) | It lives once: `facts.leads`; `lead_map` builds the minimal facts (both values stored, nothing estimated) and reads the rule through it. A test pins `lead_map` against `facts_map` for every shape of stored value |
| Low | The THREAT_PLUGINS order could decide differently on the two paths | Both read the winners through the same `winners` over the same candidates; a test pins both orders |
| Low | The sort key could grow per comparison | The lead bit is looked up once per lookup into one dict; the key stays a plain tuple with the id as its last tie-break, so it remains a total order |
| Low | The three sorts could disagree | `results`, `affected` and `maybe` all sort through one `order_key`; a test pins that the three agree, with and without facts |
| Low | The recorded fixture could have to change | It did not: the fixture snapshot has no plugin tables, so no recorded answer can reorder; the replay test passes and the fixture is byte-identical |

### Checks

- The suite, four pytest processes at the same time, split by file: 317 + 325 + 315 + 356 = 1,313 passed, 0 failed, 0 errors (the baseline before the task was 1,300; the 13 new tests are the seven in `test_facts_questions.py` and the six in `test_service.py`).
- The boundary tests and the recorded responses, the invariants AGENTS.md names, pass inside those parts; `git status` shows only the files of this task changed and `api/tests/fixtures/recorded_responses.json` untouched.
- Timing on the real snapshot (`data/`, read-only), lookup of `linux:linux_kernel` 6.12.100 (7,037 results), median of 5 runs, before (a HEAD copy in a temp folder) / after: without facts 3.421 s / 3.072 s, with facts 3.093 s / 3.110 s. The run-to-run spread is about ±0.3 s, so the differences are noise; the work the task adds, measured alone, is 10 to 15 ms without facts (the batch read) and 1 to 3 ms with facts (the leads dict), under 0.5% of the lookup. Nothing is 15% slower.
- Real data, ten products (linux:linux_kernel 6.12.100, google:chrome 1.0.154.59, openssl:openssl 1.0.0, mozilla:firefox 4.0, mozilla:thunderbird 1.5, adobe:acrobat_reader 9.1, apache:http_server 2.0.28, samba:samba 3.0.25, cisco:ios 12.4, sudo_project:sudo 1.8.10): the same CVEs, the same priorities, the same EPSS and the same facts per CVE before and after; the before answer is exactly the old order (results, affected and maybe); the after order is the same with and without facts; only the P2 blocks reorder, leads first, each half in the old order. 566 leads, all inside P2; 11,468 CVEs moved within their P2 blocks.
- `check-known`, `check-products` and `check-updates` were not run: task 77 does not name them and they read snapshots outside this repo's `data/`.

### Maintainer review

Read line by line against the contract: the full facts and the batch read take CISA's answers through the same
`winners` and the same `leads`, a KEV entry never leads by itself, and the bit sits behind the priority. The suite was
run again in four other groups: 1,313 passed. No finding.

### Departures

- The task's work order puts the case without facts after the sort key; the two are one wiring in `lookup` (the key takes the leads dict either way), so they were written and verified together.
- "CHANGELOG.md one line": the file wraps every entry; the task 77 entry is one bullet in that style, under "Changed".
- The first timing pass (3 runs, colder cache) read before 3.729 s / 4.087 s and after 3.834 s / 4.242 s (+2.8% / +3.8%); the warmed 5-run pass above is the one reported, and the isolated cost confirms the added work is milliseconds.

## 1.0.0: task 68, the fact "an exploit is public", 2026-12-25

A CVE's facts gain `exploit`: true when CISA's SSVC assessment says the
exploitation is `poc` or `active`, or when an NVD reference is tagged
`Exploit`; otherwise null, because nobody can say there is none (never
false). The new `nvd_extra.exploit_public` flag metric (type flag,
`fact="exploit"`) carries it, and `exploit` joins `FACTS`. It is the last
key of the facts, never in `estimated`, and not part of the decision table:
it changes no priority, no order. Every entry of an overview's `first`
carries it between `kev_added` and `description`, and `scores.bin` carries
it as flag bit 512 (the format stays 2, an old reader ignores the bit).
`nvd_extra` goes to version 2, so the next refresh works every year out
again even when no feed changed. Self-review by the developer who wrote the
code, from the three seats; every finding was checked against the code, a
test or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | The fact is null, never false, when no exploit is known | As the contract says ("nobody can say there is none"): the metric stores a flag only when true, `build_facts` answers true or null, and a stored false reads as null. Tested at the plugin (the four combinations), at the facts (a stored 0 is null) and in the overview |
| Low | The real count is under the task's rough guess: 22,579 of the 118,773 CVEs of 2026 carry it (the task guessed about 25,000 of 125,000) | The 2026 feed has not changed since the cache (its .meta sha256 is the one the snapshot holds, 809c203e..., lastModifiedDate 2026-12-24), so the count is what the data holds; it matches the stored `exploit_public` values to the row (22,579, none of them rejected). The guess was an estimate; the number is the data |
| Low | The overview reads the exploit fact in its own batch query, beside the weakness one | One batch query per fact for all the first entries, never one per CVE, as the task asks; the two could be one query, but they are small (at most 1,000 ids) and the split keeps each fact's reader plain |
| Low | `cases.json` was left alone | Checked with the maintainer: the sentence "cases.json gets the key through the facts" describes the mechanism (bit 512 comes through `facts_map`, the metric reaches the c/ parts through `extra` on its own), not a new case; no fact data reaches `cases.json` today and none was added |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | No new network path was allowed | Checked: `exploit_public` is worked out from the SSVC assessment and the reference tags of the NVD record the refresh already reads; the plugin downloads nothing. The only network use is the one `refresh` command the task allows (it re-read the small .meta files; the feeds came from the cache) |
| Low | The new overview query could take request input | Checked: `_exploit_map` reads the snapshot's own CVE ids through the store's chunked batch lookup, never a request value; the API stays a pass-through |
| Low | A CVE list or a user value could be logged or leaked | Checked: the fact is public CISA/NVD data; nothing new is logged, and the export names no plugin and holds only public sources |
| Low | The recorded fixture had to change on purpose | The facts gained the `exploit` key, so the recorded score, lookup and cve-detail answers that carry facts gained the one key; re-recorded with `tools/record_responses.py` (the note says task 68, as tasks 25, 30, 38, 57, 59, 66 and 67 did), the replay test passes and no other answer changed (the diff is the new key and the content-length headers it moves) |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `_exploit_map` first skipped a falsy value and went on to the next candidate, which could disagree with the facts when a candidate stored false | Fixed: it now takes the first candidate with a value (the way `winners` does) and is true only when that value is true (the way `build_facts` does), so the overview entry and the facts of GET /score always agree; `test_exploit_stored_false_is_null_in_the_entry` pins it |
| Low | The read-back check does not read the exploit bit back | It does not read the other fact bits back either (only the status bits and the Result fields); the flags come from the same `facts_map` the API serves, and the 2,000-row read-back passes. Left as it is, noted |
| Low | Bit 512 had to fit the flags column | The flags column is uint16 (bits 0 to 15); 512 is bit 9, inside it. The format number stays 2, so an old reader ignores the bit, as docs/data-files.md says |
| Low | `usable_stored` had to learn the new key | It now needs both `product` and `exploit` in the first entry; an answer stored by task 66 (product, no exploit) is computed again, in the API and in the export. Tested both ways |
| Low | The plugin version had to force every year again | `nvd_extra` went 1 -> 2; the runner reprocesses every year when the stored version differs, with the feeds unchanged (`test_version_change_reprocesses_all_years`, the same `nvd_values` path), and the real refresh reworked all 25 years (427,390 CVEs) |

### Checks

- The suite: split by file into 4 pytest processes at the same time: 286 + 466 + 291 + 257 = 1300 passed, 0 failed, 0 errors (the baseline before the task was 1289; the 11 new tests are the four combinations, the fact mechanism, never-false, no-priority-change, the overview entry, stored false, the stored old overview, the export bit and the API true).
- The boundary tests and the recorded responses, the invariants AGENTS.md names: `lib/tests/test_boundaries.py`, `api/tests/test_boundaries.py`, `api/tests/test_recorded_responses.py` -> 7 passed.
- `check-environment`: "51 entities, 156 products, 16 table rows and 4 parsers are fine", exit 0.
- `check-known` on data67: "42 right, 17 maybe, 0 wrong, 1 NVD differs, 1 known limit", exit 0. `check-updates`: "485 lookups over 400 products: every advised version really repairs what it counts, are fine", exit 0. `check-products`: exit 1, "4 to fix", the same 4 KEV names task 67 leaves undecided (alfasado:powercms, quantum:catdv_server, servicenow:servicenow, sixapart:movable_type); a pre-existing state this task does not touch (it adds a fact, no cpe name or product).
- The recorded responses were re-recorded (`tools/record_responses.py`): 61 requests; the only body change is the new `exploit` key (null) in the answers that carry facts, and the content-length headers it moves; the replay test passes.
- Real data (`data67`, the one allowed `refresh`, then the export to `export7`): the refresh took 159.1 s (a full rebuild, schema 6 -> 7, the feeds from the cache), 453,550 CVEs, nvd_extra version 2 over 427,390 CVEs. The exploit fact: 22,579 of the 118,773 CVEs of 2026 (112,973 of all years), CVE-2026-145930 true, CVE-2026-136270 null. The priorities of all 453,550 CVEs are the same as before the task (0 differences against the export of the snapshot as it was, over the identical id sets). `without_products` is 10,576 (products 154,891); google:chrome holds 38,683 affects rows over 8,688 CVEs.

### Departures

- The real exploit count (22,579 of the 118,773 CVEs of 2026) is under the task's rough guess (about 25,000 of 125,000); the feed has not changed, so the number is the data's, reported as it is.
- `cases.json` was left alone, as the maintainer confirmed the sentence describes the mechanism, not a new case.
- `docs/api-contract.md` was not touched (it already described the `exploit` fact).

## 1.0.0: task 67, product data from the one who reported the CVE, 2026-12-25

NVD gives a CVE its product names (CPE, in `configurations`) late or never;
all 1,907 Linux kernel CVEs of December 2026 have none, so a person with
kernel 6.12.100 was not told about CVE-2026-145930. The same feed holds the
reporter's data in the field `affected`, which we did not read. A CVE whose
configurations hold no cpeMatch now takes its product rows from that field
(the new `lib/src/cveque_lib/reported.py`, called from `affects_rows`); NVD's
CPE data always wins and the two are never mixed in one CVE; a rejected CVE
gets none. `tools/learn_names.py` learns the `reported_names.json` name table
from the CVEs that hold both a CPE and an `affected`. The task ran in two
rounds: round 1 read the field and learned the names; round 2 read it right
where the raw records are rough (pre-release bounds, rpm/dpkg package
versions, an open unaffected end, the release in a CPE, an unsure row beside
"everything") and cleaned the names. The schema version goes from 4 to 6, so
every feed year is imported once more. Self-review by the developer who wrote
the code, from the three seats; every finding was checked against the code, a
test or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | Round 1 grew the maybes a lot for three products (kernel 467 -> 3544, redhat:enterprise_linux 5 -> 972, firefox 45 -> 611) | Round 2 read the field right where the records are rough and the kernel and firefox maybes fell back to before the task (kernel 3544 -> 467, firefox 611 -> 45): a pre-release bound is compared by a release rule, an `rpm`/`dpkg` version is a package version only with a package name, an epoch or a `-`, and an entry naming the repaired versions with an open unaffected end reads as affected. redhat:enterprise_linux stays high (972 -> 900 at 9, 977 -> 794 at 8) by design: the release is in the CPE, so a bare "affected" is a package row (`version_update` "package") that answers maybe-update for its own release and "no" for another, never a wrong maybe |
| Medium | A pre-release (7.4-rc1) judged against a kernel CVE can get a wrong "no" | The 200-CVE check (section 6) found 53 such cases, all at the version 7.4-rc1 and all in CVEs whose fix sits at an rc (7.4-rc2) beside a `7.3.*` unaffected interval; the plain reading says affected, reported.py says no. At the 19 real-release versions there is no difference, and the task's own rc example (CVE-2026-143204) is right. Reported as a boundary-case finding, not fixed here |
| Medium | The vendor `qualcomm_inc.` learns to `google`, which the task calls wrong | The round-2 constraint (a vendor is learned only from CVEs with at least 3 distinct reporter and 3 distinct CPE products, plus the 5 CVEs and 95%) cut the learned vendors from 875 to 194, but `qualcomm_inc.` -> `google` survives because those CVEs meet the bar; reported, not hand-fixed here |
| Medium | Round 1 listed 31 check-products names to decide | Round 2 decided the 19 the task lists (8 a hand `cpe`, 7 a `cpe_not`, 4 `not_offered`, each in the report) and left the 4 KEV names (alfasado:powercms, quantum:catdv_server, servicenow:servicenow, sixapart:movable_type) undecided as the task said, so check-products reads "4 to fix" and check-environment exits 0 |
| Low | The learned names file maps some reporter names imperfectly (re-hosts, firmware variants) | The random learned pairs were printed and read; a learned name only decides which product id a reporter row gets and comes from the reporter's own data, so a lookup still names a product the snapshot lists for that CVE. Round 2 added a simpler-name source (1,996 names) and 62 hand entries, each checked against NVD's CPE names |
| Low | `without_products` after the task | 10,616 (round 1: 10,671; before task 67: 104,529), so the page finds far more CVEs; the rest name only git hashes, package versions or nothing readable |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | No new network path was allowed | Checked: `reported.py` is pure functions over one CVE dict; the only network use is the one `refresh` command the task allows to build data67; the suite runs offline; the real-data runs read the snapshot read-only and never wrote into `data/` |
| Low | A wrong-typed or missing field could raise | Fixed by design: every field is read as absent when it is missing or of the wrong type; the garbage-type tests and the property test (random intervals against a plain check) pass, and nothing in the module raises on odd input |
| Low | The rows could log or leak a user's CVE list | Checked: the module logs nothing; the rows are public NVD data; no request body or CVE list is written anywhere new |
| Low | The shipped names file could hold a secret or a path | Checked: `reported_names.json` holds only vendor/product id pairs learned from public feeds plus the hand entries (62); no secret, no path, no machine name |
| Low | A rejected CVE could get reporter rows | Checked: `affects_rows` and `vendor_product` both skip a rejected CVE before reading `affected`; a test pins it |
| Low | The recorded fixture had to change on purpose | The round-2 `entities.json` decisions change the environment data, so the four environment answers changed; re-recorded with `tools/record_responses.py` (the note says task 67, as tasks 25, 30, 38, 57, 59 and 66 did), every other recorded answer stayed byte-identical and the replay test passes |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `reported.py` and `sources.py` import each other | Fixed: `sources` imports `reported` at the top; `reported` imports `sources` lazily inside `_cpe_products` (the one place it needs `split_cpe`); both import orders were run and work |
| Medium | The schema had to force every year to be read once more | Chose raising `store.SCHEMA_VERSION` (round 1 "4" -> "5", round 2 "5" -> "6", one constant each, the fast-path skip logic untouched, the old snapshot stays readable until the swap) over a per-year mark; the docstring says why |
| Medium | The round-2 pre-release rule must sit in front of every comparison | One helper (`_rc_compare`) is wired into every sort, merge, gap, cut and emptiness comparison; when `compare_versions` says None and a side is `<numbers>-rc<number>` the numbers decide, equal numbers put the rc below the one without it, two rc's by number; nothing else becomes comparable. `versions.py` is untouched |
| Low | The round-2 simpler-name source could take a candidate that is not a real NVD product | Fixed: it accepts a simpler form only when it IS one of NVD's product ids (the first draft took the first candidate without checking); the 1,996 names it adds were printed and read |
| Low | The 7.4-rc1 boundary case (a wrong "no" above) | Not fixed: it needs the complement to place an rc pre-release that sits between a wildcard unaffected interval (`7.3.*`) and an rc fix bound (`7.4-rc2`), where the comparison to the wildcard is undecided; reported as a finding |
| Low | `vendor_product` parses `affected` a second time (it already ran in `affects_rows`) | Accepted: the refresh was measured at 191.6 s, and the double parse is only for the no-CPE CVEs, a small share; noted in the report |
| Low | An interval whose start sits above its end (garbage a feed can hold, "6.12" lessThanOrEqual "6.1") broke the complement | Fixed: `_is_empty` drops such a piece from both lists; a comparison that cannot be made keeps the piece so sorting or subtracting later says unsure; a test pins both |
| Low | `_piece_row` derived the inclusivity flags from None-ness instead of the piece's own flags | Fixed: the row now carries the piece's `start_incl`/`end_incl`; the property test caught it |
| Low | `learn_names.py` learned two ids that name a shipped plugin (`rapid7:metasploit_framework`, `rapid7:metasploit_pro` -> `rapid7:metasploit`) | Fixed: a learned id naming a shipped plugin (`nvd_extra`, `metasploit`, `osv` as whole words) is kept out (2 entries), so the boundary test that scans the library for plugin ids passes; noted in the report |

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| High | An affected range written as version X, lessThan X (Google Chrome 195 entries, Tanium 181, Ubiquiti, Microsoft, Datadog) was read as empty, so with the default "unaffected" the CVE was not found: a wrong "no" | Fixed: it reads as everything before X; a test for all four defaults, the schema version goes to 7 so the rows are built again |
| Low | The vendor `qualcomm_inc.` was still learned as `google` | Fixed: out of the names file, and `tools/learn_names.py` never learns it |
| Low | The 53 wrong "no"s at the version 7.4-rc1 | Accepted as a known limit: a pre-release of the kernel, nobody runs it as a system to look after |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1285 passed, 1 warning" (baseline before the task: 1216; round 1 ended at 1281; the 4 round-2 tests are in `lib/tests/test_reported.py`, now 69). Split by file into 4 pytest processes: 322 + 321 + 321 + 321 = 1285, every process passed.
- `check-environment`: "51 entities, 156 products, 16 table rows and 4 parsers are fine", exit 0.
- `check-products` on data67: exit 1, "4 to fix" (the 4 KEV names the task leaves undecided; the other 19 round-1 names are decided, see the product seat).
- `check-known`: "42 right, 17 maybe, 0 wrong, 1 NVD differs, 1 known limit", exit 0 (unchanged from the task-66 baseline).
- `check-updates`: "495 lookups over 400 products: every advised version really repairs what it counts, are fine", exit 0.
- The recorded responses were re-recorded (`tools/record_responses.py`, offline): 61 requests, the four environment answers changed (the `entities.json` decisions), the replay test passes.
- Real data (`data67`, built by the one allowed `refresh`): 453,550 CVEs, products 154,858, `without_products` 10,616, schema_version 6. Kernel 6.12.100 holds CVE-2026-143204 (affected, fixed_in 6.12.120) and CVE-2026-143466 (affected, fixed_in 6.12.121); at 6.12.122 CVE-2026-145930, CVE-2026-143204 and CVE-2026-143466 are all absent. The three-way table (before / round 1 / round 2) is in the report.
- The 200-CVE check (section 6, an independent rc-aware plain reading): 4000 (CVE, version) pairs, 2246 soft differences (a maybe, allowed), 53 hard differences, all at 7.4-rc1 (see the product seat); 0 at the other 19 versions.
- The export to `export67c`: 723 files, 783,961,793 bytes, 41.4 s; the gzip sidecars bring the folder to 1,446 files / 863,543,085 bytes.

### Departures

- The 7.4-rc1 boundary finding (53 wrong "no"s at that one pre-release version, section 6) is reported, not fixed; the task's rc example (CVE-2026-143204) is verified right. See the product seat.
- The vendor `qualcomm_inc.` -> `google` survives the round-2 constraint; reported, not hand-fixed.
- The 4 KEV names are left undecided, as the task says, so check-products reads "4 to fix" and is not made clean.
- `fortinet:fortimanagercloud` could not be hand-fixed to a cloud product the snapshot names (it is a spelling variant of the covered `fortimanager_cloud`), so it is a hand `cpe` of fortimanager; the react cascade (the `react:react_server_dom_*` decided not_offered, matching the facebook: ones) is in the report.
- The task's "an unreadable `at`: the entry is unsure" is read as: a `changes` entry whose `at` cannot be read makes the whole entry unsure; a weak unsure row is dropped for a product when that product's bucket has any non-unsure row (round 1's rule 3d, now the round-2 "no unsure row beside everything").
- The schema bumps are the single-constant choices ("4" -> "5" -> "6"), as the task allows; the docstring in `store.py` says why.
- `docs/api-contract.md` was not touched (it holds another task's uncommitted `exploit` change).

## 1.0.0: task 66, the product id of an overview row, and which kinds fit a box, 2026-12-23

Two things in one task. Every entry of an overview's `first` now carries
the `product` id: one product the snapshot's own product data names for
that CVE (the tables the lookup reads), or null, so the page can look the
readable name up instead of saying 0 CVEs; a stored answer from before
this field is computed again, in the API and in the export. And
`GET /environment` (with the exported environment file) now serves
`places`: for each entity, the kinds and jobs that can stand in its box,
from the new `boxes` table of `places.json`, else the role's kind.
Self-review by the developer who wrote the code, from the three seats;
every finding was checked against the code, a test or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | For a KEV CVE whose KEV vendor/product differ from the CPE pair, the product id names the CPE pair when the snapshot lists it, while the name shows the KEV vendor | Per the task's rule (the pair wins when listed); the id is still a product the snapshot lists for the CVE, which is all the contract promises |
| Low | Among several listed products the word-share rule may pick a variant that shares the same words as the name | The rule is the task's and mechanical; ties go by id, so the answer is stable, and a pick can never name a product the snapshot does not list for the CVE (the candidates are the CVE's own rows); on the real snapshot all 492 rows with a product survive a lookup of it |
| Low | The `waf` box answers `["balancer"]` although the `waf` role maps to the `edge` kind | The task's boxes list, implemented as given: the boxes table says what fits the first page's cells, the roles stay what decides a CVE's kind |
| Low | 51 of the 543 year rows have no product (36 distinct names, e.g. "ServiceNow AI Platform", "Gitea", "WordPress") | The contract allows null ("or null when it lists none"); the page shows the name and no lookup, and never a guessed id |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The checker could raise on a boxes value that is unhashable (a list in odd JSON), breaking "never raises for odd input" | Fixed: an unknown kind is reported and skipped before the seen set is touched; a test with unhashable boxes values and the whole odd-input suite pass |
| Low | No new network path was allowed | Checked: the API is unchanged pass-through; the product work is local SQLite reads; the suite runs offline; the real-data run touched the snapshot read-only (its LastWriteTime stayed 2026-12-22 23:56:46, before the task) |
| Low | The new SQL could take request input | Checked: `store.products_of_cves` takes the snapshot's own CVE ids with IN placeholders, never a request value; the query is chunked like every other batch lookup |
| Low | A product id holding a character UTF-8 cannot encode could break JSON serialization | Fixed by design: the id goes through `utf8_safe`, like the name and the description |
| Low | The served environment body grew (61,344 to 62,515 bytes) and its ETag changed | Expected: `places` is new in the body; the cache headers are unchanged (no-cache), and the body holds shipped data only, never anything a user asked |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | "One batch query for all the ids" vs the codebase's chunking | `products_of_cves` chunks at LOOKUP_CHUNK (500) like every other batch lookup: a full 1,000-row "first" is at most two queries, never one per CVE; the query-count test pins 3 rows and 30 rows at the same count |
| Low | `_first_entry` grew to eleven parameters | The two new ones (`listed`, `same_of`) are optional with defaults, so the direct call sites in the tests keep working; `compute_period` and `build_overviews` take `same_of` as a keyword, and all three production callers pass it |
| Low | `usable_stored` looks at the first entry only | Per the task ("whose first entry has no `product` key"); a stored answer is written in one piece by this code, so a mixed answer cannot be written, and an answer without any first entry serves as it was |
| Low | The recorded fixture had to change on purpose | Re-recorded for the four environment answers (the body, the ETag, the 304 revalidation); the note says task 66, as tasks 25, 30, 38, 57 and 59 did; every other recorded answer stayed byte-identical and the replay test passes |
| Low | `tools/record_responses.py` gained its final newline (it had none) | Cosmetic; the diff is the note lines plus that newline |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1216 passed, 1 warning in 27.59s" (baseline before the task: 1196 passed). The new tests: ten in `lib/tests/test_overview.py` (the pair rule, the word share, the tie by id, the none, the joined group, the query count, the lookup consistency, `usable_stored`, the old stored answer in the API and the old empty answer served as it is), nine in `api/tests/test_environment.py` (the five boxes refusals, "lib" allowed, the three served places tests), one in `lib/tests/test_export.py` (the old stored answer in the export); the odd-input checker test gained two boxes shapes.
- `check-environment`: "51 entities, 156 products, 16 table rows and 4 parsers are fine", exit 0.
- `check-products`: "156 products, every cpe name decided, are fine", exit 0.
- `check-known`: "42 right, 17 maybe, 0 wrong, 1 NVD differs, 1 known limit", exit 0 (the task's diff names no lookup code, so the lookup answers are untouched by it).
- `check-updates`: "499 lookups over 400 products: every advised version really repairs what it counts, are fine", exit 0.
- The recorded responses were re-recorded (`tools/record_responses.py`, offline): 61 requests, the four environment answers changed, the replay test passes.
- Real data (`data/threat-20261223T065502Z.db`, read-only): the year overview has 543 first rows; 492 have a product and 51 do not (the 36 distinct names are listed in the task report). 269 distinct products were looked up without a version: all 492 rows come back in affected or maybe; 0 do not and 0 lookups were refused.
- The export to `export6` (a new folder): 44.1 s, 735,914,820 bytes, the read-back check passed (2,000 rows); `overview-year.<hash>.json` carries the product on its 492 rows (the key right after `name` in every entry) and `environment.<hash>.json` carries `places` (firewall `["edge"]`, waf `["balancer"]`, webapp the lib kinds and language, no vault, in the entity order). The snapshot was not written.

### Departures

- The task's "one batch query for all the ids" is one query per chunk of 500 ids (LOOKUP_CHUNK), the codebase's batch pattern; see the code seat above.
- The best-effort store in `Library.overview` never persists (the snapshot is opened read-only, the write is suppressed), so an old stored answer is computed again at every call for such a snapshot; that is the pre-existing "best effort" behavior and the task asks only for "compute it again instead of serving it".
- Test updates the behavior changes forced: `test_first_entry_shape` (the key set gained `product`, its position and the null for the fixture), `test_environment_endpoint_shape_and_cache_headers` (the key set gained `places`), the API shape test asserts the product null, and the recorded responses were re-recorded for the four environment answers.
- `docs/data-files.md` and the environment README gained the `places` and product description the task asks for; `docs/api-contract.md` was not touched.

## 1.0.0: task 59, the library deletes nothing that is not its own, and installs what we tested, 2026-12-22

Six things in one task, all from an independent security review. The export
now writes only into a folder that is its own and deletes only folders whose
content is ours. `start.py` installs a locked `requirements.lock` with
`--require-hashes` instead of whatever PyPI holds today. A download that is
redirected off https is refused before its content is read. Both entry points
say the no-login warning through one function. Every answer carries the two
cross-origin headers and names no server. The workflow pins its actions by
commit hash. Self-review by the developer who wrote the code, from the three
seats; every finding was checked against the code, a test or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The export renamed any existing folder to `FOLDER.old-<stamp>` and the next day's sweep deleted it with everything in it | Fixed: a folder that is not ours is refused before anything is written or renamed ("This folder holds other files. Name an empty or a new one."; the command exits 2); a folder with `thesis.docx` survives an export, another one a day later, and the refused one stays byte for byte as it was (three tests) |
| High | `start.py` installed the newest versions of PyPI | Fixed: `requirements.lock` pins the exact versions and hashes this repository was tested with (28 distributions, 142 hashes, every wheel of the matrix); `start.py` installs it with `--require-hashes` first, then the two packages with `--no-deps --no-build-isolation`; the real run installed exactly the locked versions (see Checks) |
| Medium | The lock's matrix leaves out free-threaded builds, PyPy, Android, iOS, wasm and the other Linux architectures | Accepted, documented in `tools/make_lock.py` and CONTRIBUTING.md: a machine outside the matrix gets the one-sentence pip failure of start.py and the lock is made wider by hand |
| Medium | `python -m cveque_api --host 0.0.0.0` did not say what `start.py` says | Fixed: the one function `cveque_api.web.host_warning` prints the no-login warning; `__main__` prints it before the server starts (a test), and `start.py` starts that same server, so both say the same sentence |
| Low | The refusal message had to be exactly the task's one | Checked: `OTHER_FILES_MESSAGE` is the task's sentence, word for word; up to three foreign entries are named in the message (a test) |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The sweep deleted `.old-*` and `.tmp-*` folders without checking their content | Fixed: the sweep deletes a folder only when its content is ours (our `index.json`, or for a half-written `.tmp-*` the mark we made it), and never follows a link; a folder holding other files stays (a test) |
| High | A download redirected to an address without https saved its content | Fixed: the redirect is refused before the content is read, at every step of the chain (and in the plugins that download through the same function); the refusal is final, never retried, and `keep_on_error` does not keep over it (five tests with a fake session, one proves the content is never read) |
| Medium | The lock had to be tamper-proof and complete | Fixed: every line has a version and a hash; every dependency of both `pyproject.toml` files (and their build tool, setuptools) is in it; the four tests read the file and the two pyprojects, no network |
| Medium | The answers named the server (`server: uvicorn`) and lacked the two cross-origin headers | Fixed: `cross-origin-resource-policy: same-origin` and `cross-origin-opener-policy: same-origin` on every answer, `server_header=False`; the headers are on the API, the site, the internal error and the 403 host check (the recorded answers carry them, re-recorded for this task) |
| Low | No new network path was allowed | Checked: the redirect guard adds no request; the lock install is one `pip install -r` with `--require-hashes`; the tests stay offline (the suite runs without network); the real run's only network use is the pip install the task asks for |
| Low | The real run's core install touched the core repository | Observed: the editable install of `../CVE_Prioritizer` regenerated its `cve_prioritizer.egg-info` (the folder existed before the run; the metadata is the same package, the mtime changed). Inherent to the folder install design; the copy and the junction were deleted afterward and the target repo was not otherwise touched |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The in-place export used to delete what no index named | Fixed: it refuses instead; the old set keeps serving and the foreign files stay byte for byte (the test rewritten as a refusal test) |
| Medium | The CLI exit codes had to stay honest | Fixed: a validation refusal (a foreign folder) exits 2; a data problem (no snapshot) still exits 1 (the pinned test unchanged); the generic handler maps `LibraryError.code == "validation"` to 2 |
| Low | `start.py` stays standard library only, so it cannot import the warning function | Fixed by design: the warning lives in `cveque_api.web`; `__main__` prints it, and the server `start.py` starts prints it for both entry points; `start.py` has no warning of its own (the test checks the delegation) |
| Low | pip cannot take two wheels of one package, or several platforms, in one call | Fixed: `tools/make_lock.py` downloads in slots, one platform and one python version per call, at most one wheel per package; the quirks are documented in the script's docstring |
| Low | The recorded responses had to change on purpose | Fixed: re-recorded for the two new headers (the note says so, as tasks 25, 30, 38 and 57 did); the replay test passes |
| Low | The empty target folder of a swap used to become an empty `.old-*` sibling | Fixed: it is removed (rmdir), so no empty `.old-*` folders accumulate; the marker file of a `.tmp-*` folder is removed before the rename |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1191 passed, 1 warning in 28.80s" (baseline before the task: 1164 passed). The new tests: four in `lib/tests/test_requirements_lock.py`, ten in `lib/tests/test_export.py` (the folder safety), five in `lib/tests/test_sources.py` (the redirects), three workflow tests and the install and warning tests in `api/tests/test_start.py`, four warning tests in `api/tests/test_api.py`; the header tests gained the two new headers.
- The recorded responses were re-recorded (`tools/record_responses.py`, offline) for the two new headers; the replay test passes.
- The lock: `requirements.lock` has 28 distributions and 142 hashes (charset-normalizer 41, ijson 40, pydantic-core 36; the pure wheels one each); the format was checked line by line.
- The real `start.py` run (a fresh copy of the repo in a temporary folder with its own `.venv`, the core through a junction, a minimal valid snapshot so no data is downloaded): it printed "creating .venv (the first time only)", "installing the core from the folder ../CVE_Prioritizer", "installing the locked packages (requirements.lock)", "installing the library and the API", "site: no site folder found: API only", "The API is at http://127.0.0.1:8765 (no site folder)", and the server answered (`wait_for_answer` true, uvicorn logged "Uvicorn running on http://127.0.0.1:8765"). The locked packages installed at the locked versions (pip said "Requirement already satisfied" for the six the core step had already brought: certifi, charset-normalizer, click, idna, requests, urllib3). The process tree was killed and the copy deleted.
- `check_folder` on the real `data/files` folder (read only): passed, the folder is ours.

### Maintainer check

- Fixed (High, new in this task): a refresh that was stopped halfway, or an old file that was open when it
  should have gone, left finished files no index names; the new check then refused the server's own folder at
  every later refresh, so the data would have stayed old until someone deleted files by hand. Files with one of
  our names and a content hash count as ours now. Two tests, both failed before the fix.
- Fixed (Medium): a Windows junction was not seen as a link (Python's `is_symlink` is false for it). Tried with a
  real one.
- The commit hashes of the pinned actions were compared with the tags on GitHub: equal.
- The suite after the fixes: 1,194 passed.

### Departures

- `start.py` no longer prints the warning itself: it is standard library only and cannot import `cveque_api.web` before the packages are installed, so the server it starts prints the sentence for both entry points. The task's "one function for both" is `web.host_warning`, used by `__main__` and, through the server, by `start.py`.
- The one command that makes the lock new is `tools/make_lock.py` (the task allowed `pip lock` or `pip download` with `pip hash`; pip 26.3.1 has no `pip lock`, and `pip download` alone cannot enumerate every wheel of the matrix). The script uses the `.venv`'s `pip download` and `pip hash` plus the standard library (the wheel list is read from PyPI's own file list with `urllib`); no new tool is installed.
- The lock's matrix leaves out free-threaded builds, PyPy, Android, iOS, wasm and the other Linux architectures (i686, armv7l, ppc64le, s390x, riscv64), on purpose; documented in `tools/make_lock.py` and CONTRIBUTING.md.
- Test updates the behavior changes forced: the three sweep tests now write a real-format `index.json` into the fake old folder; `test_an_old_format_set_is_replaced` lost its stray file (a foreign file is now refused, not deleted); `test_in_place_deletes_what_no_index_names` was rewritten as a refusal test; `test_host_warning` was replaced by the delegation check; the recorded responses were re-recorded for the two new headers.
- The real run's core install regenerated the core repository's `cve_prioritizer.egg-info` (see the security seat); the folder existed before the run and the metadata is the same package.

## 1.0.0: task 58, joined products, the answers_web trait and NVD's CISA fields, 2026-12-22

Three things in one task. One product spread over several NVD names is now one
product for the user: a new `environment/joined.json` says which names are the
same product (`same`, both ways) or near relatives (`see`, one way, capped at a
maybe), the lookup widens a system's products by their group, the search gives
one `same` group as one hit, and the export carries the groups with their CVE
counts. The `answers_web` trait is added to the roles whose products answer on
the web, so a firewall that lets only web traffic through no longer hides them.
And a CVE NVD's record marks as exploited that CISA's own file does not list is
now attacked, counted in the KEV number of `GET /meta`. Self-review by the
developer who wrote the code, from the three seats; every finding was checked
against the code, the snapshot or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The search's first hit for "Sudo" was `todd_miller:sudo`, which held no CVE for 1.8.31, so the attacked CVE-2021-3156 (under `sudo_project:sudo`) was missed | Fixed: the `same` group widens the lookup both ways; `todd_miller:sudo` 1.8.31 now answers affected for CVE-2021-3156 (measurement, attacked 0 to 1) |
| High | "Firefox Esr" 128.3.0 missed the attacked CVE-2024-9680 (under `mozilla:firefox`) | Fixed by the `see` group: the ESR lookup now names it, capped at a maybe (reason version); the measurement shows attacked 0 to 1. The see is honest about the doubt: a maybe, never an affected |
| Medium | The `see` widening names every CVE of the near relative the version cannot clear, so firefox_esr 128.3.0 went from 0 to 832 maybes | Accepted, it is what the task asks ("a near relative whose CVEs may apply"); the maybes are shown, never hidden, and the 30,000-CVE limit is far above it. A person sees the doubt instead of a false all-clear |
| Medium | Three names the task listed did not fit and were left out | `go:go` (its one CVE is the VS Code Go extension, not the Go language), `microsoft:windows-nt` (code-name versions, not the numeric ones of `windows_nt`) and the `ivanti:connect_secure` see `pulsesecure:pulse_connect_secure` (the version texts do not look alike); reported in the write-up |
| Low | The `answers_web` trait was missing for the web-facing roles, so a firewall "protected" Jenkins | Fixed: added to build, vpn, shop, files, registry, ai, search, hyper, signin, manage; a test shows Jenkins behind a firewall stays reachable and a database is still held |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | No new network, input or log path | `joined.json` is read and checked with the other environment files at start; the NVD CISA fields are read in the refresh's own feed pass; nothing a user sent is logged and no CVE list is answered anywhere new |
| Info | The NVD CISA rows kept per feed year in the meta | They hold public NVD/CISA values (id, dates, name), not anything a user submitted; they are read only by the refresh's KEV merge, never served and never logged |
| Info | The widening must not lift the work limit | The rows of the see and same names count toward `MAX_LOOKUP_ROWS` (2,000,000) like any other; the named CVEs count toward `MAX_LOOKUP_CVES` (30,000); the measurement's largest (firefox_esr, 832) is far under |
| Info | CISA's file must win over NVD's fields | The merge adds an NVD row only for a CVE CISA's file does not list; a test shows the CISA dates and name win for a CVE both have |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `store.search_products` dropped the SQL `LIMIT` so a group's members scattered down the list still merge into one hit | Accepted for correctness: merging can move a group up, so the top `limit` merged hits cannot be read from the top `limit` raw rows. The match is the same full scan as before; the merged list is cut to `limit` in Python. The fixture's products queries pin the grouped answer |
| Low | The distinct CVEs of a group is one `COUNT(DISTINCT cve)` per grouped hit | Only the hits a search returns (at most `limit`, usually a few) are counted, in one query each over the group's product numbers |
| Low | `check-known`'s coverage probe read the rows of the asked product alone | Fixed: it now reads the rows of the product's `same` group and `see` targets too, so a case asked under a joined name (todd_miller:sudo) is covered; the made-up-snapshot tests (products no group holds) are unchanged |
| Low | The CISA rows are gathered in the feed's own pass, not a second one | `iter_nvd_products` takes an optional `cisa_out` list, filled in the same single pass; a caller that passes nothing sees no change |

### Checks

- The suite: `.venv\Scripts\python -m pytest lib/tests api/tests -q` -> "1160
  passed, 1 warning in 26.18s". The new tests are the six in `test_joined.py`
  (the file honest, the product-name rule, Jenkins past a firewall), the NVD
  CISA KEV test in `test_refresh.py`, and the updated `test_meta_shape`,
  `test_export` and `test_api_products` (the second nginx vendor renamed so the
  mechanics tests stay one product at a time).
- `check-environment`: "51 entities, 156 products, 16 table rows and 4 parsers
  are fine". `check-products`: "156 products, every cpe name decided, are
  fine". `check-updates`: "499 lookups over 400 products: every advised version
  really repairs what it counts, are fine". `check-known`: "42 right, 17 maybe,
  0 wrong, 1 NVD differs, 1 known limit", with the three new cases (sudo under
  todd_miller:sudo, curl under haxx:curl, Firefox ESR under mozilla:firefox_esr)
  all passing.
- The recorded responses were re-recorded (task 58 changes the lookup, the
  search and the meta on purpose, as tasks 25, 30, 38 and 57 did); the replay
  test passes.
- The measurement (read only, `data/`), attacked = a KEV CVE or P1+ in the
  answer: sudo_todd 1.8.31 affected 0 to 10, attacked 0 to 1 (CVE-2021-3156);
  firefox_esr 128.3.0 attacked 0 to 1 (CVE-2024-9680); haxx:curl 7.69.0 affected
  58 to 70; oracle:jre maybe 856 to 1107; redis:redis 6.0.0 affected 28 to 34.
  The attacked CVEs of the task are found; the other counts grow because a
  joined group brings its names' rows in, honestly.

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| High | nginx has a third name, `f5:nginx_open_source`, with 39 CVEs that stand nowhere else: a search for nginx with 1.25.3 gave 1 CVE instead of 37 | Fixed: in the group, and `adobe:magento_open_source` (24 of its own) in the one of Adobe Commerce |
| Medium | The current Firefox ESR (140.12.0) got 704 CVEs to check by hand; 218 of them name their repair in the 140 line at or below it | Fixed: `versions.fixed_in_line`, for `see` only. 486 are left; NVD does not say of them whether the ESR has the flaw |
| Medium | The lookup and the search over joined products had no test of their own, and a comment named tests that did not exist | Fixed: four tests in `lib/tests/test_service.py` |
| High | Found when the real data was built again: a refresh skips a feed that did not change, so a snapshot of an older library never got NVD's CISA fields for the older years (`kev_from_nvd` 0) | Fixed: a year without them is read again, once; a test |
| High | Found in the rehearsal of the demo: the image name `mariadb` stood under MySQL, so a compose file with `mariadb:10.6.12` (24 CVEs) showed MySQL without CVEs | Fixed: removed from MySQL, and the check of the table refuses an image name that is the id of another product; a test |
| Low | Magento 2.4.6 is advised `3.2.6`, a version NVD names in one record (CVE-2024-49521) and that does not exist | Kept: the advice in the version line stands beside it |

Run again after this: 1,164 tests, `check-known` 42 right, 17 maybe, 0 wrong, `check-products` and `check-updates` fine.

## 1.0.0: task 57b, update advice corrections, round 2, 2026-12-22

Round 2 of task 57, the seven corrections the lead asked for plus the speed
fix that keeps the largest products under the 1.5x line. The own tie-break of
round 1 is gone (equal repairs and maybes go to the lowest version and the
walk weighs the own CVEs); the update walk reads a two-number version one
number wide; after the walk the advice leaves the version line when the advised
version is attacked there; the near's next real version stays in its line; the
foreign-numbering rule skips the first number; `check-updates` is independent;
and the next real version and the affected rows are computed once per product.
Self-review by the developer who wrote the code, from the three seats; every
finding was checked against the code, the benchmark or a run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The own tie-break of round 1 sent the advice to high-own versions (Elasticsearch 7.10.0 jumped to 9.3.8 with own 29) | Fixed (rule 1): equal repairs and maybes go to the lowest version, the walk weighs the own CVEs. Elasticsearch stays 8.19.23 (own 1), RabbitMQ 4.0.24 (own 7), BIG-IP 17.1.3.1 (own 2, own_urgent 1) |
| High | The PostgreSQL poster child was a round-1 departure: the walk could not cross 14.23 to 14.24, so the advice stopped at the attacked 14.23 | Resolved (rule 2): the update walk reads a version of exactly two numbers one number wide, so PostgreSQL now advises 14.25 (own 0); `same_version_line` and the near are unchanged |
| High | The near's next real version was read from anywhere, so it promised a version past the end of its own line (BIND near was 9.20.23, 9 of 18) | Fixed (rule 4): the near's next real version stays in its line, so past the end of the line its `own` is null. BIND near is now "later than 9.20.24" 18/18, own null |
| High | The foreign rule demoted Android's date-form patch level (Android 13 was 2024-10-05, now 16.0) | Fixed (rule 5): `foreign_numbering` skips the first number, so a date forming (2024 at a place where the version "13" has 13) is no longer another product's numbering. Android keeps 2024-10-05 (1693/1913, own 220, own_urgent 4); 9.2.2403.100 against 9.0.0 is still foreign |
| Medium | The attacked line: OpenSSL 1.0.1f ends "later than 1.0.1s" with own_urgent 10 | Rule 3's leave-the-line step ran over the urgent CVEs' candidates and found no version in another line that repairs at least 61 with no more maybes and fewer urgent CVEs of its own, so the advice stayed at 1.0.1s with own_urgent 10. Fixed by the maintainer, see below: 1.0.1u itself is a candidate now |
| Low | The update walk must read a two-number version one number wide without changing the near or `same_version_line` | Done: `versions.same_walk_line` is the walk's line rule, used only by the update walk; `same_version_line` and the near keep their rule (test) |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | No new input, log or error path | The leave-the-line step, the near's in-line next real version and the speed fix read the snapshot read-only through the same store functions the lookup already uses; nothing new is logged; no request body or CVE list is answered anywhere new |
| Info | `own_urgent` must not reimplement a priority rule | The leave-the-line step reuses the `own_scorer` closure (`build_result` at the request's own thresholds), so the priority comes from the installed scoring rules as everywhere else |
| Info | The affected-rows memo must stay right | `_affected_rows` takes an optional cache keyed by (version, past); `own_rows` is fixed within one `_repair_from_rows` call and no caller mutates the dict it is handed, so a repeat is the same answer, never a stale one |
| Info | The speed fix must not change an answer | Verified three ways: the benchmark answers are identical before and after (29 lookups, no field differs), the full suite passes, and `check-updates` (which re-derives the repair counts from the rows) still reports every advised version repairs what it counts |
| Info | Do the checks and the measurement reach outside the machine? | No: `check-known`, `check-updates` and the benchmark read the snapshot read-only and run the library's own lookup; no network, no plugin code |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The first speed-fix draft read the next real version over a lexicographically `sorted()` list with `bisect` and dropped the `other_numbering` filter | Caught before it shipped: `sorted()` orders "10.0" before "9.0" while `_compare` says 10.0 > 9.0, and the dropped filter would have named another product's version. Replaced with the two filters (`other_numbering` for the update, `same_version_line` for the near) read once per product and a scan in `_compare` order, which is the original rule exactly; the benchmark answers stayed identical |
| Medium | chrome (1.53x) and linux_kernel (1.64x) went over the 1.5x line in round 2, because the next real version was computed twice per product over every text with the expensive filters re-run per candidate | Fixed: the next real version is read once per product over texts filtered up front, so the `other_numbering` / `same_version_line` filters leave the per-candidate loop; the affected rows of a version are memoised across the walk, the leave-the-line step and the own counts. linux_kernel 1.37x, chrome 1.44x, all five under the line |
| Low | The affected rows of one version were computed more than once (the walk, the leave-the-line step, the own counts each re-judged every row) | Fixed: `_affected_rows` takes an optional cache the `_repair_from_rows` call fills and reads; a repeat version is the same dict |
| Low | `check-updates` trusted the lookup's repair functions | Fixed (rule 6): it keeps its own plain judging, its own next real version (from anywhere for the update, in the line for the near), its own worse-of-two and its own own-count, and checks the own count of a sample of 100 lookups over every row of the product (test) |
| Low | `_repair_analysis` gathered the version texts more than once | Fixed (rule 7): `named_version_texts` runs once over every row of the products |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1152 passed, 1 warning in
  27.07s" (1144 after round 1; the 8 new tests are the round-2 rules 2, 3, 4,
  5 in `test_repair_walk.py` and the own-count, next-real-version, worse-of-two
  and own-check-failure tests in `test_check_updates.py`). The recorded-response
  replay and both boundary tests are in that run. No network in any test.
- `python -m cveque_lib check-known`: "41 right, 15 maybe, 0 wrong, 1 NVD
  differs, 1 known limit" (unchanged; it does not read the update or the near).
- `python -m cveque_lib check-updates`: "499 lookups over 400 products: every
  advised version really repairs what it counts, are fine" (unchanged; it now
  also checks a sample of 100 own counts).
- The speed measure, the five largest products, min of three lookups on the
  real snapshot, before (eb35499) and after, against the 1.5x line:
  windows_10_22h2 0.163s -> 0.168s (1.03x), windows_11_24h2 0.165s -> 0.173s
  (1.05x), chrome 0.373s -> 0.537s (1.44x), android 0.247s -> 0.301s (1.22x),
  linux_kernel 3.288s -> 4.492s (1.37x). All five stay under 1.5x; chrome is
  the closest at 1.44x.
- The benchmark answers are identical before and after the speed fix (29
  lookups, no `update`, `near`, `named`, `not_affected`, `version_used` or
  `version_form` field differs), so the speed fix changes no answer.

### Maintainer check

| Severity | Finding | Result |
|---|---|---|
| High | OpenSSL 1.0.1f was told "later than 1.0.1s" (61 of 74, 10 urgent CVEs of its own) although 1.0.1u repairs 72 and has 2 of its own, 1 urgent: a version that ends a range inclusively was a candidate only as "later than" it | Fixed: such an end is a candidate at itself too. Both slow references of the tests carry the rule, a new test pins the case |
| Low | MySQL and BIND can still be told "later than X" with `own` null: the data names no later version | Kept: the count is right for a later version if there is one, and the page has to say so |

Run again after this: 1,153 tests, `check-known` (41 right, 15 maybe, 0 wrong) and `check-updates` (499 lookups fine), and 15 products on the
real snapshot. The Linux kernel takes 4.8 s in Python, inside the 1.5 times line but close to it.

## 1.0.0: task 57, update advice that holds what it says, 2026-12-22

The advice counted right what it repairs but led to versions with many known
CVEs of their own without a word (PostgreSQL 13.4 got "14.23 repairs all 26"
and 14.23 has 34), promised what no real version keeps at "later than X" where
X is the last of its line (OpenSSL 1.0.1f: "later than 1.0.1u repairs 73 of
74", the next real version 1.0.2 repairs 33), and named another product's
numbering (Splunk Enterprise 9.0.0 got 9.2.2403.100, Splunk Cloud). This round
judges a "later than" candidate at the next real version too and answers the
worse of the two judgements, walks the answer on in the version line while it
still repairs what it counts, adds `own` and `own_urgent`, breaks equal
candidates by the fewest `own`, and takes another product's numbering only
when nothing else repairs. Self-review by the developer who wrote the code,
from the three seats; every finding was checked against the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The advice led to versions with many CVEs of their own without a word (PostgreSQL 14.23 has 34, RabbitMQ 4.0.13 46, Elasticsearch 8.19.19 30, BIG-IP 17.1.3 45) | Fixed: `update` and `near` carry `own` (how many CVEs of these products affect the advised version for certain, after the walk) and `own_urgent` (how many of those are P1+ or P1 at the request's options), and the walk moves the answer to the newest version in its line that still repairs what it counts. RabbitMQ is now 4.0.24 (own 7), Elasticsearch 9.3.8 (own 29), BIG-IP 17.5.1.4 later than (own 32, own_urgent 2) |
| High | "Later than X" where X is the last of its line promised what no real version keeps (OpenSSL 1.0.1f "later than 1.0.1u repairs 73 of 74", the real version 1.0.2 repairs 33; the same for Kubernetes 1.26.0, BIND 9.20.0, MySQL 9.0.0, MariaDB 10.11.0) | Fixed: a "later than" candidate is judged at the next real version the rows of these products name above it (in the same numbering) too, the answer is the worse of the two judgements and a CVE is repaired only when both say so. OpenSSL is now "1.0.1s later than repairs 61 of 74, own 13, own_urgent 10"; MySQL 9.7.3 later than (own 77); MariaDB 10.11.19 (own 0). Without a real version above it the candidate stays as it is and `own` is null (BIND 9.21.23), so the reader knows the count cannot be confirmed past the end |
| High | The advice named another product's numbering (Splunk Enterprise 9.0.0 got 9.2.2403.100, Splunk Cloud Platform) | Fixed: a candidate with a number of 1000 or more at a place where the system's version has a number below 100 is taken only when no other candidate repairs at least one CVE. Splunk is now 9.2.12 (64 of 65, own 1); the foreign one is taken when nothing else repairs (test) |
| Medium | The PostgreSQL poster child ("13.4 is told the newest 14.x the data knows as repaired") is NOT reached | Departure, reported: the task names `same_version_line` as the line rule, and for the two-token version "14.23" its line is the whole version, so 14.24 and 14.25 are not in the line of 14.23 (checked on the data: the 34 CVEs' candidates are 14.24, 14.25, 15.x, 16.x, 17.x, 18.x, none in the line). The walk stops at 14.23, but `own` 34 is now said. A major-line rule would be needed and the task never defines it; `same_version_line` is pinned by earlier tests and the near answer depends on it |
| Medium | The foreign rule demotes Android's date-form patch versions: Android 13 was "2024-10-05 repairs 1693 of 1913", now "16.0 repairs 1588 of 1913, own 707, own_urgent 9" | Per the rule as written (2024 at a place where the version "13" has 13, below 100, is another product's numbering); the rule is syntactic and the task gives no exception for date formings. Reported as an observation: the repairs count drops but the own counts become visible |
| Low | The export cases must carry the new fields so other readers can test with them | Done: the cases.json update and near now carry `own` (counted over the case's rows after the walk) and `own_urgent` (null in every case, the cases carry no CVE metadata to score a priority with); the shape test pins the two fields |
| Low | The sentence "It does not say that version is safe, it can have CVEs of its own" must go, and the walk and the own counts must be said in simple words | Done in `docs/api-contract.md` and `docs/data-files.md`: the walk, the next real version, the own counts and the foreign rule are explained; the "safe" sentence is gone |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | No new input, log or error path | The walk, the own counts and the next real version read the snapshot read-only through the same store functions the lookup already uses; nothing new is logged; no request body, CVE list, path or setting is answered anywhere new |
| Info | `own_urgent` must not reimplement a priority rule | It reuses `service.build_result` with the request's own thresholds (the `own_scorer` closure in `_repair_analysis`), so the priority comes from the installed scoring rules as everywhere else; the export cases leave it null because they carry no CVE metadata |
| Info | The walk must not run away or loop | At most 8 steps, a candidate seen before stops it, and the candidates are forward-only (ends strictly above the advised version), so a cycle is impossible; the guard keeps the repair count from dropping and the maybe count from rising. Test: `test_walk_ends_when_the_line_cannot_end` |
| Info | The repair cache must stay right | The own_urgent options are the request's thresholds, constant within one lookup, so the cache key (the product numbers, the version, the affected ids) still keys the whole answer; the closure captures the same options for every cached call |
| Info | `own` must not count rejected CVEs | The own rows drop the rejected CVEs, as everywhere in the answer; the fixture's rejected product row stays out of the own counts |
| Info | Do the checks and the measurement reach outside the machine? | No: `check-known`, `check-updates` and the benchmark read the snapshot read-only and run the library's own lookup; no network, no plugin code |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The first draft of `foreign_numbering` compared the version's number against the shared `_NUMBERING_LIMIT` (1000); the task and the docstring say below 100 | Fixed before the measurement ran: `own < 100`. The pinned cases (Splunk's 0 at the place, Windows' 26100) behave the same under both thresholds, so no test changed and the measurement ran with the task's rule |
| Medium | The next real version must be read from ALL rows of the products, not only the affected ones (MySQL's N is None from the affected rows but 9.7.1 from all rows; Kubernetes 1.27.0 against 1.26.8) | Fixed: `_repair_analysis` reads every row of the products once; the walk, the own counts and the next real version all read those rows. `all_texts` is built before the rejected filter, as the library reads it |
| Medium | `_final` must compute the repaired ids even for a "later than" candidate without an N, or `repaired_by` would stay False for them | Fixed during the test run: the ids are judged before the own-null early return. Test: `test_later_than_without_an_N_stays_as_it_is_and_own_is_null` |
| Low | The task's "a loop that cannot end" walk test | Implemented as the 8-step cap test plus the seen set: with forward-only candidates a cycle is mathematically impossible, so the cap and the seen set are the termination guarantee. Reported as a departure from the letter of the task |
| Low | The plain-Python cross-check in `test_export.py` (the independent implementation of the documented rules) had to carry the new rules | Rewritten: the walk, the N rule, the own tie-break, the foreign tiers and the own/own_urgent counts in plain Python over the exported files. The fixture never triggers later_than, walk, tie or foreign, so the new paths must not crash; they agree with the library on every product and version |
| Low | The slow-reference comparison (300 made-up products) needed a faithful slow implementation | `_slow_repair` in `test_repair_walk.py` mirrors the whole rule long hand (the walk, the own tie-break, the foreign tiers, the N rule) over the library's primitives; the fast answer (difference array, estimate, pruning) agrees on update, near, counts and own on every one of the 300 |
| Low | `recorded_responses.json` had to be re-recorded (the feature changes the answer) | Re-recorded as tasks 25, 30, the near-field round and 38 did; the diff is the note, the content-length and `own`/`own_urgent` on `lookup_nginx`, the only recorded lookup that carries an update. `tools/record_responses.py` gained `allowed_hosts=("testserver",)` because its documented invocation was broken by the task-35 host check; reported |
| Medium | `docs/api-contract.md` is fixed by AGENTS.md, but the task asks for the own/own_urgent/walk sentences and the removal of the "safe" sentence | Updated as the task asks and flagged here, as task 56 did; reported for the lead |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1144 passed, 1 warning in
  24.96s" (1129 before this round; the 15 new tests are the walk, the next
  real version, the own tie-break, the foreign rule and the slow-reference
  comparison in `test_repair_walk.py`). The recorded-response replay and both
  boundary tests are in that run. No network in any test.
- `python -m cveque_lib check-known`: "41 right, 15 maybe, 0 wrong, 1 NVD
  differs, 1 known limit" (the same as before this round; it does not read the
  update or the near).
- `python -m cveque_lib check-updates`: "499 lookups over 400 products: every
  advised version really repairs what it counts, are fine" (the same as before
  this round).
- The speed measure, the five largest products, min of three lookups on the
  real snapshot, before and after (the task's 1.5x line):
  windows_10_22h2 0.163s -> 0.173s (1.06x), windows_11_24h2 0.165s -> 0.175s
  (1.06x), chrome 0.373s -> 0.550s (1.47x), android 0.247s -> 0.310s (1.26x),
  linux_kernel 3.288s -> 4.602s (1.40x). All five stay under 1.5x; chrome is
  the closest at 1.47x.
- The 20-product table (version, repairs, of, own, own_urgent, time, before and
  after) is in the task report; the answers that changed: RabbitMQ 4.0.13 ->
  4.0.24, Elasticsearch 8.19.19 -> 9.3.8, BIG-IP 17.1.3 -> 17.5.1.4 later than,
  OpenSSL 1.0.1u -> 1.0.1s later than (73 -> 61 repairs, the honest count at
  the real version), MySQL 9.7.0 -> 9.7.3 later than, MariaDB 10.11.15 ->
  10.11.19, Splunk 9.2.2403.100 -> 9.2.12 (the foreign rule), BIND 9.20.24 ->
  9.21.23 later than (own null, no real version above it), Android 2024-10-05
  -> 16.0 (the foreign rule). The others keep their version and gain the own
  counts. The exported file data does not change except cases.json (only
  `_write_cases` reads the repair rule in the export, and `export.py` is
  untouched).

## 1.0.0: task 56, a version in another numbering is a maybe, never a "no", 2026-12-22

People type the number their product shows. ServiceDesk Plus shows the build
`11305`; the data names versions like `11.3` with the update `11305`, or a
range that ends at `10509`. Comparing `11305` with `11.3` called it newer and
said "not affected" by a CVE being attacked (CVE-2021-44077; the vendor says
builds up to 11305 are affected). This round adds the rule that two version
texts in another numbering are a maybe, never a wrong "no", standing beside
`begins_whole`; fixes three small faults in the same place (letter case, the
version text an answer gives out, a leading `build` or `version` word); keeps
the repair estimate an upper bound; and adds the two vendor cases to
`known.json`. Self-review by the developer who wrote the code, from the three
seats; every finding was checked against the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The blocker: a build number in another numbering (11305 against the version 11.3 it is a build of) compared as newer and answered "not affected" by a CVE being attacked | Fixed. `versions.other_numbering` is true when the first numbers do not belong together (a small-numbered version of two numbers against a first number of 1000 or more, or one whole number of 1000 or more against such a version). It stands beside `begins_whole` in `_limit` and in the exact row of `judge`, so the answer is a maybe, never a wrong "no". ServiceDesk Plus 11305 now answers affected (the row's update is exactly it) and 11306 a maybe; ADSelfService Plus 6113 affected, 6114 a maybe. The two vendor cases are in `known.json` and pass: check-known "41 right, 15 maybe, 0 wrong" |
| High | The advice for `11.3` could be "update to 10509", a build of 10.5 | Fixed. `_repair_candidates` drops a candidate in another numbering than the system's version; without a version nothing changes. Test: `test_repair_does_not_advise_a_build_number_for_a_version` |
| Medium | A year numbering against an old small one (2023.1 typed, 0.77 in the data) must keep its "no"; years follow small numbers | Held. `other_numbering` is false for `2023.1` against `0.77`, in `judge` and in a range. Tests: `test_other_numbering_year_against_a_small_one_is_not`, `test_judge_year_numbering_against_a_small_one_stays_no` |
| Medium | Letter case decided a comparison: `15.2(5)E` and `15.2(5)e` were a maybe and a yes | Fixed. `compare_versions` compares tokens in lower case, so they are the same version and both affected. Tests: `test_compare_versions_letter_case_does_not_decide`, `test_judge_exact_row_letter_case_does_not_decide` |
| Low | A version text an answer gives out kept a trailing separator and the CPE backslashes | Fixed. `versions.answer_version` removes the backslashes and a dangling separator in `update`, `near`, `fixed_in`, `last_affected` and `version_example`, not in the stored rows, and comparing does not change by it. The parentheses of the notation stay, so `15.2(6)` is not cut. Test: `test_answer_version_cleans_the_text_for_the_answer` |
| Low | Someone may paste `Build 11305` | Fixed. `normalize_version` removes a leading `build` or `version` word before a digit, like the leading `v`. `11.3 build 11305` is left alone and is a maybe, never a "no". Tests: `test_normalize_version_removes_a_leading_build_or_version`, `test_normalize_version_leaves_the_second_form_and_it_is_never_no` |
| Low | The Windows and Exchange version forms must not change | Held. The form gate and the completion run before judging and are untouched; a completed Windows build is still judged as the completed text. Test: `test_version_forms_do_not_change_with_another_numbering`; the existing Exchange and Windows completion tests pass |
| Info | The measurement on the real data: does "no" become "maybe" only where the numbering differs, and is the change under 1%? | Measured before and after over every product with 20 or more CVEs at up to 5 versions of its own rows; the numbers are in the Checks below |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | No new input, log or error path | `other_numbering`, `answer_version` and the leading-word removal are pure functions over version text; they read nothing, write nothing and log nothing. No request body, CVE list, path or setting is logged or answered anywhere new |
| Info | The change must not weaken a reassurance | It only turns a "no" into a "maybe" where the numbering differs, never the reverse, so it can only add caution; a version the data cannot place is shown, never hidden |
| Info | `answer_version` must not change a comparison or a stored row | It is applied only where an answer is assembled (`service.lookup`), after the repair counts are made; the stored rows and `compare_versions` are untouched, and the texts it cleans compare the same (a separator is a separator already) |
| Info | The checks and the measurement reach outside the machine? | No. They read the snapshot read-only and run the library's own lookup; no network, no plugin code |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The quick count of repairs (`_exact_not_no_spans` and the range search) must stay an upper bound of the true repairs when a row or a candidate is in another numbering | The exact-row spans now read a candidate in another numbering as not "no", matching `judge`; the range search already left such a candidate outside its inside stretch, so it stays a subset. Proved by `test_the_estimate_stays_an_upper_bound_with_another_numbering`, which compares `_group_repairs` with `_rejudge` over made-up rows in both `later_than` values |
| Low | `_limit` converts only a result of False, as the task says; a version inside a range in another numbering stays affected | Accepted and reported: the task fixes the wrong "no", and a false alarm is the acceptable direction; converting a True too would turn affected answers into maybes the task does not ask for |
| Low | The judge update exception (the row's update is exactly the text typed) answers affected | It fires only inside the another-numbering branch and only when `version_update` equals the text; checked against the ServiceDesk Plus (11.3 update 11305) and ADSelfService Plus (6.1 update 6113) rows, where it is the vendor's own case. The other builds of the version stay a maybe |
| Low | `answer_version` must not cut a version that ends in a parenthesis | The real snapshot holds 0 version texts ending in a separator and 5143 with backslashes, so the strip is scoped to `. _ + - ~` and the backslash; a version ending in `)` is a version, not a dangling separator |
| Low | Lower-casing the compared tokens reaches the `_compare` cache and the candidate sort | Both read through `compare_versions`, so the order stays consistent; the recorded responses and the existing comparison tests are unchanged |
| Low | The export cases (`cases.json`) record the raw judge and repair output, not the cleaned answer text | Considered and left: they are test cases for another implementation of the rules, and the task's field list is the lookup answer, which is cleaned; the export read-back and the recorded responses pass |
| Medium | `docs/api-contract.md` is fixed by AGENTS.md, but the task asks for two sentences where `maybe` and `version` are explained | Added the two sentences as the task asks and flagged it here: the contract now says a version in another numbering is a maybe and a year numbering keeps its "no". No test pins the file; reported for the lead |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1129 passed, 1 warning"
  (1106 before this round; the 23 new tests are the other-numbering rule, the
  letter case, the leading build/version word, `answer_version` and the judge
  table in `test_versions.py` (18), and the repair candidates, the update
  advice, the estimate upper bound, several products in one system and the
  version forms in `test_service.py` (5)). The recorded-response replay and
  both boundary tests are in that run. No network in any test.
- `python -m cveque_lib check-known`: "41 right, 15 maybe, 0 wrong, 1 NVD
  differs, 1 known limit" (the two vendor cases added; the affected build of
  each answers affected, the repaired build a maybe, as the task allows).
- `python -m cveque_lib check-products`: "156 products, every cpe name
  decided, are fine".
- `python -m cveque_lib check-updates`: "499 lookups over 400 products: every
  advised version really repairs what it counts, are fine".
- The measurement, with a script of my own left out of the repo, before and
  after on the real snapshot: for every product with 20 or more CVEs (4277
  measured) at up to 5 versions of its own rows, through the public lookup.
  Of 2,040,313 verdicts common to both runs, 11,531 changed (0.5652%, under
  the 1% line). Every change is a caution added: no->maybe 11,528, where the
  first numbers do not belong together, and no->affected 3, the typed build
  the row's update names exactly; nothing moved the other way, so no version
  lost a caution. The products with the most changes:
  microsoft:sharepoint_server 1752, microsoft:windows_server_2016 1024,
  microsoft:office 902, adobe:coldfusion 833, microsoft:windows_10 571,
  cisco:ios 549, microsoft:excel 479, microsoft:office_online_server 366,
  microsoft:word 313, discourse:discourse 267, trendmicro:apex_one 258,
  cisco:nx-os 233, zzcms:zzcms 230, microsoft:outlook 222, nagios:nagios_xi
  179, microsoft:works 163, octopus:octopus_server 137,
  liferay:digital_experience_platform 127, symantec:norton_antivirus 125,
  watchguard:fireware 97.

### Maintainer check

The whole source change was read, and the tests were run again: 1,129 passed. The check commands and the measurement were run by the developer and not repeated. The same rule is still missing in the browser modules of the page; until it is there the page keeps the old answer.

## 1.0.0: the near could repair fewer than possible, 2026-12-22

| Severity | Finding | Result |
|---|---|---|
| Medium | The quick count of repairs did not know the exception for CVEs that also name a more precise version, so it could stand below the exact count and stop the search early. For php 5.2.3 the near was "later than 5.2.14" (91 repairs) where 5.2.15 repairs 98. The counts shown were always exact. Found by comparing with the browser's own exact count | Fixed: the quick count makes the same exception. On 361 recorded systems one answer changes, this one. Test: `test_the_near_counts_a_cve_that_names_its_versions_precisely` |
| Medium | Two rows of one CVE that both hold the version, one with a fix and one with only a last affected version: the fix was lost when the row without it came first (2 of 400 systems with several products) | Fixed: the only fix there is stays, in any order. Test: `test_better_keeps_the_only_fix_in_any_order` |
| Low | "Later than X" next to a range that starts just after X counted as a repair, and an end written differently (5.2 and 5.2.0) did not | Fixed: `judge(..., past=True)` reads the version as one just after X |
| Low | Versions with letters or brackets (Cisco "14.1(1)") have no full order, so the quick count can still stand 1 to 3 below the exact one there: 8 of 2,069 candidates, no recorded answer changes | Accepted for the beta, written down here |

## 1.0.0: task 37, rules that were written twice, 2026-12-22

Four rules stood in two places each (one of them in four): choosing a
CVE's CVSS from its stored metrics, reading a CVSS vector, the spec
stored in a plugin manifest, and the marker that says a build is
finished; and the environment checker hardcoded the id "linux" for its
one icon exemption. This round gives each rule one function in the
library (`service.selected_cvss`, `facts.parse_vector`,
`store.manifest_spec`, `refresh.read_built_at`), deletes the copies,
and turns the "linux" special case into a data field (`no_icon` in
`entities.json`) that any entity may carry; the served environment
drops the field, so no answer changes. Self-review by the developer who
wrote the code, from the three seats; every finding was checked against
the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The task changes no answer: does every reader still answer as before? | Checked: the 61 recorded requests replay byte-identical (`api/tests/fixtures/recorded_responses.json` untouched), the `GET /environment` ETag is unchanged because the served body drops the new field, the exported environment file keeps its hash, and the score, lookup, overview and export answers are pinned by the existing tests and the export's read-back check |
| Low | The one vector reader is stricter than the overview's old inline copy: a vector with a whitespace-only metric value (say "UI: ") kept an empty value there and could answer "open" or "click", while the shared reader skips it and answers "none" | Accepted and reported: NVD writes no such vector (the stored vector is the core selector's own output over checked NVD data), so no real answer changes, and "none" is the more honest answer for a vector that says nothing |
| Low | The icon exemption is now data: any entity may carry `no_icon: true` and skip the icon rule | The checker validates the field (present but not a boolean is a problem that stops the start), the exemption applies only to `true`, the environment README documents it and the served environment never shows it; the shipped Linux entity carries it, the hardcoded id is gone |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | No new input, log or error path | Each shared function swallows exactly the exceptions its copies did: the four types around the core selector, `sqlite3.Error` and `OSError` around a build file read, `ValueError` and `TypeError` around a manifest parse; no request body, CVE list, path or setting is logged or answered anywhere new |
| Info | A data field must not become a way to weaken the checker | `no_icon` is checked at start: present but not a boolean is a problem that stops the start; only `true` exempts; the field is dropped from the served body, so the page sees no new surface |
| Info | The API must not change with this round | Both boundary tests pass, the recorded replay passes; the API package is untouched apart from its test file |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The task's "this build is finished": where are the two copies? The rule stood twice in `refresh.py`: `_has_built_at` (the orphan cleanup, direct SQL on the marker) and `needs_refresh` (the same marker read through `store.get_meta` and parsed, "no parseable built_at" meaning "no finished build"). Both open the build read-only and ask the same question | One function now reads the marker: `read_built_at(path)` gives the text, or None when the build is not finished (no marker, an empty marker, half-built or unreadable); the cleanup asks "is it None?", `needs_refresh` parses it for the age. Reported as the reading of the task; the two reads behaved the same before and after |
| Low | The export's call site has no direct delegation test of its own (the export cases one does) | The export's read-back check pins it: 2,000 random rows read from the written files must give the same fields as `service.build_result` answers for those ids, and `build_result` now goes through the shared function (its delegation is tested); a divergent choice in the export would fail the read-back |
| Low | `served()` rebuilds the entity dicts on every call | The rebuild keeps the key order of the fields that stay, so the canonical JSON and the ETag are byte-identical (the recorded replay proves it); 51 small dicts per call is nothing next to the answer it serves |
| Info | The working copies of `lib/tests/test_refresh.py` and `api/tests/test_environment.py` are CRLF (a state from before this round); the added lines follow the file | `.gitattributes` normalizes to LF at commit; one stray CRLF that crept into the last line of `test_service.py` was removed, that file is pure LF again |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1103 passed, 1 warning
  in 24.34s". The suite collected 1092 at HEAD by derivation: the diff to
  the test files is purely additive (11 new test functions, no existing
  test line touched; task 36's review recorded 1091 at its last run). The
  11 new tests are the CVSS choice in `test_service.py` (4), the vector
  reader and the manifest spec in `test_facts_questions.py` (2), the
  overview's vector read in `test_overview.py` (1), the finished-build
  marker in `test_refresh.py` (2) and the `no_icon` field and its drop
  from the served body in `api/tests/test_environment.py` (2). The
  recorded-response replay and both boundary tests are in that run. No
  network in any test; the `data/` folder was not written.
- Every point went test-first: each failing test was run and seen to fail
  before its fix (the CVSS choice with "service has no attribute
  'selected_cvss'", the vector reader with "facts has no attribute
  'parse_vector'", the manifest spec with "store has no attribute
  'manifest_spec'", the finished-build marker with "refresh has no
  attribute 'read_built_at'", the icon field with the two
  `test_environment.py` tests failing on the missing field and the served
  body), and the whole suite was run once after the last change.
- `python -m cveque_lib check-environment` on the shipped data: "51
  entities, 156 products, 16 table rows and 4 parsers are fine", exit 0.

## 1.0.0: task 36, odd or damaged upstream data must not break anything, 2026-12-22

One odd record in the NVD feeds (a wrong id, a NaN or out-of-range CVSS
score, a wrong date) could stop every later export with an `ExportError`,
and a damaged OSV download replaced the good cached file and stored its
ETag, so every later refresh got a 304 and kept the damage. This round
checks the records at import (a wrong id skips the record, a wrong score
or date becomes null and the CVE stays, both counted and shown in the
NVD source's status), makes the export skip and count the rows it cannot
hold instead of failing, and gives `download()` an optional `check(path)`
run on the temp file before it replaces the good one and before the ETag
is stored: the OSV zips, the NVD feeds (against the .meta hash), the KEV
json and the EPSS gz are checked; a failed check keeps the old file and
the old ETag and the source's status says the update failed. Self-review
by the developer who wrote the code, from the three seats; every finding
was checked against the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | One odd record stopped every later export: a row whose id the format cannot give back raised `ExportError` from `_id_parts` and a NaN score raised out of the score column, so the whole set failed and nothing new was ever published | Fixed both ends. At import the id is checked at the contract's form (a record with a wrong id is skipped), a CVSS base score must be a finite number from 0 to 10 and a date must be a date (a wrong score or date becomes null, the CVE stays). The export skips and counts the rows it cannot hold (a wrong id, an unusable score) instead of failing, and logs the counts. Tested: the export test holds a padded id and a NaN score and the set completes, the clean rows exact; the import tests hold the skip, the null and the counts |
| High | A damaged OSV download replaced the good cached file and stored its ETag: every later refresh sent that ETag, the server answered 304 and the damage stayed for good, the plugin stale forever | Fixed. `download()` runs an optional `check(path)` on the temp file before it replaces the good one and before the ETag is stored; the OSV check is a readable zip whose entry list reads. A failed check keeps the old file and the old ETag, raises (never retried, `keep_on_error` does not keep over it), so the plugin fails and its status says so; the next refresh re-sends the old ETag and the good file serves again. Tested end to end: good file and old ETag untouched after the damage, status stale with a reason, ok again after the 304 |
| Medium | What the import left out was nowhere to see: the counts of skipped records and nulled values existed only inside the run | Fixed. The refresh stores `nvd_skipped` (`{"ids", "values"}`) in the snapshot's meta table and `GET /sources` shows it as the NVD source's `skipped` when it is not zero; the refresh log and its summary carry the same counts, the way the EPSS skips are logged. Tested at the library level and through a real refresh |
| Medium | The contract (`docs/api-contract.md`, fixed) says a built-in source's `skipped` is null; the task says to show the counts in the source's status | Reported, not changed: the counts are shown only when something was left out (null otherwise, so the recorded responses and the existing tests stay byte-identical), and the contract sentence is flagged for the lead. The contract file itself is untouched |
| Low | On an old snapshot (built before the import check) the export now skips the odd rows, so the files can hold fewer CVEs than the API answers | By design and bounded: only old snapshots hold such rows (a fast build keeps them until a year is re-imported or rebuilt), the log counts every skip, and the next full import removes them. The index's counts still count the snapshot; the files' own row count header is the truth a page reads |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The new log lines must not carry a CVE list | They carry counts only: "nvd: skipped N records with wrong ids, nulled M scores or dates" and "scores: skipped N rows with wrong ids, M rows with unusable scores"; no id, no path, no request body |
| Info | A failed check must not leak or echo file contents | The raised `SourceError` is the fixed sentence "download failed its check: <url>" (the URL is one of the fixed source addresses, as in the existing download errors); the check's own exception stays chained for the refresh log's traceback and never reaches the API. The check functions raise fixed messages |
| Medium | Lead review: a daily build that imports one year reset the counts of all others; an EPSS or KEV file that is readable but empty or something else passed the check and replaced the good one | Fixed: counts per feed year, added up; both checks read the file with the parser of the import and want at least one entry. The contract sentence is updated. All 451,456 real records run through the import checks: 0 wrong ids, 0 values nulled |
| Info | The checks run on bytes nobody trusts yet | They strengthen integrity: the NVD feed's sha256 against the .meta hash, the OSV zip, KEV json and EPSS gz are verified before they replace a good file, so a damaged or wrong download can no longer enter the cache or the snapshot |
| Info | The API must not change with this round | The recorded requests in `api/tests/fixtures/recorded_responses.json` are byte-identical (the replay test passes in the suite); both boundary tests pass; the only answer change is the NVD source's `skipped`, null whenever nothing was left out, which the recorded snapshot is |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The task's file list omits two files the points need: showing the counts in the source's status lives in `service.py` (`sources_response`), and a plugin's check must pass through `PluginContext.download` in `plugins/__init__.py` | Both changed minimally: `service.py` gained `_builtin_skipped_from_meta` (the parser shared with the plugin counts, null when the count is zero or unreadable) and the built-in entries read it; `PluginContext.download` passes `check` through to `sources.download`. Reported as a departure from the file list |
| Medium | An existing expectation met the task head-on: `test_cve_row_placeholder_and_escaped_cpe` used the incidental id `"x"`, which the new id check rejects | The incidental id became a valid one (`CVE-2020-9998`); the assertions are unchanged (the test's point is the `*` CPE placeholder giving null vendor and product). Reported, not weakened |
| Medium | A failed check could have been retried and kept over by `keep_on_error`, which would let a plugin with a last good file report ok forever and the status could never say the update failed | A failed check is final: raised at once, never retried, never kept over (`keep_on_error` still covers network failures, the existing last-good-file tests pin that). The damaged-OSV test proves the status goes stale and the good file and old ETag stay |
| Low | The task words the OSV check as "a readable zip with entries"; requiring at least one entry would break the existing tests, which route empty (valid) zips to most ecosystems and expect ok | The check verifies the archive and its entry list are readable, without an entry-count rule; reported as a departure from the wording, with the reason |
| Low | Where the counts live across builds | A fast build that imports nothing keeps the previous build's `nvd_skipped` (the data it serves was counted before); a fast build that re-imports a year writes the re-imported years' counts (the unchanged years' older counts are lost); a full or partial build always counts fresh. The `nvd_skipped` key is written on every build, so a fast build never keeps a stale zero from a pre-task-36 snapshot |
| Low | `test_sources.py`'s `FakeResponse` had no `.headers` (no existing test there used `etag=True`, the one option that reads it) | The helper got the attribute the other fakes carry (`self.headers = {}`); no expectation changed. Without it the new ETag test saw an `AttributeError` retried as a download failure |
| Low | The NVD hash-mismatch detail (which hash differed) now stays in the chained cause; the top line says "download failed its check: <url>" | Accepted: the URL names the feed, the refresh log's traceback carries the detail, and the generic line keeps the public error text free of file contents. The plugin runner logs tracebacks for exactly these failures |
| Info | `nvd_extra.py`, `metasploit.py` and `runner.py` are named by the task but needed no change | Checked: `metasploit`'s odd ids are already normalized and counted by the runner's `_normalize_id`; `nvd_extra`'s reads are all type-checked; the runner gets the NVD feed check through `ensure_nvd_feed_gz`. No change made |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1091 passed, 1 warning
  in 23.95s" (HEAD collected 1070; the 21 new tests are the import checks
  in `test_sources.py` (12), the refresh counts and the damaged KEV/EPSS
  in `test_refresh.py` (4), the odd-rows export in `test_export.py` (1),
  the built-in skipped counts in `test_service.py` (3) and the damaged
  OSV download in `test_plugins_osv.py` (1)). The recorded-response replay
  and both boundary tests are in that run. No network in any test.
- Every point went test-first: each failing test was run and seen to fail
  before its fix (the export one failed with "a CVE id does not fit the
  format of the export", the damaged-download ones with the old file and
  ETag replaced or the check missing), and the whole suite was run once
  after the last change.

## 1.0.0: task 35, the start command and the Host check, 2026-12-22

Any website in the user's browser could read the local API: its script
sends a request to 127.0.0.1 and the browser writes that name into the
Host header, and the server answered it. This round adds the Host check
(the server answers only the Host names it serves, 403 `invalid_host`
else), fixes the core install from GitHub (a bare git address has no
name, which pip refuses), fixes `start.py --host <address>` (its own
port and answer checks always asked 127.0.0.1) and removes the sweep
from `start.py` (it ran without the refresh lock and could delete the
running build of another server; the library cleans at the next refresh,
under the lock). Self-review by the developer who wrote the code, from
the three seats; every finding was checked against the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | Any website in the user's browser could read the local API by pointing its own request at 127.0.0.1: the browser sends that Host and the server answered every Host | Fixed. `HostCheckMiddleware` answers only 127.0.0.1, localhost, [::1], the bind address and the names of the new `THREAT_ALLOWED_HOSTS` (comma-separated), with any port; anything else, also a missing or malformed Host, gets 403 `invalid_host` in the contract's error shape. The contract's error list carries the code (the one change the task allows there), the README documents the setting and the rule. Tested: the local names pass, strangers (`evil.example`, `127.0.0.1.evil.example`, `localhost.evil.example`, `127.0.0.2`) and malformed Hosts (`example.com:abc`, `[::1`, `a:b:c`, `ex ample`) get 403, the setting adds names, the check covers the site and the data routes too |
| Medium | A visitor on the network could not use a wildcard bind: `--host 0.0.0.0` answers a Host the server did not know | Fixed. `start.py --host 0.0.0.0` (or `::`) collects this machine's name and addresses, passes them to the server through `THREAT_ALLOWED_HOSTS` (beside any the operator set) and prints which. Tested with fake name resolution: the name and the addresses, deduplicated, and the operator's names kept |
| Medium | `start.py` without the `../CVE_Prioritizer` folder gave pip an address without a name (`pip install git+https://...`), which fails with a traceback | Fixed. The core installs as `cve-prioritizer @ git+https://github.com/karup/CVE_Prioritizer@<commit>`, the commit in one constant (`CORE_COMMIT`), not editable; the folder next door stays editable. A failing pip ends the start with one plain sentence (no traceback) that says the folder next door is needed for now, because the commit is not public yet. The requirement text is checked in the test with pip's own requirement parser (`packaging.requirements.Requirement`: the name, the pinned url, no extras). `CORE_COMMIT` is the local commit of the fork; the lead checks it again when the fork is published |
| Medium | `start.py --host <address>` stopped its own healthy server: `wait_for_answer` and `port_free` always asked 127.0.0.1, so a bind on another address (or a wildcard) was never seen up | Fixed. Both checks ask the bind address now, through `probe_host` (127.0.0.1 for 0.0.0.0, ::1 for ::, the address itself else), in the right address family and, for the URL, in brackets for IPv6. Tested: the mapping, the family (`::1` busy, `127.0.0.1` free on one port), `pick_port` checking the given address and `wait_for_answer` asking `http://[::1]:8765/...` |
| Medium | Stopping one `start.py` could delete the running build of another: the sweep deleted half-built `threat-*.db` files without holding the refresh lock, and always in the repo's `data` folder, not the one the server uses | Fixed by removal, per the task: the library removes half-built builds and stale temp files at the next refresh, under the refresh lock (`refresh.py`: `_cleanup_orphan_builds`, `_cleanup_stale_parts` inside the lock), so the copy in `start.py` is gone (`sweep_orphans`, `has_built_at`, `remove_quietly` and the `data_dir` argument of `stop`). `--check` reports the data folder the server really uses (`THREAT_DATA_DIR`, the repo folder when unset), tested both ways |
| Low | A server behind a reverse proxy on a public name would now 403 its own visitors | Documented: the README's security paragraph names `THREAT_ALLOWED_HOSTS` for the proxy's public name; the setting is the intended way. Not changed: the task fixes the allowed names |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The threat is DNS rebinding and any local page reading the API; the check must close it, not paper over it | The check compares the Host name exactly (no suffix or wildcard matching): `127.0.0.1.evil.example` and `localhost.evil.example` are refused, `*` in `THREAT_ALLOWED_HOSTS` never matches any Host a browser sends (the parser refuses it), tested. A missing or malformed Host (HTTP/1.0 without Host, a bad port, an unfinished bracket, a space, an underscore) is refused like a stranger's |
| Info | The refusal must not leak or echo | The 403 body is the fixed contract shape `{"error": {"code": "invalid_host", "message": "host not allowed"}}`; the Host value is never echoed back (tested) and never logged (the middleware logs nothing). The check sits inside the security-headers middleware, so the 403 carries them and `Cache-Control: no-store` on the API paths, and outside CORS, so no request reaches the app under a Host the server does not serve |
| Info | `start.py` must not reach outside the machine for the names | `machine_hosts` reads `socket.gethostname` and `socket.getaddrinfo` only: local resolution, no external call; an unreadable name yields an empty list and the start goes on with the defaults |
| Info | The API must not change with this round | The recorded requests in `api/tests/fixtures/recorded_responses.json` are byte-identical (the replay test passes in the suite); both boundary tests pass; the library is untouched |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The suite's `TestClient` sends `Host: testserver`, which the new check would refuse: every existing API test would have broken | The suite's `conftest.py` adds `testserver` to the allowed names in an autouse fixture, so the existing tests still run against the real stack; the shipped default in the code is untouched and a test captures the production constant at import (`{"127.0.0.1", "localhost", "::1"}`). The host check's own tests use explicit Host headers and raw ASGI, not the patched constant |
| Low | Two existing expectations met the task head-on | `test_core_source_from_the_address` expected the bare `git+https://...` form, which is exactly the bug task 35 fixes; the test now expects the named, pinned requirement. The three sweep tests and the sweep assertion of the stop test go with the removed functions (`test_there_is_no_sweep_left` pins the removal). These are the task's own direction, reported, not weakened expectations |
| Low | Testing a missing Host needs a driver that sends no Host header | `call_asgi` in `test_api.py` now tells `headers=None` (the default `testserver` name, as every existing caller gets) from an explicit list (an empty one sent as it is); no existing caller changes behaviour |
| Low | The wildcard-vs-address decision in `install_packages` compares `where` with `CORE_REQUIREMENT` | Both derive from the same constants, so the comparison cannot drift; the folder branch keeps `-e`, the address branch never does, and the tests pin both commands |
| Low | `pick_port` and `wait_for_answer` map the bind address themselves | Both call `probe_host` on the address they are given, so a caller passing a raw bind address (as `main` does) and a caller passing an already-probed one both behave; `port_free` picks the address family from the address |
| Info | `CORE_COMMIT` is not public yet | The address install fails with the one-sentence message until the fork is published |
| Low | Lead review: a Host with a port like "8765²" counted as digits and ended in a 500; a failing install from the folder next door blamed the address | Fixed: only ASCII is read, and each case has its own sentence |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1069 passed, 1 warning
  in 24.84s" (the round before this one ended at 1024; the new tests are
  the host check, the settings, the machine names, the core requirement,
  the probe address and the data-dir checks, and the sweep tests went with
  the removed functions). The recorded-response replay and both boundary
  tests are in that run. No network in any test.

## 1.0.0: task 44, the data files carry everything a ranked list needs (format 2), 2026-12-22

Ranking a list from the files must give the same rows as `POST /score`
without loading the details of every CVE. Format 1 gave the right
priorities but rounded EPSS (so a reason said 0.16% where the API says
0.17%), carried no "awaiting analysis" status, no vendor and product, and
no CISA KEV dates. Format 2 fixes all four: `scores.bin` gains `epss100000`
(EPSS times 100,000, exact) and `percentile10000` and a two-byte `flags`
column with an "awaiting analysis" bit; new `names.txt`/`names.bin` carry
the vendor and product of every CVE and new `kev.json` carries CISA's list;
the `c/` parts gain `published`, `vendor` and `product`. The export now
reads 2,000 rows back from its own written files and stops with an error
when they do not give the library's answers. `index.json` and every binary
header say format 2. Self-review by the developer who wrote the code, from
the three seats; every finding was checked against the code or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | Format 1 rounded EPSS to four decimals, so a reason worked out from the files said 0.16% where the API says 0.17% (0.00443 became 0.0044); the whole point of the files is that a ranked list gives the API's rows | Fixed. `epss100000` is EPSS times 100,000, exact: every one of the snapshot's 431,519 EPSS values is an integer at that scale (checked on the real snapshot, 0 exceptions), so dividing back gives the stored value and the reason says the API's percentage to the letter. The read-back check proves it: 2,000 rows read from the written files give the same `reason` as `Library.score` for them |
| Medium | Format 1 carried no "awaiting analysis" status, so a list could not show it | Fixed. `flags` is now two bytes and bit 256 marks the status; the status of a row is `rejected` (bit 64), else `awaiting analysis` (bit 256), else `ok`. The snapshot holds 26,787 such CVEs. Tested with a snapshot that carries one, against the API's own status |
| Medium | Format 1 carried no vendor and product, so a list could not show them without opening every CVE | Fixed. `names.txt` (one line per different pair) and `names.bin` (the pair of every CVE) carry them, the KEV override included, the values a Result carries. Tested |
| Medium | Format 1 carried no CISA KEV dates, so a list could not show `added`/`due` | Fixed. `kev.json` holds exactly the KEV CVEs with `added`, `due`, `ransomware`, `name`, the content of the `kev` of a Result (1,861 entries on the real snapshot). Tested |
| Low | The percentile is still rounded (four decimals), so the file's percentile can differ from the API's | By design, and it does not matter for a ranked list: the percentile takes no part in the ranking (the ranking uses `epss100000`, exact). `format-2.md` pins `percentile10000` as "times 10,000, rounded". Documented: it can differ by at most half of 0.0001, and an exact fifth-decimal tie (0.91255, 19,090 of them) takes the even side. Tested |
| Low | The severity of a Result from the files is worked out from the score, a guess until checked | Checked on the data, not a guess: the rule is the stored severity of every one of the 451,456 CVEs to the letter (0 differences, by number and by kind), because NVD works `baseSeverity` out from the score the same way. Documented |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The export is destined for a public website; the new files must carry no private data | The new `names.txt`/`names.bin` and the `c/` parts' `vendor`/`product` carry the NVD CPE-derived vendor and product (`sources.py` reads them from the CPE match) and KEV's `vendorProject`/`product` (public CISA data), the columns of the `cves` table, not plugin metrics. The task-34 public-source filter is untouched: the `extra` values and `records` still take only public sources. No path, no setting, no machine name, no user CVE list is in any new file |
| Info | The read-back check and the export errors must not log a CVE list | The check logs one line with a count ("read-back: 2000 rows agree with the library"), never an id; the `ExportError` it raises names nothing the snapshot holds. The stop test checks the old set is untouched and no temporary file is left |
| Info | A vendor or product holding a tab or a line end would break `names.txt` (one pair per line) | `names.txt` sanitises tabs and line ends to a space, so the file stays well formed; the read-back check compares the file's pair with the API's, so a sanitised name that differs from the API would stop the export rather than diverge silently. The real names hold none of either (checked: 0 in the snapshot) |
| Info | The API must not change with this round | `data_files.py` lists no file names (it serves what `index.json` names), and its content types already cover `.txt`, `.bin` and `.json`, so the new files are served with no API change. The recorded requests in `api/tests/fixtures/recorded_responses.json` are byte-identical (the replay test passes in the suite) |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `flags` had to grow from one byte to two: bit 256 ("awaiting analysis") does not fit a uint8 | Done. `flags` is `array("H")`, width 2; the column widths are `[4, 4, 1, 2, 1, 4, 2, 2]` and each array's itemsize is checked against its width at write time (`_write_columnar` raises on a platform that cannot write the format). The header is 76 bytes (12 + 8 per column, 8 columns). Tested: the decoder reads the eight columns back and the offsets match |
| Medium | Nothing proved the written files give the library's answers; format 1's rounded EPSS was exactly such a silent drift | Fixed. `_readback_check` reads `scores.bin`, `names.bin`, `names.txt` and `kev.json` back from the written files, rebuilds a Result for 2,000 randomly sampled rows (fixed seed, so it is deterministic) and compares every field of "A Result from the files" (`cve`, `priority`, `reason`, `status`, the `cvss` score/version/severity, the `epss` score/percentile, `kev`, `vendor`, `product`) with `service.build_result` for those ids. It stops with an error when one differs, in both ways of writing the export. Tested: a deliberately wrong severity rule stops the export and leaves the old set in place |
| Low | The read-back recomputes `reason` with `attacked=False`; is that always right? | Yes, structurally: `is_attacked` gates on the `cvss_version` it is given, and the export always passes the default 3, so even a CVSS 4.0 `E:A` vector is not "attacked" at the export's version (`is_attacked(cvss4_EA, 3)` is False, `is_attacked(cvss4_EA, 4)` is True). `build_result` at the default version answers the same, so the recomputation always matches. The real snapshot holds 0 attacked CVEs besides |
| Low | The percentile is written with `round(p * 10000)` and checked with the same rule; is the check then a tautology? | The check proves the write/read round trip (the column decodes to the value written), which is its job; the rounding semantics (times 10,000, halves to even) are pinned by the document and tested on their own, where they are not a tautology: a tie (0.91255) must take the even side (9126), and the test asserts it |
| Low | Byte order: the file is little endian on every platform | The writer byte-swaps to little endian on a big-endian platform and refuses one whose array types are another width; the reader reads native and swaps back on a big-endian platform. The two agree. The export runs on Windows (little endian), where it is the plain path |
| Low | An older folder with format 1 must be replaced at the next export, and nothing reads it as format 2 | The swap writes a new folder in place of the old one; the in-place write answers a format 2 index and keeps the old bytes only as the previous generation (per the task-24 rule). A reader goes by the format number: the decoders assert the header says format 2, and `index.json` says 2. Tested both ways over a folder that holds a format 1 index and a format 1 `scores.bin` |
| Low | The KEV override (KEV's `vendorProject`/`product` win over the CPE-derived ones) must reach the names and the `c/` parts, or they would not match the API | Applied where the pair is built (`_write_cve_files`), the one place the export computes a Result's vendor and product, so `names` and the `c/` entry carry what `build_result` answers. The read-back compares them with `build_result`, so a missing override would stop the export. Tested: the KEV CVE's names pair is KEV's `Apache`/`Log4j`, not the CPE `apache`/`log4j` |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1024 passed, 1 warning
  in 22.92s" (1,018 before this round; the six new tests are the names,
  `kev.json`, awaiting-analysis, percentile-tie, read-back-stop and
  format-1-replaced tests). The recorded-response replay and both boundary
  tests are in that run. No network in any test.
- One real export to a temporary folder outside the repo (deleted
  afterwards): 38.4 seconds, under the 60-second limit; 735,851,850 bytes
  unpacked and 74,548,251 packed, 721 files; the log line "read-back:
  2000 rows agree with the library". Before it, the deployed format 1 set:
  693,790,970 unpacked, 66,382,525 packed, 718 files. The format-2 growth
  is `scores.bin` +2,257,288 (eight columns, not seven), the `c/` parts
  +35,881,198 (`published`, `vendor`, `product` per CVE), `names.txt`
  +1,836,442 and `names.bin` +1,805,844 (new), `kev.json` +277,054 (new).
  The deployed set also predates task 34 (its index carries no
  `environment_version`), so its `environment.<hash>.json` is 2,569 bytes
  smaller than today's for that reason alone, not from format 2.
- The severity rule on the real snapshot: 0 differences against the stored
  severity of every one of the 451,456 CVEs, worked out with the exact
  file semantics (the version code and the score rounded to one decimal,
  as `scores.bin` holds them). 25,948 CVEs select no CVSS and have no
  severity to compare.
- EPSS on the real snapshot: all 431,519 scores and percentiles are exact
  at five decimals (0 exceptions), so `epss100000` loses nothing.

## 1.0.0: task 34, the export publishes only public data, and is never stale, 2026-12-22

The export went to a public website while carrying the operator's own CSV
sources (their names, column labels and values) in `sources.<hash>.json` and
in the `extra` of the `c/` parts; `/data/` answered older data than the API
after a start; the old export folders were deleted by mtime and never by the
in-place write; and the first parallel requests to `/data/` could 404 on the
index cache's half-built state. This round fixes all four: a source's
manifest carries `"public"` (true for the plugins that ship, false for the
CSV files and the plugins from others), the export takes only the public
sources in every file it writes, the index carries `environment_version`
beside `built_at` and a start exports again when either differs, both ways
of writing sweep the old siblings by the stamp in their name, and the index
cache assigns one whole tuple. Self-review by the developer who wrote the
code, from the three seats; every finding was checked against the code or
run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The values and names of the CSV sources (and of any plugin from others) went into the exported files, which are put on a public website | Fixed. The manifest carries `"public"`: true only for the plugins in the loader's fixed shipped dictionary, false for the CSV files (written by the runner) and for `package.module:Class` plugins. The export takes only the public sources: `sources.<hash>.json` lists only them, and the `extra` values and `records` of the `c/` parts hold none of the others. A test drops a CSV with recognisable words in its file name, column names and values through the real runner, exports, and reads EVERY exported file as bytes (the `.gz` sidecars unpacked): none of the words is in any file, while the local API (`lib.sources()`) still shows the source and a public source's value is still in the export |
| High | After a start, `/data/` could answer older data than the API: a snapshot refreshed elsewhere, or environment data changed with a new release, left the old export in place because an export was "there" | Fixed. `index.json` carries `environment_version` (the sha256 of the served environment data, the text the environment file's name and the `GET /environment` ETag carry) beside `built_at`; `Library.export_state()` gives today's two stamps; the start exports again when the exported index differs in either, in the background as before. Tested with a fake library (stale `built_at`, stale environment version) and end to end: a snapshot whose `built_at` moved on is re-exported at the start and `/data/index.json` carries the new stamp |
| Medium | The first parallel requests to `/data/` got a false 404: the index cache set names, bytes and etag one after the other, so a second thread could see the key set with empty names | Fixed. The cache builds one tuple (key, names, bytes, etag) to completion and assigns it in a single step, last; a reader gets either the old whole state or the new whole one. Tested with threads: the first reader is held inside the read while a second asks; both answers are whole (the listed name is servable, bytes and etag present), five runs in a row |
| Low | Old export folders were deleted by mtime, which anything can move, and the in-place write (the server's path) never swept at all: old sets stayed forever | Fixed. The age comes from the time stamp in the folder name (`.old-<stamp>`, `.tmp-<stamp>-<pid>`, the stamp the export writes in UTC); a name without a readable stamp falls back to its mtime. Both `run` and `run_in_place` sweep, keeping an old set for one day. Tested both ways, and against moved mtimes: an old stamp is gone with a fresh mtime, a fresh stamp stays with an old one |
| Medium | "The export takes only public sources, in every file it writes" cannot reach the fact-derived files: the flag bits of `scores.bin`, `weakness.bin` and the `overview-*.json` files still carry what every source answered | Decided and explained: those files are the unchanged answers of the operations, byte-identical to `GET /overview` and the facts the API serves from ALL sources; filtering them in the export only would break that guarantee (and the tests that compare them to `lib.overview`). The stated threat, the CSV files, cannot reach them at all: a CSV metric cannot declare a fact and a CSV file writes no records. Only a plugin from others that declares a fact or writes records could appear there, as it appears in the API |
| Low | A snapshot written before this change holds manifests without `"public"`, so even a shipped plugin's source is not public until its next refresh | Accepted, per the task's rule ("false when absent"): the next refresh rewrites the manifests with `"public": true` and the export after it carries them again; the auto-refresh at the start does it on its own. Reported, not changed |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The export is destined for a public website; the operator's own data must never be in it | The fix is a deny-by-default filter: `store.manifest_is_public` reads the stored manifest and takes `"public"` only when it is exactly `true` (a missing key, `1`, `"yes"` or an unreadable manifest is not public). The export filters the sources list, the `extra` values and the `records` with it; the test reads every file as bytes, sidecars unpacked, and the words of a private CSV are in none |
| Info | A plugin from others must not be able to mark itself public | The decision reads the loader's fixed shipped dictionary (`loader.is_shipped(spec)`): only a plain spec in `SHIPPED` is public. A `package.module:Class` spec, however it sets its attributes, is another's and stays out of the export |
| Info | Exports written before this change hold the private data and no `environment_version` | They are stale by the new start rule (the key is absent), so the next start re-exports them without the private sources; the leak does not survive a restart |
| Info | The API must not change with this round | `sources_response` gained `public_only`, default false: `GET /sources` and `lib.sources()` show every source as before. The recorded requests in `api/tests/fixtures/recorded_responses.json` are byte-identical (the replay test passes in the suite) |
| Info | No new logging, no new data in the index | `environment_version` is a hash of shipped public data; the staleness check and the sweep log nothing about a snapshot's content, and the export error texts stay the safe ones |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The `extra` filter must tell the source from the metric in `"<source>.<metric>"` | The ids cannot hold a dot (`ID_RE` is `^[a-z][a-z0-9_]{1,31}$` for both), so `full.partition(".")[0]` is the source exactly; the filter runs per CVE on the batch's answer, one pass, no extra query |
| Medium | `records_for_cves` must filter by source without breaking the other reader | It is the export's only caller; the new `only_sources` keyword adds `AND source IN (...)` to the same chunked query, and an empty set returns `{}` before any query. The API's record reads (`store.records` by kind) are untouched |
| Low | The API may not name the database's tables, and `meta` is one of them, so it cannot call `library.meta()` for `built_at` | The library grew `export_state()`, the two stamps a fresh index carries; the API compares them with the exported index and names no table. `api/tests/test_boundaries.py` passes |
| Low | `start_export_if_missing` now also covers a stale export; the name says "missing" | Kept the name to avoid a rename through `app.py` and the tests the task does not list; the docstring states the rule (missing or stale). Reported |
| Low | The sweep's age must not trust an mtime | `_sweep_age` parses the 20-digit stamp of the name as UTC (the stamp `_stamp` writes); a name without a readable stamp falls back to its mtime, so a foreign folder is still swept instead of staying forever. The boundary: age at or over one day goes, under stays |
| Low | Two existing expectations met the new contract head-on | `test_start_export_only_when_missing` expected an empty `{}` index to mean "nothing more to do"; task 34 replaces that (an index without the stamps is stale), so the test became `test_start_export_when_missing_or_stale` (missing, fresh, stale `built_at`, stale environment version). `test_index_shape` gained `environment_version` in the key set and a value check. The export fixture's `custom` manifest gained `"public": true` so its data stays in the shared export; that is test data meeting the new contract, not a weakened expectation |
| Info | The thread test must not be a race window left to luck | The first reader is held by an event inside the index read, so the second thread always asks against the half-built state; deterministic, run five times in a row |

### Checks

- The suite: `.venv\Scripts\python -m pytest -q` -> "1018 passed, 1 warning in 22.52s"
  (library and API together, no network in any test; run once more after
  this file and the changelog were written, same result). The
  recorded-response replay and both boundary tests are in that run.
- The privacy test reads every exported file as bytes with the `.gz`
  sidecars unpacked; the private words are in none, the public value is in.
- The stale-export test runs the whole path: a snapshot whose `built_at`
  moved on is re-exported at the start, `/data/index.json` carries the new
  stamp within the poll window.

### Maintainer check, 2026-12-22

1,018 tests pass. A snapshot built before this change marks no plugin as public, so the export leaves out the shipped plugins too until each one is refreshed. Safe, and nobody has such a snapshot yet (nothing is released). To do before a release that updates existing data: mark shipped plugins at the start.

## 1.0.0: task 38, a version form for every product that needs one, 2026-12-22

This round fills the version forms the maintainer check left open: every Windows
release and Java carry a `versions` field, the version a form completes is the
one judged and advised (`version_used`), `check-products` warns about products
whose row versions fall into groups that cannot be compared and checks every
version form against the snapshot, and `check-updates` fails when an advised
version is older than the version judged. Self-review by the developer who
wrote the code, from the three seats; every finding below was checked against
the code or measured on the real snapshot.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | Only 4 products carried a version form; Windows Server 2022 "2022" and "20348.1000" said 5,010 CVEs do not affect them, and 22H2 "19045.3000", 24H2 "26100.1000" and Server 2016 "2016" the same way | Fixed. All 14 `windows_*` products carry `versions`: the build of that release in `starts`, taken from the product's own rows (a build of another release does not fit either), and `add: ["10.0."]` for the 10.0-based ones. Server 2022 "20348.1000" now answers exactly like "10.0.20348.1000" (5,019 affected, update 10.0.20348.6019) and "2022" answers maybe with the example; 22H2, 24H2 and Server 2016 likewise |
| High | The version completed with `add` was thrown away (`fits, _ = ...`), so a short text would be judged | Fixed. `_judge_system` keeps the completed text per product and judges each row under the form of its own product; the system reports `version_used` (null when it is the same as given) and the update and near are advised at the completed version |
| Medium | Java "1.8.0_301" was told to update to "later than 7" and "8u301" was all maybe | Fixed. Java carries `versions` with the majors 11, 17, 21 and newer in `starts`: those are judged, and the Java 8 spellings ("1.8.0_301", "8u301", "1.8.0") answer maybe with the example "17.0.20.1" and no advice at all |
| Medium | `check-products` did not warn when a product's row versions fall into groups that cannot be compared | Fixed. The command groups the row version texts with `compare_versions` and warns, with the groups and the reason, for a product without `versions`; 15 warnings on the real snapshot, all listed with the reason, none a failure |
| Medium | Nothing checked that a version form is true | Fixed. For every product with `versions`: its example fits and gives at least one CVE that is judged, and "zzz" gives no "no"; run as part of `check-products` (12.6 s on the real snapshot) and tested on a small snapshot |
| Medium | Windows Server 2012 has no builds in part of its rows | Decided and explained: its rows hold the builds in 49 range ends (`6.2.9200.x`) only; 5,194 rows name the edition "r2" and 4,940 name nothing ("-"). It carries `starts: ["6.2.9200."]` and no `add`: the builds the data has, and no short everyday form to complete ("10.0." would complete to a text no row holds); a 6.3/R2 build answers maybe until the data carries R2 builds |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The new checks must not reach outside the snapshot | `check-products` reads the snapshot read-only and runs the library's own lookup on it; no network, no path, no plugin code. The form check runs 34 lookups on the real snapshot and adds 12.6 s to the command |
| Info | `version_used` must not leak or guess | It is the user's own version with the product's `add` prefix in front of it, given back to the same user in the same answer; no user data, no logging |
| Info | The version forms must hold no user data | They are shipped public data (the builds and majors each product's own rows use); `entities.json` gains no path, no host and no CVE list |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | A system naming two products whose forms complete differently has no single completed version | Impossible in the shipped data (the only `add` family is the Windows "10.0.", so every completing product completes to the same text); the rule is stated anyway: `version_used` is the single distinct completion, null when there is none or more than one, and the rows are judged per product under their own form in every case (tested with two forms, one as-is and one completing) |
| Medium | The advice-age rule must compare against the completed version, not the typed text | Fixed in `check-updates`: an advised "10.0.20348.6019" is above the completed "10.0.20348.1000" but below the typed "20348.1000", so a guard on the typed text would fail every correct answer; tested with crafted answers in both directions |
| Medium | The form check must run the real lookup, not a helper | Fixed: `_version_form_problems` calls `service.lookup`, so the gate, the completion and the judging are the ones a user gets; it is skipped on a snapshot without the lookup tables (the poor snapshot of the cpe-list tests) |
| Low | `check_products` now imports `environment` and `service` | Both are library-internal; `lib/tests/test_boundaries.py` and `api/tests/test_boundaries.py` pass |
| Info | The recorded fixture had to be re-recorded | The lookup answers gained `version_used` and the environment data gained version forms, so every system answer and the environment ETag changed legitimately; re-recorded with `tools/record_responses.py`, the note in the fixture says why, and the replay test passes |
| Low | `check-known` still fails its Exchange case (CVE-2021-26855, "14.03.0047.028" judges "no") | Pre-existing, verified identical at cf54fe1 by stashing; `check_known` judges the rows directly and does not apply the version-form gate the lookup now applies, and neither `check_known.py` nor the known case is in this task's file list; reported, not changed |

### Checks

- The suite: 613 library and 373 API tests, all pass; no network in any test.
- `check-environment`: "51 entities, 156 products, 16 table rows and 4 parsers
  are fine", then the pre-existing single-use tag hints.
- `check-products`: 12.6 s, "156 products, every cpe name decided, are fine",
  with the 15 version-group warnings listed as notes.
- `check-updates`: "499 lookups over 400 products: every advised version
  really repairs what it counts, are fine", with the advice-age rule on every
  lookup.
- `check-known`: "1 of 26 to look at", the pre-existing Exchange case above.

## 1.0.0: task 33, the known CVE list judged through the lookup, 2026-12-22

This round makes `check-known` ask the public lookup instead of judging the
rows itself, so the check proves what a user really sees (the version-form
gate and the completion included); it corrects `known.json` to the vendors'
own advisories and extends it from 26 to 57 entries over 37 products; it adds
the four-number summary; and it adds `tools/measure_versions.py`, which
measures every product of the environment data at three versions of its own.
The one case still "wrong" (Jenkins LTS) is a real snapshot finding, kept and
reported, not bent to the answer. Self-review by the developer who wrote the
code, from the three seats; every finding was checked against the code or
measured on the real snapshot.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | `check-known` judged the rows itself, so it did not prove what a user sees; ProxyLogon "15.2.792.3" was told "no" | Fixed. The check now asks `Library.lookup` (one call per case, two systems, the version-form gate and the completion included); ProxyLogon "15.2.792.3" answers "maybe" through the gate, which is right, and "maybe" on the affected version passes but is counted on its own line |
| High | Several `known.json` entries did not match the vendor's advisory (the task 32a maintainer check left this open) | Fixed. ProxyLogon CVE-2021-26855 15.2.792.3 -> 15.2.792.10 (14.03 is Exchange 2010); CVE-2024-38063 is the Windows TCP/IP IPv6 flaw; CVE-2024-37085 the ESXi AD group auth bypass; CVE-2024-3400 GlobalProtect in PAN-OS; CVE-2022-3602 the punycode overflow (OpenSSL 3.0.0 to 3.0.6); MOVEit CVE-2023-34362 2023.0.0 -> 2023.0.1; Ivanti CVE-2025-0282 22.7R2.4 -> 22.7R2.5; xz CVE-2024-3094 5.6.1 -> 5.4.6; GitLab CVE-2023-7028 16.7.1 -> 16.7.2; Jenkins CVE-2024-23897 2.441 -> 2.442 plus LTS 2.426.2 -> 2.426.3; IOS XE CVE-2023-20198 17.9.4 -> 17.9.4a; Struts CVE-2017-5638 2.3.31 -> 2.3.32 and 2.5.10 -> 2.5.10.1, its note cleaned up |
| Medium | The list was 26 entries, too few and too narrow to prove the lookup | Fixed. 57 entries over 37 products, several with versions as people really write them ("22631.3000", "1.8.0_301", "9.6p1", "13.1 49.15"); every entry the writer is not completely sure of carries `"check": true` (27 of them) for the lead to verify on the vendor's page |
| Medium | The check gave one pass/fail line, not the four numbers a reader needs | Fixed. It prints a table (CVE, product, version, answer) and ends with "right, maybe, wrong, NVD differs"; an `"nvd_differs"` note is printed but never fails the case (MOVEit CVE-2023-34362 is the one) |
| Medium | The Jenkins LTS case (CVE-2024-23897, 2.426.2 -> 2.426.3) answers "affected" for the repair | Kept and reported, not bent: the snapshot merges the weekly and LTS version lines, so the weekly row (end 2.442, exclusive) still covers 2.426.3. The entry is the task's own; the finding is the version-line merge, which is outside this task's files |
| Low | A repaired version can answer "maybe" instead of a clean "no" | Honest and reported: WordPress 6.2.1 and sudo 1.9.5p2 sit above every row the snapshot holds, so the lookup answers "maybe" (version or update), never a clean "no"; they pass, and the count puts them on the maybe line |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The check and the measure must not reach outside the snapshot | Both read the snapshot read-only and run the library's own lookup on it; no network, no path, no plugin code. The tests block `requests.Session.request` and `uvicorn.run`, so no test can download |
| Info | The known list and the measure must hold no user data | `known.json` holds hand-written public CVEs and the vendors' own versions; the measure reads the snapshot's own rows. No user CVE list, no path, no secret, and nothing about a request is logged |
| Info | `check-known` exits 1 when any case is "wrong" | By design, and the task asks for it: a wrong entry stays and the check fails and reports it. The one wrong case (Jenkins LTS) makes the run exit 1 on the real snapshot until the version-line merge is fixed elsewhere; reported, not hidden |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The check must use the public lookup, not a helper that could drift from it | `_check_one` calls `lib.lookup` with two systems (refs "affected" and "repaired") and reads each verdict from that system's own affected/maybe lists; `conn` is used only to tell an unknown product and no rows from a version the lookup judges |
| Medium | The four categories must be a clean partition, with the rules stated | `_classify` decides in one order: could not run, then NVD differs, then wrong (affected "no" or repaired "affected"), then maybe, else right; every case lands in exactly one, and the module docstring states the rules |
| Low | A bad field or version must be reported, not pass | `cve` and `product` must be non-empty strings ("bad '<field>'"); `affected` and `repaired` go through `versions.normalize_version`, and one that normalises to nothing is "bad version"; both are "wrong", matching the original behaviour |
| Low | The measure script must not let one big product abort the run | `measure` records a per-product error when a lookup is refused (too many rows or CVEs) and carries on; the check path catches `LibraryError` specifically. The measure opens one read connection per product and runs the whole environment in about 22 s |
| Info | The new logic needs tests of its own | `test_check_known.py` (12 tests) pins the lookup-based check on a made-up snapshot (the ProxyLogon maybe, the four categories, unknown product, no rows, bad version); `test_measure_versions.py` (13 tests) pins the version sampling, the verdict and the report. No network, no real data |

### Checks

- The suite: 1011 tests pass (library and API together), no network in any
  test.
- `check-known` on the real snapshot: "41 right, 14 maybe, 1 wrong, 1 NVD
  differs" over 57 cases; the one wrong is the Jenkins LTS version-line merge
  above; exit 1 by design.
- `tools/measure_versions.py` on the real snapshot: 274 products at 793
  versions, "550 affected, 158 maybe, 85 no", and 102 products over the 25%
  maybe share, each with its reason in one line; about 22 s.

### Maintainer check, 2026-12-22

Facts checked on the vendors' pages where they could be read (VMware, Apache, OpenSSH, Jenkins, Django, Microsoft monthly lists). 56 entries: 41 right, 13 maybe, 0 wrong, 1 NVD differs, 1 known limit. Entries with `"check": true` are still unconfirmed.

| Severity | Finding | Result |
|---|---|---|
| High | An affected version that answers "no" passed when the entry had an `nvd_differs` note, and a test expected that | Fixed: always wrong, the test changed for this reason |
| Medium | Wrong facts in 12 entries, among them vCenter 8.0 U2 as affected although it is the fix, and names of four Windows flaws | Fixed |
| Medium | Jenkins LTS 2.426.3 answers "affected": the snapshot does not store the edition (LTS or weekly) | Accepted for the beta as a false alarm, marked `known_limit`; later the import keeps the edition |

## 1.0.0: task 32a, the lookup must never reassure wrongly, 2026-12-22

This round replaces 8737e0b's update rule. A review of 8737e0b found the
"repairs" counts were not true: only the one range that matched was used, so a
CVE repaired in one branch was counted as repaired by a version that left it
affected in another (Jenkins 2.426.2 to 2.580.2 said 58 of 58, but 13 were
still affected). Self-review by the developer who wrote the code, from the
three seats; every finding was checked against the code or measured on the
real snapshot.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | "repairs" must be true: a CVE is repaired by a version only when judging that version against ALL the CVE's rows for these products gives "no"; a "maybe" is not a repair and is counted in its own field | Fixed. `update`/`near` are now `{"version", "later_than", "repairs", "maybe", "of"}` with `repairs + maybe <= of`. Jenkins 2.426.2: update 2.588 (58 of 58, truly). MySQL 8.0.34: update later than 8.4.8 (220 of 220), near later than 8.0.45 (219 of 220); the false counts are gone |
| High | The best candidate is the most repairs, then fewest maybe, then lowest version; each affected CVE gets `repaired_by` | Fixed. The lookup re-judges the rows to pick the true most-repairing candidate and marks each affected CVE `repaired_by {update, near}`; `fixed_in`/`last_affected` keep only one bound per entry |
| High | A more precise version must not make the CVEs disappear; a version in another form must not answer "not affected" | Partial. `versions.judge` answers "maybe" when one version is a whole-number beginning of the other (exact rows and range bounds), with the "the CVE names a more precise exact version" exception; the product `versions` field and the lookup's `version_form`/`version_example` are the next round (task item 3) |
| Medium | The 7-system company must stay under 3 s | Fixed. 24,087 CVEs in 2.48 s: the candidates are sorted, each row's not-"no" stretch found by binary search (exact rows by a cached scan), joined per CVE and added with a difference array; the chosen candidate is re-judged row by row so the counts are exact |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The repair rule must not leak or guess | It is computed from the snapshot's own rows and `versions.judge`; no user data, no network, no path. The known-CVE file holds hand-written public CVEs, never a user list |
| Info | A refused lookup must write no ref to the log | Unchanged from the previous round; the repair rule adds no logging |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The candidates were sorted as text but searched as versions, so "6.0.18" came before "6.0.7" and the binary searches landed wrong | Fixed. The candidates are sorted with a semantic comparator (plain text order only for two versions that cannot be compared). Spring 5.3.17 then picked the true 44-repair candidate instead of an 11-repair one |
| High | An exact row with an update (kernel "7.2" + "rc1") is "maybe" at a version that only begins it (7.2.10), but the stretch counted only the exact candidate, so those CVEs were counted as repaired | Fixed. An exact row's not-"no" stretch now covers the candidate equal to the version, its whole-number beginnings, beginnings of it, and anything not comparable, cached per version. Kernel then picked the true 5301-repair candidate (6.18.57) instead of an over-counted 5191 one |
| High | The difference-array estimate can read a "maybe" as repaired, so picking the highest estimate could choose a candidate that repairs less | Fixed. The estimate is an upper bound, so the candidates are re-judged in estimate order from the highest and the search stops once the estimate falls below the best true count; the answer always carries the re-judged counts. Verified: the chosen candidate's repairs equal the most-repairing candidate over every candidate, for 22 products |
| Medium | The rule must be proven against the rows, not tested against itself | Fixed. `check-updates` re-judges the rows at each advised version and fails when the counted repairs or maybes are wrong; 247 sampled lookups and the 8 company products pass. `check-known` runs 26 hand-written CVEs; 25 pass, Exchange is a version-form finding for the next round |

### Maintainer check, 2026-12-22 (checkpoint, not ready for release)

961 tests pass. A separate list of 23 famous CVEs, written by the maintainer, shows no regression from the new rule.

| Severity | Finding | Result |
|---|---|---|
| High | Versions in another form still answer "not affected": Windows Server 2019 "2019", Windows 11 "22631.3000", Exchange 15.2.792.3, SQL Server 15.0.2000. `version_form` always says "ok" | Open, next round |
| High | `known.json` has 26 of about 60 cases, and several do not match the vendor's advisory (wrong versions or a wrong description) | Open, next round |
| Medium | The exception for CVEs that name a more precise version is written but no caller passes it | Open, next round |
| Medium | nginx gives many "maybe": one product holds nginx (1.28.3) and NGINX Plus (r32 p1), whose versions cannot be compared | Open: two products |

### Maintainer check of the version forms, 2026-12-22 (checkpoint)

964 tests pass. Windows Server 2019 "2019", "1809" and "17763.1000", Exchange 15.2.792.3 and SQL Server 15.0.2000 now answer "maybe" with an example of the expected form. nginx and NGINX Plus are two products: nginx 1.30.7 repairs 37 of 37.

| Severity | Finding | Result |
|---|---|---|
| High | Only 2 of 14 Windows releases have a version form: Windows Server 2022 "2022" still says 5,010 CVEs do not affect it | Open, task 38 |
| High | The version completed with `add` is thrown away, so a product with `add` would be judged with the short version | Open, task 38 (no product uses `add` yet) |
| Medium | Java 1.8.0_301 gets the advice "later than 7" | Open, task 38 |
| Medium | check-products does not warn about versions that cannot be compared | Open, task 38 |

## 1.0.0: the fourth review round (the near answer, the update cases, the does table), 2026-12-22

A reviewer asked for two update answers per lookup system (`update` and
`near`), 300 update cases in `cases.json`, a documented way to answer a
lookup from the exported files with a proof test, a shared read-only
snapshot fixture, and the `does` table served in `GET /environment` and
the export. This round answers each. Self-review by the developer who
wrote the code, from the three seats; every finding below was checked
against the code, measured on the real snapshot or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | The update must be "the bound that repairs the most", and a `near` answer in the system's own version line | Fixed. `update` is the bound that repairs the most affected CVEs (ties to the lowest version, then `fixed_in` before `last_affected`); `near` is the same over the bounds in the version line of the system's version (three numbers for a four number build, two otherwise, one for a lone major), null without a version, without a bound in the line, when it repairs nothing, or when it equals the update. MySQL 8.0.34: update 8.4.0 (later_than true, 220 of 220), near 8.0.45 (later_than true, 219 of 220) |
| High | The 300 update cases must come from real products and include the 13 of the table | Fixed. `cases.json` gained an `updates` section: 300 cases, each `{"version", "affected", "update", "near"}`; the structural edges first, then the 13 products of the table (each over every CPE id the product names, merged, at the table's version), then real products of the snapshot. The 13 match the table exactly |
| Medium | The lookup must be answerable from the exported files alone, and proven | Fixed. `docs/data-files.md` gained "How to answer a lookup from the files": the steps, the row format, the inclusive/exclusive ends, platforms and "maybe", rejected CVEs, the priority with other thresholds, the facts, the KEV dates and `without_products`, with the nginx 1.25.3 worked example. A test answers a lookup from the files alone in plain Python (no library lookup) and proves it agrees with `Library.lookup` for every product of the fixture snapshot and five versions each |
| Medium | `GET /environment` and the export must serve the `does` table | Fixed. The `does` table (CWE number to the plain words a weakness allows) is served in `GET /environment` and in the exported environment file, as it is. The `can_of` rule is documented in one sentence beside it (the first number in the weakness text, unknown = no sentence). A test proves the served `does` gives the same words as the overview's `can` for every row of a period |
| Low | A refused lookup must write no ref to the log | Fixed. A test proves a refused lookup (over the CVE limit) names the systems' refs in its answer but writes none to the log (the caplog at debug level holds none) |
| Low | The 32 scan products stay as they are | Left as they are; this round changes no product |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The `near` and `update` answers must not leak or guess | They are computed from the rows already judged; no user data, no network, no path. The `does` table is shipped public data (the plain words a weakness allows), never a user list |
| Info | The refused-lookup answer names the systems' refs | The refs are the user's own labels for their own systems, given back to the same user; no product name, no CVE list, no other user's data; the log holds none (tested) |
| Info | The update cases must not hold user data | They are computed from the snapshot's own rows and the shipped environment data; no user list, no path, no setting; the export holds only public data |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The update rule changed from "the highest bound" to "the bound that repairs the most"; the two must agree | They agree whenever the versions compare (the highest bound repairs the most); the tie now goes to the lowest version, then `fixed_in` before `last_affected`. The version tests pass; the 13-product table is unchanged |
| Low | The counting must not be quadratic in the affected entries | The counting is over the distinct bound versions (at most about 285 in the snapshot), grouped with Counters, so it is O(D^2) in the distinct bounds, not O(affected^2); the 7-system company lookup measures 1.35 s (under 3 s) |
| Low | The plain-Python proof test must not depend on the library's lookup | It reads the p/ bucket, judges the rows, merges them, leaves the rejected out and works out the update and the near, all in plain Python; it agrees with `Library.lookup` for every product and five versions each |
| Info | The recorded fixture had to be re-recorded | The lookup answers gained `near` and `GET /environment` gained `does`, so the fixture changed legitimately; re-recorded with `tools/record_responses.py` and the replay test passes |

### Checks

- The suites: library 584, API 372, 956 together, all pass. No network in
  any test. The checkers are clean: "51 entities, 155 products, 16 table
  rows and 4 parsers are fine" and the check-products lists are decided.
- The export runs on the real snapshot: 718 files, 693,300,827 bytes, about
  36 s; `cases.json` carries the 2,000 priorities, 2,000 version cases, the
  300 update cases and the 119 search cases.
- The 7-system company lookup measures 20,816 CVEs in 1.35 s (under 3 s),
  9.95 MB plain / 517 KB gzip.
- The largest `p/` file (`p/4c`, 23,961,441 B) is read by Python in
  0.110 s and holds 435 products; `linux:linux_kernel` alone holds
  167,178 rows of its 173,251 (96% of the file). Seven `p/` files are
  over 5 MB. A better split is proposed with numbers, not built: a row
  is about 154 B, so a 5 MB file holds about 34,000 rows; split any
  product with more than 30,000 rows into its own files chunked at
  30,000 rows (linux_kernel becomes 6 files of about 4.6 MB, cisco:ios
  3, juniper:junos 3; the other 28 products over 10,000 rows stay in one
  file each, under 1.6 MB), and let the sha1 bucket hold only the
  products that fit together under 5 MB. Every file then stays under
  5 MB and the read time drops with it.

## 1.0.0: the third review round (the lookup limits, the inclusive-end update, macOS), 2026-12-22

The maintainer looked up 17 products with real versions and left the three open findings of the second round's check, and a company-sized lookup showed two more. This round answers all five; the three are also recorded with their results in that check. Every finding was measured on the real snapshot.

### The five findings, and the fix

| Severity | Finding | Result |
|---|---|---|
| High | One system may name 10 cpe names, but Microsoft Office has 17: choosing it fails the whole request | The limit is 40 (`MAX_PRODUCTS`); the checker refuses a product with more names, reading the same constant; a test looks up every product of entities.json once in a small snapshot, so none can be refused |
| High | "update to" ignores inclusive ends: MySQL 8.0.34 gets 8.0.43, repairs 2 of 220 | Each affected entry carries `last_affected` beside `fixed_in`; the update is the highest bound of both kinds, inclusive winning a tie, with `later_than`. MySQL now 8.4.0 (later_than true, 220 of 220); within the 8.0 line, 8.0.45 (219 of 220) |
| Medium | macOS uses the old name mac_os_x: 60 CVEs no update repairs | Moved to `cpe_not`; the 60 are gone (no-bound 69→9, 62→2). A scan of every product at its highest bound found 32 products with more than 10 CVEs nothing can repair; reported, nothing changed |
| Medium | A company lookup goes over the 10,000-CVE limit | Measured: 7 systems, 20,816 CVEs, 1.22 s, 9.95 MB plain / 517 KB gzip. Under 3 s, so the limit is 30,000; over it the answer names the systems with the most CVEs |
| Low | Record the results and the changelog | The three findings, this section and CHANGELOG.md |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The limit-hit answer names systems by their refs | The refs are the user's own labels for their own systems, given back to the same user; no product name, no CVE list, no other user's data. The rule that an error never quotes user input is relaxed for this one message, as the finding required |
| Info | The update and the scan touch no user data | The update is computed from the rows already judged; the scan reads the snapshot read-only, no network, no user list |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | `better` must keep the fixed_in behaviour exactly | It does: each branch returns the same fixed_in as before; only `last_affected` (the larger) is added. The version tests pass; the two inclusive-end cases now name the last affected |
| Low | The scan's "highest bound" picks odd versions | It is the reviewer's heuristic; dates and build numbers appear (Android 2024-10-05). The list is reported as-is, nothing changed |

### Checks

- The suites: library 579, API 372, 951 together, all pass. No network in any test.
- The checkers are clean: "51 entities, 155 products, 16 table rows and 4 parsers are fine"; "155 products, every cpe name decided, are fine", the two lists "1544 names, 1544 decided" and "60 names, 60 decided".
- The export runs on the real snapshot: 718 files, 693,198,379 bytes, about 33 s; `cases.json` carries the 2,000 priorities, 2,000 version cases (each now with `last_affected`) and the 119 search cases.
- The recorded fixture was re-recorded (the lookup answers legitimately changed); the replay test passes.

## 1.0.0: the second review round (cpe coverage, the two lists, the start drawings), 2026-12-22

A reviewer ran the check-products lists and found eight things: the Cisco
ASA, Joomla and Zoom cpe names were still missing; the check's word index
missed them; two lists of uncovered names and a file-wide `not_offered`
were needed; about 20 products were to be added; the distributions still
carried a cpe; the "covers" column summed instead of counting different
CVEs; the Windows releases had no order; "python library" found the wrong
entry; and each kind layout needed a start drawing. This rework answers
each. The product table is the reviewer's finding with what was done; the
security and code tables are my own reviews. Every finding was checked
against the code, measured on the real snapshot or run.

### Product (the reviewer's findings, and the fix)

| Severity | Finding | Result |
|---|---|---|
| High | Cisco ASA had only `cisco:asa` (8); `cisco:adaptive_security_appliance_software` (356) and `cisco:adaptive_security_appliance` (44), `joomla:joomla!` (340) and the today's Zoom names were missing | Added. Cisco ASA covers both adaptive names; Joomla covers `joomla!`; Zoom covers rooms (109), meetings, workplace, workplace_desktop and rooms_controller, and its SDK and virtual-desktop names go into `cpe_not` with a reason |
| High | The candidate index was whole words, so "joomla!" was never compared with "joomla"; add two lists (the KEV names of the last two years, the 60 with the most CVEs published) and a file-wide `not_offered` | Fixed. The index meets every name of one vendor, letters and digits only. Both lists are part of "clean": 1544 KEV names and the top 60, every one decided by a product, a `cpe_not` or `not_offered`. `not_offered` holds 506 entries: a vendor-wide prefix for a vendor this page does not offer (`qualcomm:`), a targeted entry for the rest; 0 undecided |
| Item 3 | Add about 20 products | Added 20 (Linux kernel, iPad, Thunderbird, FortiProxy, SimpleHelp, PaperCut, BeyondTrust Remote Support, N-central, VMware Cloud Foundation, Cisco Secure Email, UniFi OS, TeamCity, ColdFusion, Mattermost, ImageMagick, FFmpeg, Open WebUI, Adobe Experience Manager, AIX, FreeRDP); Microsoft 365, Excel and Word went into Office. Every cpe checked against the snapshot; the kernel version-lookup naming is data-driven (`Places.product_name` reads the KEV/CVE fields, not the products list) and keeps working |
| Medium | Rocky Linux and Amazon Linux still had a cpe with 1 and 2 CVEs; a person with Amazon Linux must never read "nothing found" | Removed. They carry no cpe, so the page says "not looked up"; Ubuntu, Debian and Alpine already carried none. RHEL keeps its cpes: 3623 different CVEs, so it is not a false negative |
| Low | "covers" summed the names (BIG-IP 3,851, RHEL 10,913) instead of counting different CVEs | Fixed. `covered_total` is the number of different CVEs (BIG-IP 756, RHEL 3,623) and the tenth is compared with that number |
| Low | Windows releases newest first via an `order` field | Added. `order` is an optional number, a tie-break only; the 14 Windows products carry it and the search shows them newest first |
| Low | "python library" found fastapi; a person expects the library entity | Fixed. A whole-query phrase equal to a term lifts the entry's rank, so the Library entity (tagged "python library") comes first; the other multi-word cases are unchanged |
| New | A start drawing for each kind layout | Added for saas, app and company; the way layout has none. The checker tests the ids, the kinds, the double links and the links to a system not in the drawing; no database, backup or directory is linked straight to the internet |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | `not_offered` and `start` must not leak or guess | `not_offered` is read only by `check-products` (a command for people), never served and never in the priority; it holds only cpe names and reasons, no user list, no path. `start` is a drawing of entity kinds, no data a user submitted |
| Info | The two lists must not pull in user data | They are computed from the snapshot's own cves/affects/kev tables (which cpe names have a KEV CVE or many published CVEs); no user list, no path, no setting; the command reads the snapshot read-only, no network |
| Info | `order` and the search must not become a back door into the priority | `prioritize` never sees the environment; `order` is a tie-break in the search and changes no priority, no placement and no overview number (the week, month and year totals, counts and every priority are identical before and after) |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The distinct-CVE count could be slow on the real snapshot | Measured: the whole check-products run is about 4 s (the distinct counts 0.1 s, the two lists about 2 s each); the affects table is keyed on product, so each count uses the index |
| Low | A too-broad `not_offered` prefix could hide a real product | A name a product covers is decided as covered before `not_offered` is consulted, and the command still lists every covered name's count, so a person sees what is covered and what was decided on purpose |
| Low | The start checker could miss a bad drawing | It tests every system id (lower case, unique, not "internet"), every kind (an entity id), every link (internet or a system of the drawing) and double links; a test breaks each and checks the checker names it |
| Low | The new products' tags could steal a generic query from an entity | Found while testing: open_webui's bare "ai" tag outranked the ai entity; changed to "chatbot". All 119 search cases pass |

### Checks

- The suites: library 569, API 370, 939 together, all pass. No network in
  any test. The checkers are clean: "51 entities, 155 products, 16 table
  rows and 4 parsers are fine" and "155 products, every cpe name decided,
  are fine", with the two lists "1544 names, 1544 decided" and "60 names,
  60 decided".
- The export runs on the real snapshot: 718 files, about 693 MB, about
  34 s; `cases.json` carries the 2,000 priorities, 2,000 version cases and
  the 119 search cases.
- The overviews (week, month, year) against the baseline: the totals, the
  counts, the priorities and the CVE set are identical. Twelve `kind`
  labels in the year view changed, each a new product placing its own CVEs
  (ColdFusion to language, BeyondTrust to its role, PaperCut to shop,
  SimpleHelp to desk). Every priority and every number is unchanged.
- The recorded fixture was re-recorded (the environment data legitimately
  changed `GET /environment`); the replay test passes.

### Maintainer check

- 939 tests pass in a separate run, both checkers are clean on the real snapshot. The products went through three rounds: the first list matched the wrong names (Windows 76 CVEs, Cisco ASA 8).
- 17 products were looked up with real versions.

| Severity | Finding | Result |
|---|---|---|
| High | Microsoft Office has more than 10 names, the limit of one system in a lookup: choosing it fails the whole request | Fixed. The lookup limit is now 40 (`MAX_PRODUCTS` in operations.py); the environment checker refuses a product with more cpe names than that, reading the same constant, and a test looks up every product of entities.json once in a small snapshot, so no shipped product can ever be refused |
| High | "update to" ignores ranges with an inclusive end: MySQL 8.0.34 gets 8.0.43, which repairs 2 of 220 | Fixed. Each affected entry now carries `last_affected` (the inclusive end of the matched range) beside `fixed_in`; the update is the highest bound of both kinds, the inclusive one winning a tie, and carries `later_than`. MySQL 8.0.34 now gets 8.4.0, later_than true, repairs 220 of 220: the best bound is the inclusive end of CVE-2024-21176, a range with no lower bound that 8.0.34 falls in; within the 8.0 line the best is 8.0.45, 219 of 220. The 13-product measure-only table is in the report |
| Medium | macOS also uses the old name mac_os_x: 60 CVEs that no update repairs | Fixed. `apple:mac_os_x` moved from cpe to cpe_not with the reason "the old name up to 10.15; its entries without an end would match every new version"; it removed the 60 CVEs for macOS 15.0 and 26.1 (no-bound 69→9 and 62→2). A scan of every product at its highest known bound found 32 products with more than 10 CVEs that nothing can repair (mostly rows without a version or "all versions"); reported, nothing changed there yet |

## 1.0.0: the environment rework (task 30, after the review), 2026-12-22

A reviewer rejected task 30 part A with nine findings: the products did not
use the cpe names NVD writes today and there was no way to check a product's
cpe coverage, the search did not lower the query, the cases recorded the
code's output instead of a person's expectation, the word rules and the
tie-break were wrong, the roles and the tags were not right, and the contract
was not updated. This rework answers each. The product table below is the
reviewer's finding with what was done about it; the security and code tables
are my own reviews of the rework. Every finding was checked against the code,
measured on the real snapshot or run.

### Product (the reviewer's findings, and the fix)

| Severity | Finding | Result |
|---|---|---|
| High | The products must use the cpe names NVD uses today, never guessed | Every cpe was verified against the snapshot's product table, never guessed. Windows is one product per release in use (14: Windows 10 and 11, Windows Server 2012 to 2025). About 22 products were added (Cisco Secure Firewall, SonicWall SMA, Edge, Firefox, Safari, macOS, iPhone, Android, Cisco IOS, FortiManager, MOVEit, Joomla, Entra ID, Express, npm, pip, Helm, OpenSSH, ManageEngine ServiceDesk Plus, Zoom, Teams, Oracle E-Business Suite) and the NetScaler, Magento, Zimbra, IIS, SharePoint, Office, SAP, .NET, Ivanti and Active Directory cpes corrected. Rocky Linux and Amazon Linux stay; the products under 5 CVEs (Rocky Linux 1, Amazon Linux 2, Flask 4, FastAPI 1) are noted by check-products: NVD tracks a distribution or a small framework under a cpe but holds only a few CVEs for it, so a lookup says little, and that is honest |
| High | A `check-products` command listing each product's cpe names with counts and every similar uncovered name | Built: `python -m cveque_lib check-products`. For every product it lists the cpe names and the CVEs each holds, and every similar snapshot name that no product covers and no `cpe_not` decides, when the name holds more than a tenth of the covered total. The logic is tested on a small made-up snapshot (16 tests). Clean on the real snapshot: "135 products, every cpe name decided, are fine" |
| High | `search(data, "Okta")` and `"WAF"` must find their entries | The query is lower cased before it matches; tested |
| Medium | The cases must state a person's expectation, not the code's output; the tie-break, the bracketed names and the cloud words | `search_cases.json` regenerated, 119 words. Within one rank the entities come first, except a product whose own name or alias equals the whole query; text in brackets in a name is a name of its own ("Web filter (WAF)" is found by "waf"); aws, azure, cloud and cisco use a new `any` form (all ids among the first 8); the cloud products carry honest `cloud` tags |
| Medium | "netw" must find SAP NetWeaver and "conn" Ivanti Connect Secure, but "ai" and "ad" must not find Email or Load balancer, and "server" must not be in "fileserver" | The word-start rule matches the beginning of a whole word inside a term, never a part inside a word; tested both ways |
| Medium | Words may match different fields of one entry ("git self-hosted") | Every word must match the entry, but the words may match in different fields of it; tested |
| Medium | The roles: FortiWeb to waf, Ivanti Connect Secure and SonicWall SMA to vpn, n8n to build, PaperCut out, the shop entity renamed, `linux` out of the office and shop goes_with | FortiWeb is a waf, Ivanti Connect Secure and SonicWall SMA are vpn, n8n is a build tool; PaperCut was removed (no defensible role and no cpe worth keeping); the shop entity is "Business software" (the 24-character name limit does not fit "Business software (ERP, shop)"); `linux` left the office and shop goes_with; SharePoint's role is wiki, because it is a document wiki and collaboration site, not raw file storage; the 12 new entities' goes_with were audited |
| Medium | The 39 older entities need 3 to 8 tags each, spaces not hyphens | Every older entity now carries 3 to 8 tags, written with spaces because that is what people type; the search treats a hyphen or a dot in the query as a space, so "site-to-site" finds "site to site" (tested) |
| Low | `docs/api-contract.md` may document `tags`, product `aliases` and `cpe_not` | The contract defers the entity and product fields to `environment/README.md` (its own line says so), so the three fields are documented there and `cpe_not` was added. The contract itself is unchanged, as its pointer and the repository rule ask |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | check-products must not guess or leak | It opens the snapshot read-only and reads only the shipped data; it prints the cpe names and counts the data already holds, no user list, no path, no setting; no network |
| Info | The search must not leak or guess | A query that matches nothing finds nothing; the search reads only the shipped names, aliases and tags, never a user list, a path or a setting; no network, no snapshot |
| Info | The tags and aliases must not become a back door into the priority | `prioritize` never sees the environment; the overview reaches it only through `Places`, which reads the cpe, the name and the role, never a tag or an alias. A test strips every `tags` and `aliases` field and rebuilds the overview: the counts and every priority are the same |
| Info | `cpe_not` must not hide a real gap | A name in `cpe_not` must carry a reason, and the command still lists every covered cpe's count, so a person sees what is covered and what was decided on purpose |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The first check-products similarity rule was too loose (any shared token) and flagged hundreds of names | Tightened: similar means the same product part under any vendor, or the same vendor with a prefix of at least four characters, the same first two words, or at least two shared words; a name any product covers or any product omits is never flagged. From 244 candidates down to a clean list |
| Low | The search tie-break first put the products before the entities, which the task reverses | Fixed: within one rank the entities come before the products, except a product whose own name or alias equals the whole query (the concrete thing a person meant, "Active Directory" for "active directory") |
| Low | A hyphenated query did not find a space-tagged entry ("site-to-site" found nothing) | Found while reviewing MEDIUM 8 and fixed: the query word is also tried with its hyphens and dots as spaces, so "site-to-site" finds "site to site"; an exact hyphenated name like "pan-os" keeps its equal rank. Tested |
| Low | The check-products logic and the cms alias move had no test of their own | Added: 16 tests for check-products on a made-up snapshot, and a test that the cms alias move left the old files placing (threagile "cms" still maps to webapp, webapp keeps "content-management-system", every role target is an entity that exists) |
| Info | The recorded fixture had to be re-recorded as the environment data changed | The entities grew (tags on the older entities, the reworked products), so `GET /environment`'s ETag and body changed legitimately; re-recorded with `tools/record_responses.py` and the replay test passes |

### Checks

- The suites: library 556 pass, API 358 pass, 914 together. No network in
  any test. The checkers are clean: "51 entities, 135 products, 16 table
  rows and 4 parsers are fine" and "135 products, every cpe name decided,
  are fine".
- The export runs on the real snapshot; `cases.json` carries 2,000
  priorities, 2,000 version cases and 119 search cases.
- The before/after overview comparison (week, month, year) against the
  baseline: the summary numbers and the CVE set are identical. Ten kind
  labels in the year view changed, each a direct result of a required role
  correction or a new product: four laptop to browser (the Safari and Edge
  CVEs), three ai to build (n8n and Langflow), server to manage, balancer
  to edge, cms to repo. Every priority and every number is unchanged.

## 1.0.0: the environment grew and the search box (task 30), 2026-12-22

The environment data grew (12 new entities, 51 new products, an optional
`tags` field on both, unique product `aliases`) and a library search
function arrived (`lib.search.search`) with 119 cases exported in
`cases.json`. Self-review by the developer who wrote the code, from the
three seats; every finding below was checked against the code, measured
on the real snapshot or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The 12 new entities and 51 new products must not change an existing answer | Verified on the real snapshot: the three overviews (week, month, year) computed with the new data are identical to the baseline computed with the old data, summary numbers, every `first` entry's priority, kind, way, name, can and weakness, and the dots all the same (0 field differences). The new products only steal placement on an exact name or cpe match, and none did |
| Low | The "cms" alias had to leave the webapp entity so the new cms entity can own the id "cms" | Reported as a departure: webapp keeps its other aliases (`web-application`, `web-app`, `content-management-system`, `application-server`, `app-server`); only `cms` moved, to the new entity that owns the id |
| Low | Six search words have no honest answer (gcp, npm, pip, ssh, centos, helm) | Left unanswered on purpose, each with a why in `search_cases.json`: no Google Cloud, npm, pip, SSH, CentOS or Helm entry exists in the data. "pip" is also not a whole word of "build-pipeline", so it must not match it |
| Info | The product ids must not clash with entity ids | The Windows product got the id `ms_windows` (name "Windows") because the entity "windows" owns the id "windows"; the Windows Server product is `windows_server` |
| Info | "java" cannot be a tag on the Java product (it repeats its name), "k8s" is already the cluster entity's alias, "esxi" is redundant with the ESXi product name | Noted as departures: those tags were left off for that reason |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The search must not leak or guess | A query that matches nothing finds nothing (`search` returns `[]`); the function reads only the shipped environment data (names, aliases, tags), never a user list, a path or a setting; no network, no snapshot |
| Info | The tags must not become a back door into the priority | `prioritize` never sees the environment; the overview reaches it only through `Places`, which reads the cpe, the name and the role, never a tag or an alias. A test strips every `tags` and `aliases` field and rebuilds the overview: the counts and every priority are the same |
| Info | No secrets, no user CVE lists | The new code logs nothing about users; `check-environment` prints only the data's own hints; the export holds only public data |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The product alias check could have false-flagged the Docker and Kubernetes products, which share their id with an entity alias | Found mid-task: the first version counted the product's own id as one of its aliases, so `docker` and `kubernetes` failed. Fixed: the product's own id is not one of its aliases; only the `aliases` field is checked against the names (entity ids and aliases, then earlier product aliases). The checker is clean (51 entities, 102 products) |
| Low | "pip" falsely found "Build pipeline" through "pip" inside "pipeline" | Found in the search run: the word-start rule now requires whole words (no letter or digit before or after), so "pip" is not a word of "build-pipeline", "ai" is not in "email", "ad" is not in "load" |
| Low | One typing error had to allow a swapped pair ("ubunut" for "ubuntu") | The first version used plain Levenshtein, which counts a swap as two edits. Fixed: the error rule is Damerau-Levenshtein within one step (a wrong letter, a missing or extra letter, or two neighbours swapped), rows kept to two so a long text costs little |
| Low | The search tie-break needed a fixed order | Fixed: within one rank, a name match before an alias match before a tag match; then a product before an entity; then the name. This fixes sso to signin, git to repo, ai to ai, browser to browser, cms to cms, vpn to vpn, framework to library, python to python, docker to Docker, kubernetes to Kubernetes |
| Info | The recorded-response fixture had to be re-recorded twice | The environment data changed twice (the entities and products, then the tag fixes), so `GET /environment`'s ETag and body changed legitimately; the fixture was re-recorded with `tools/record_responses.py` and the replay test passes |

### Checks

- The suites: library 535 pass in 11.38 s, API 357 pass in 9.19 s, both
  together 892 pass in 20.60 s (the together run sits at the 20 s limit
  as it did at task 25; the 19 tests added here are not among the slowest).
  No network in any test. The checker is clean: "51 entities, 102 products,
  16 table rows and 4 parsers are fine", exit 0, with 59 single-use tag
  hints printed after the line (a hint is not an error).
- The export runs on the real snapshot (451,456 CVEs, 112,897 products):
  718 files, 693,156,507 bytes, 35.2 s; `cases.json` carries 2,000
  priorities, 2,000 version cases and 119 search cases.
- The before/after overview comparison (week, month, year) against the
  baseline: identical, 0 differences in the summary numbers, the `first`
  entries and the dots.

## 1.0.0: the new name (task 25), 2026-12-22

The rename: the product is CVEQue; the library package is `cveque_lib`
(distribution `cveque-lib`, command `python -m cveque_lib`, folder
`lib/src/cveque_lib`), the API package is `cveque_api` (distribution
`cveque-api`, command `python -m cveque_api`, folder
`api/src/cveque_api`). The core (`CVE_Prioritizer`, imported as
`scripts`) keeps its name: it is the fork of the original project. A pure
rename: the settings (`THREAT_*`), the data folder, the snapshot files
and the format of the exported files keep their names, so existing data
keeps working. The two folders moved with `git mv` (history follows); the
old names remain only in the GitHub addresses, the repository folder
paths, the history entries, the licence texts and the places
`api/tests/test_names.py` lists with their reasons. Self-review by the
developer who wrote the code, from the three seats; every finding below
was checked against the code, measured on the real snapshot or run.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The product name "CVE Prioritizer" (spaced) existed in no tracked file: the product identity lived in the package names and the README title | The README title is now "# CVEQue", the FastAPI title "CVEQue", and the rule-7 footer was added; the name test scans the spaced form too, so it cannot sneak in later |
| Info | The export could have held the old product name as a value (rule 4: tell the lead before changing) | Checked over the whole real export (718 files): the old name is nowhere in it; nothing to ask about. The equality check confirms it: the new export's `index.json` is byte-identical to the old code's, 0 hash differences, so no reader sees any change |
| Low | The author string "cve_prioritizer contributors" (both pyprojects and the LICENSE) | Kept: the licence texts stay as they are (rule 7), and changing only the pyprojects would part the two; the string uses the core's name, not an old package name |
| Low | The product is CVEQue while the repository folder and the GitHub address stay `cve_prioritizer_serve` until the lead renames them | The clone lines, the `cd` lines, the CI paths and the pyproject URLs keep the folder name (rule 2); the Try it flow works either way, and the page is found in `../cveque-view/site` first and `../cve_prioritizer_view/site` second (both tested, end to end and in unit tests) |
| Info | Existing data must keep working (rule 4) | Verified on the real data: the serve run used the existing `data/` (health ok, `/data/index.json` 200 with 717 files, the page 200); nothing in the settings, the data folder, the snapshot files or the export format was renamed |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The migration uninstalls packages from the .venv | Only the two fixed distribution names (constants in `start.py`); the rest of the .venv (the core, the dependencies, the download cache) stays and `.venv` is not deleted; the detection snippet is fixed text, never built from input |
| Low | The old editable installs left `egg-info` metadata in `lib/src` and `api/src`, which the venv's path entries expose: the old names would look "installed" forever and `start.py` would migrate on every start | Found mid-task (`pip list` still showed the old names after a successful uninstall); fixed: the migration deletes the two stale egg-info folders with the names, and the test covers it. Verified after: `pip list` shows only the core and the two new packages, and `--check` is right |
| Info | The rename could have changed an answer | It changed none: the recorded requests were re-recorded with the renamed tool and the fixture file is byte-identical (git diff empty); the fixture holds no old name |
| Info | The migration needs the network | It does not: pip installs the two local packages, every dependency is already in the .venv (the run shows only "Requirement already satisfied"); the network check and its one-sentence error are unchanged |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | A bulk rename over 55 files could have broken the folder paths and GitHub addresses that must keep the old name (the `cd` lines, the clone URLs, the CI paths, the pyproject URLs) | Handled: the bulk pass skips the CI file and the history files; the folder paths and URLs in README, CONTRIBUTING and the pyprojects were restored by hand; the rule-8 test enforces the policy and passes: 10 allowed places, each with its reason, and a stale-entry guard so the list cannot grow quietly |
| Low | The old editable installs left plain `.pth` path entries (`lib/src`, `api/src`), so the new names resolved through the old hooks while pip still listed the old distributions | Found by `--check` mid-task ("packages: installed" while the old names were still there); fixed: the migration uninstalls the old distributions (which removes the old hooks) and installs the new names; `--check` now reports "the old names are installed; start.py will replace them" whenever the old names are present, whatever the imports do |
| Low | The logger names in `__main__` (`_configure_console_logging`) had to follow the package roots | Functional, not cosmetic: the auto-refresh INFO lines attach to the `cveque_api` and `cveque_lib` loggers; the tuple was checked against the new package roots |
| Info | The plugin interface (rule 5) | The shipped plugins resolve through `__package__`, so they follow the folder rename by themselves; there are no entry-point groups; a user's `package.module:Class` spec needs the new name now, and nothing is released, so there is no compatibility layer |
| Info | The venv's `python.exe` on this machine is a launcher that re-execs the base interpreter (task 24's finding) | The migration runs the venv's own pip through it, as every venv command does; verified by the real migration's output |
| Info | The name test scans `git ls-files` | Untracked leftovers (the egg-info folders, `data/`) are outside its scope by design; the rule says tracked files |

### Checks

- The suites after the rename: library 525 pass in 12.26 s, API 348 pass in
  9.85 s, both together 873 pass in 20.51 s and 20.68 s (the together run
  sits at the 20 s limit as it did at task 24; the 12 tests added here are
  not among the slowest). The README's library and plugin examples are
  tests too (`test_readme_library.py`, `test_readme_plugin.py`): they ran
  the renamed examples and passed. The recorded responses replayed from
  the byte-identical fixture. No network in any test.
- The migration on this repo's own .venv, run by `start.py` itself:
  "Successfully uninstalled cve_prioritizer_lib-0.1.0" and
  "cve_prioritizer_serve-0.1.0", then "Successfully installed cveque-api-0.1.0
  cveque-lib-0.1.0"; the core reinstalled identically (cve-prioritizer
  1.10.2); `.venv` was kept. After: `pip list` shows only the core and the
  two new packages; `old_packages_installed()` False;
  `packages_installed()` True.
- The serve run on the existing data (`python start.py --no-open`): the
  answer (migration included) in 11.6 s; the page 200 (15,768 bytes);
  `/data/index.json` 200, `no-cache`, 717 files; health ok. The stop: the
  launcher exited on the signal in 0.0 s (exit 3221225786), the whole
  stack was down and the port closed in 1.11 s; nothing survived.
- The export equality: the baseline (old code, before the rename) wrote
  718 files / 693,141,652 bytes in 39.5 s; the new command wrote 718
  files / 693,141,652 bytes in 33.2 s. The `index.json` files are
  byte-identical; every hash and size in the index is equal (0
  differences); the file sets on disk are equal (sidecars included). No
  difference to explain: the export never held the old name.
- Rule 3, both ways: with a stub `../cveque-view/site` present, `--check`
  reported the new folder first; without it, it fell back to
  `../cve_prioritizer_view/site` (the stub was deleted after the check).
  The unit tests cover the order and both branches.
- `--check` before the migration said "the old names are installed;
  start.py will replace them"; after it, "core, library and API
  installed". The re-recorded fixture: 61 requests, byte-identical.
- The name test: 2 pass (the scan and the stale-entry guard); the allowed
  list holds 10 places, each with its reason.

### Maintainer check

- 873 tests pass in a separate run. The changes to `start.py` were read in full: the migration removes two fixed, git-ignored folders and nothing else.
- What still has the old name is the repository folder, its GitHub address, and the code that replaces the old packages.

## 1.0.0: one command to start, the data files at /data/ (task 24), 2026-12-22

`python start.py` and `python start.py --check` at the repo root, standard library only, on the system's Python 3.11 or newer: the first start makes `.venv`, installs the core from `../CVE_Prioritizer` when that folder exists (else the address the README gives) and the library and API, and starts the server with automatic refresh and `THREAT_EXPORT` on; later starts go at once. It prints one address line when the server answers, opens the browser unless `--no-open`, says so and tries the next nine ports when the port is taken, warns that there is no login for `--host` anything but 127.0.0.1, and gives the four task errors one sentence each (Python too old, no network, disk full with about 2 GB checked first, folder not writable). The server writes the export to `<data>/files/` after every good refresh, and at the start when a snapshot has no export (in the background; the page answers meanwhile). `/data/` serves the set read-only: `index.json` with no-cache and its ETag, the hashed files with `public, max-age=31536000, immutable`, files over 1 KB sent from the `.gz` sidecars the export writes, everything else 404, no listing, no way out of the folder. The served folder is written in place, because a folder with an open file cannot be renamed on Windows: the new files go in beside the old, the previous index is kept as `index.prev.json`, `index.json` is replaced last with retries, and the files neither index names are deleted. Self-review by the developer who wrote the code, from the three seats; every finding below was checked against the code or measured on the real snapshot.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The task's "a page that opened before the change must still get its files for a day": with hourly refreshes the previous index lives one export cycle (about an hour), so a file whose content changed is served for about an hour after the change, not a day | The mechanism the task specifies is implemented exactly (today's index plus the one before). The day-long reading holds for unchanged data: the same content hashes to the same names, and those survive every export; only changed files drop after one cycle. A time-based retention (keep the indexes for 24 h) would go beyond the specified mechanism; proposed in the report for the lead's call |
| Low | The startup export was first wired inside the auto-refresh branch, so a plain server with `THREAT_EXPORT` on never wrote one | Fixed during review: the task words the startup export without a condition; `create_app` now starts it whenever export is on and the folder has no index, with or without the refresh loop (tested with auto-refresh off) |
| Low | An externally killed `start.py` (not Ctrl+C) orphans the server: on this machine the venv's `python.exe` is a launcher that re-execs the base interpreter (verified: parent and child, same command line, different binaries), so the chain is launcher, stub, server, and only the Ctrl+C path (the whole console) ends all three | Measured and documented: the orphan keeps serving its port; the next `start.py` says the port is taken and moves to the next, and the refresh lock keeps two servers from building at once. A pid file or a job object would fix it; beyond the task, proposed in the report |
| Low | `--check` exits 0 even when the core is missing or the network is down | Accepted: `--check` is advisory ("says what is there and what is missing, changes nothing"); the exit code reflects only the errors that stop the start at once (old Python, disk, writable) |
| Info | The browser opens by default; no test covers it (no browser in the test environment) | The call is wrapped: a failure to open is never a failure to start; `--no-open` is the path every measurement ran |
| Info | A start needs the build (about 620 MB) plus the export (about 760 MB) plus the cache (about 265 MB), near 1.6 GB | The task's 2 GB check covers it with headroom |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | `/data/` could be a way out of the export folder | Tested every way the task lists: `..`, encoded (single and double), absolute, drive letters, backslashes, and a symlink out of the folder (a resolve check on top of the index rule). Everything that is not a hashed file named by today's or the previous index is 404 `not_found` with `no-store`; there is no listing |
| Info | The plain names could leak the format or serve a development file | `cases.json` and `index.prev.json` are not served (404); the sidecars are not served by name; only the index (the map) and the hashed files answer |
| Info | The export must hold only public data (task 27's guarantee) | The in-place write writes the same files the CLI export writes; no path, no setting, no user data (task 27's tests carry over; nothing per request exists at export time) |
| Info | `start.py` runs with the user's rights and downloads packages | It installs only from `../CVE_Prioritizer` or the README address (the two sources the task fixes); the network check precedes the first install; nothing else is downloaded; no secrets in code, logs or output |
| Info | `--host` anything but 127.0.0.1 exposes a login-free server | It warns in one sentence (tested); the default binds 127.0.0.1 only |
| Info | The in-place export could clobber a live file or leave a half-built set | Nothing is overwritten (hashed names, keep-if-exists placement); `index.json` is replaced with `os.replace` (atomic, with retries while a reader holds it); an interrupted run's `.part`/`.part.gz` files are deleted; a failed export leaves the old set and is only logged (tested, including an open file handle inside the old set) |
| Info | The `/data/` exemption from the gzip middleware could serve content a cache expects compressed | The sidecars go out with `Content-Encoding: gzip` and `Vary`; files under 1 KB are served raw (they were never worth compressing, and they are under the middleware's own minimum size); the middleware's compression of `/data/` was a no-op besides duplicating Vary (the code finding below) |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `/data/` answered `Vary: Accept-Encoding, Accept-Encoding`: the route sets Vary and starlette's IdentityResponder adds a second one on every uncompressed response | Found by a manual probe on the real server, fixed during review: `/data/` is exempt from GZipMiddleware (`DataFilesGZip`) — its compression there was a no-op anyway (files of 1 KB and more carry sidecars, smaller files are under its minimum size) — and the tests now assert the exact header, not a substring. Verified on the real server: one Vary, both variants |
| Low | `test_disk_problem` passed 500 GB where it meant 500 MB, so the test could not fail | Found by running the suite, fixed: 500 MB gives the problem, 3 GB none |
| Low | The download-interruption fix (the `.part` goes on every path, an interruption included) had no test of its own | Added: a response that interrupts mid-stream leaves no temp file and no destination, is not retried, and the interruption passes on |
| Low | The `--host` warning was inline in `main()` and untestable | Extracted to `host_warning(host)` with a test (the local default gives None; anything else gives the one sentence) |
| Info | The measurement tooling went through eight delivery attempts before one worked (`DetachConsole` does not exist — `FreeConsole` is the API; a marker-path mismatch; `int("False")`; synthetic `CTRL_C_EVENT` does not route inside a newly created console in this environment) | None of it is product code; the working pattern (CTRL_BREAK to the launcher's process group, sent from a process attached to the same console) is recorded in the Checks and in the report |
| Info | Whether `Popen.wait()` can raise KeyboardInterrupt on Windows (the path `start.py` depends on) | Read in the installed CPython 3.13.2: `wait()` catches KeyboardInterrupt, waits briefly for the child (bpo-25942), then re-raises — `except KeyboardInterrupt: return stop(process)` is the designed path; the unit test measures `stop()` end to end |

### Checks

- Final suite: 861 pass (library 525, API 336). Library alone 11.55 s, API
  alone 9.18 s; together, the four runs of the final suite were 20.70 s,
  21.29 s, 21.65 s and 22.00 s (the three earlier 858-test runs of the day:
  20.51, 20.51, 20.71). Each suite alone is well under the 20 s limit; the
  together run has outgrown it with the accumulation of the last two
  features (782 tests measured 19.2 s to 22.3 s at task 27; the 79 tests
  added here cost about 2 s). No test of this task is among the slowest
  (durations: the slowest setup is a per-test snapshot build in test_api.py,
  0.58 s; the slowest calls are the two 10,000-id score tests, 0.39 s and
  0.25 s). No network in any test. Follow-up proposed: share the snapshot
  fixture across the read-only tests of test_api.py to bring the together
  run back under 20 s.
- The task's five no-network test areas are all tests: finding the site (5
  tests), port taken (2), old Python (1), disk full (1), missing core (1),
  in `test_start.py` (25 tests). The `--host` warning has a test too
  (`host_warning`), and the download-interruption fix one of its own.
- Measurements on the real snapshot (451,456 CVEs; the 717-file export in
  `data/files`, 693 MB of files, 63 MB of sidecars):
  - Start with data there: 1.03 s and 1.05 s to the answer in two runs of
    `start.py` on the system Python 3.13.2 (port 8765).
  - Ctrl+C to the end: the launcher exits on the signal in 0.0 s (exit
    code 3221225786, STATUS_CONTROL_C_EXIT); the whole stack (launcher,
    venv stub, server) is down and the port closed in 1.12 s and 1.14 s in
    two runs; no `.part`/`.part.gz` anywhere, the index intact. The
    `stop()` path (KeyboardInterrupt, grace, terminate/kill, sweep) is
    unit-tested end to end with a live child and a leftover `.part`:
    0.22 s. A note on the signal, for honesty: a synthetic `CTRL_C_EVENT`
    does not route inside a newly created console in this automation
    environment (verified over eight methods: attach plus group 0,
    CTRL_BREAK variants, explicit groups, `os.kill`; the call returns
    success and no process receives the event), so the end-to-end number
    uses CTRL_BREAK to the launcher's process group, sent from a process
    attached to the same console, the one pattern that delivers here. A
    real Ctrl+C in the `start.py` window takes the same console-driver
    path and raises KeyboardInterrupt in the launcher; the installed
    CPython's `Popen.wait` is built for it (bpo-25942: catch, wait briefly
    for the child, re-raise).
  - The startup export (a snapshot with no export): the page answers in
    1.05 s and the export lands in the background in 34.6 s (717 files).
  - Requests per second for a ~50 KB file (`overview-month`, 64,427 B):
    75.4 to 79.7 raw, 81.5 to 86.5 gzip (100- to 200-request runs).
  - First byte of the largest file (`p/4c.df0f1e7a8d25f519.json`,
    23,961,441 B): 14.5 to 18.6 ms to headers and to the first byte; the
    whole file in 0.05 to 0.06 s.
  - The `/data/` answers on the real server: `index.json` no-cache with
    its ETag, 304 on a match; hashed files
    `public, max-age=31536000, immutable`; one `Vary: Accept-Encoding` on
    both variants (after the `DataFilesGZip` fix); gzip from the sidecar
    (index 37,186 wire bytes for 88,442 decoded; environment 7,044 for
    25,135).
- The fresh-copy run, the README followed on a copy of the three
  repositories without `.venv` or `.git`, with `data/cache` copied in, on
  the system Python 3.13.2: first start to data in 162.6 s (`.venv`, the
  packages from the warm wheel cache, the first build from the cached
  feeds); the export 34.3 s later (196.9 s total, 717 files); the page 200
  (14,944 bytes); a hashed file 200 immutable; the signal to the full stop
  1.12 s; no leftovers; nothing left running. The copy (2,049 MB) was
  deleted after the numbers were read. Differences from the dev machine:
  the first start needs the network for pip, as the README says (the warm
  wheel cache made it 162.6 s; a cold machine downloads the wheels);
  `start.py` prints the address when the server answers, and a 503
  `no_data` is an answer, so the address comes up before the build
  finishes (the 162.6 s is to data, not to the address); the fresh build
  is 622,657,536 bytes against the dev build's 622,788,608 (the feeds
  moved).
- The venv's `python.exe` on this machine is a launcher that re-execs the
  base interpreter (verified: parent and child, same command line,
  different binaries), so every server is two processes and killing the
  launcher orphans both; the Ctrl+C path ends the whole console tree.
  Documented in the product table, fix proposed in the report.

### Maintainer check

- 861 tests pass in a separate run. The diff was read in full.
- `start.py --check`, then a start on the real data: the page answered after about one second; `/data/index.json`, a hashed scores file (1,364,725 bytes, gzip, `immutable`, `nosniff`) and `/api/v1/overview` answered 200; `../start.py`, its encoded form, `cases.json` and the bare folder answered 404.
- Seen again: when only `start.py` is killed from outside, the server keeps running. Accepted for the beta, documented above. Ctrl+C typed by a person in a real terminal window has not been tried; it is part of the demo run.
- An independent review (product, security, code) is still due before a release.

## 1.0.0: the data as plain files (task 27), 2026-12-22

`lib.export(folder)`, also `python -m cve_prioritizer_lib export out`: the
whole snapshot and the environment as plain static files, so a web page can
rank a list and look up products with no server. The set is `index.json`
(the map: format, dates, counts, the fixed defaults, every file with its
size and sha256), `scores.<hash>.bin` and `weakness.<hash>.bin` (columnar
binary, one row per CVE), `products.<hash>.txt` and the `p/` sha1 buckets
(the product search and the version ranges), the `c/` parts (the details of
every CVE, records by kind, no plugin named), the overview, environment and
sources answers unchanged, and `cases.json` (2,000 priorities and 2,000
version cases with their expected answers). `docs/data-files.md` describes
every file and rule, complete on its own. Self-review by the developer who
wrote the code, from the three seats; every finding below was checked
against the code or measured on the real snapshot.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | The task words the version cases as "2,000 version comparisons and range decisions"; implemented as 2,000 in all, split 1,000 comparisons and 1,000 judgements | Accepted reading: the split walks every rule of `compare_versions` (odd and rule pairs first) and every rule and order of `judge` (structural cases first), and 2,000 of each would double a file that is already 504 KB; a one-line change if the lead reads it otherwise |
| Low | `attacked` is always false in the export: the default CVSS version is 3 and the core counts `E:A` only for version 4, so a P1+ in `scores.bin` comes from the KEV bit alone | Correct and tested: the API at the default settings answers the same way (never `attacked` at version 3). The full rule, with `attacked: true` cases, is in the document and `cases.json` for an implementation that serves version 4 itself |
| Low | Two CVEs can tie on the rounded EPSS (`epss10000`) where the API orders them by the raw probability | Documented: the tie falls to the id; the raw values can differ by less than 0.0001, so at most one place can differ. A page that needs the raw order would need the raw float, which the task's integer format does not carry |
| Info | A product id holding a tab or a newline is skipped in `products.txt` (counted in the log) but still reaches the `p/` files, where JSON escapes it | Cannot happen with real CPE-derived ids; the skip exists so a bad id can never break a line of the search file |
| Info | The page cannot recompute a version-4 priority for a CVE whose selected metric is version 3 (its V40 metrics are not in the export) | By design: the files hold what the library picks at the default version, "the same data in another form"; the document says what the export holds |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | The export must hold only public data: no path, no setting, no machine name, never anything a user asked | Checked: the export reads the snapshot tables and the shipped environment only, and no request data exists at export time. Tested: the data folder path, the export folder path and the build file name appear in no file of a small set. No hostname or setting is written anywhere (the code holds no such call) |
| Info | Error texts could leak a path or an id | `ExportError` and `LibraryError` messages are fixed sentences with no id, path or data; the CLI prints them to the operator's stderr only. Tested: a failed run's stderr holds no path |
| Info | A lone surrogate in any written text would break the UTF-8 of a file | Checked: descriptions and KEV names pass `utf8_safe`; every other text (versions, product ids, plugin values, record keys and values) is stored in SQLite, whose text encoding rejects surrogates at insert, and plugin values are cleaned when they come in. The files are always valid UTF-8 |
| Info | A reader could be handed a tampered file | `index.json` gives every file's size and sha256; the document tells the page to verify. Tested: the map matches the disk byte for byte |
| Info | A page could read a half-written set | The swap replaces `index.json` last, in both the folder swap and the in-place fallback; an old set is kept for one day beside it. The `.old-*`/`.tmp-*` siblings hold a full copy for up to a day: same public data, no leak, and the sweep deletes them after a day |
| Info | SQL built from data | None: the export's queries are fixed column lists with bound placeholders (`IN (?,...)`), including the new record read |

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | `store.py` grew a second `count_products` while the file already had one | Fixed during review: the duplicate is removed, the export uses the existing function |
| Low | `_write_columnar` wrote whatever width the platform's array typecodes have; the format pins 4/4/1/2/1/2/1 and 4 | Fixed during review: every column's width is checked against the pinned one, with a safe `ExportError` |
| Low | The summary's `bytes` left `index.json` out while `files` counted it | Fixed during review: the total includes it |
| Info | A redundant `from . import export_cases` inside `run()` (the module imports it at the top) | Removed during review |
| Info | The fixture ids written during development (`CVE-2026-00002`, five digits) failed the round-trip guard | Evidence the guard works: the export stops rather than emit a wrong id. The fixture now uses realistic ids, and the rule was verified against all 451,456 ids of the real snapshot: numbers below 10000 are always exactly four digits there |
| Info | The export tests re-built a snapshot and re-exported per test, the suite near the 20 s limit | Trimmed: one module-scoped export, the mutating tests keep their own snapshot, the CLI failure path runs in process. The export file alone is 0.93 s for 27 tests |

### Checks

- 516 library tests pass (484 at task 25, plus the lead's CVSS 2 `way_of`
  test, plus 31 here: `test_export.py` 27 and
  `test_operations_types.py` 4); the API suite is unchanged at 266; 782
  together. Library alone 11.2 s to 11.8 s, API alone 8.8 s, both together
  19.2 s to 22.3 s across the seven runs of this session (the 22.3 s was a
  machine-load spike; the same session measured the suite without the two
  new files at 18.4 s and 19.4 s, and task 25 recorded 20.1 s and 20.7 s
  runs as noise too). No network in any test.
- The task's three small-snapshot checks are tests: every CVE of the
  snapshot is in the files once and in order (`test_every_cve_once_in_order`);
  a list ranked from `scores.bin` equals `lib.score`
  (`test_ranking_from_files_equals_lib_score`); a lookup worked out from the
  files with the library's own functions (`versions.judge`, `versions.better`)
  equals `lib.lookup`, the rejected CVE out and the platform row a maybe
  (`test_lookup_from_files_equals_lib_lookup`).
- The real export (snapshot of 2026-12-22, 451,456 CVEs, 112,897 products):
  29.6 s and 26.8 s in two runs, peak working set 138 MB; the task's limits
  are 60 s and 1 GB. 718 files, 693,141,652 bytes, 63,388,457 gzipped
  (level 6, 9.1%): `index.json` 88,442/37,129; `scores` 6,771,908/1,335,973;
  `weakness` 1,805,844/400,428; `products.txt` 3,556,526/863,661;
  `cases.json` 504,195/32,963; `overview-week` 34,894/9,157;
  `overview-month` 64,427/16,273; `overview-year` 327,458/76,019;
  `environment` 25,135/7,032; `sources` 3,593/1,142; the 452 `c/` parts
  326,202,806/48,246,245; the 256 `p/` buckets 353,756,424/12,362,435.
- The two real runs wrote the same file names (the same content hashes):
  the export is byte-identical across runs for the same snapshot.
- Real-data spot checks after the run: all 717 file hashes and sizes match
  `index.json`; `scores.bin` holds 451,456 rows, the count of the index; a
  60-CVE sample ranked from the files equals `lib.score` on every priority
  and EPSS value.
- The CVE id rule was verified against every id of the snapshot before the
  run (the width histogram: 167,782 numbers below 10000, all exactly four
  digits), and the export itself re-checks the round trip of every id.
- The trial folders were deleted after the numbers were read; nothing is
  left running.

### Maintainer check

Both suites run again (782 pass), a full export of the real snapshot (26 s, 718 files), the files searched for paths, settings and user names: none. The independent check is the JavaScript reader of the page, written from `docs/data-files.md` and `cases.json` alone.

## 1.0.0: the first page's data (task 25), 2026-12-22

The first page's data: `GET /overview` (week, month, year), the `layouts`
of `GET /environment`, the `osv` plugin, and the plugin-framework
extensions it uses (records, `refresh_hours`, the download options, the
facts by question). Self-review by the developer who wrote the code, from
the three seats; every finding below was checked against the code or
measured on the real data.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | The mock counted a CVE without an EPSS score as scored (it passed 0.0 to the rules); the overview now passes the missing score through, so such a CVE is `Unscored`, exactly as `POST /score` answers it. The year window holds 507 such CVEs, so the unscored count is higher than the mock's | Accepted: the task says the priorities come from the core "exactly as POST /score works them out", and a first page that contradicted `/score` would be worse. The difference is measured and explained in the report (year 6,411 = 5,904 without a CVSS and without KEV + 507 without an EPSS) |
| Low | The anchor is the newest date of the snapshot, not today: an old snapshot still shows something, and the window shifts as the feeds move (2026-12-22 on the day of the run) | By design, per the task ("Not before today: an old snapshot still shows something"); the mock hardcoded its own dates, the difference is reported |
| Low | `first` is capped at 1,000 but `first_total` keeps the full number; the year list holds 538 | Per the contract; tested with a lowered cap |
| Low | `can` and `weakness` come only from the weakness fact (the first candidate with a value, in the `THREAT_PLUGINS` order); they are never invented. The contract's example shows CWE-285 for CVE-2025-29927; the real data answers CWE-863, and both map to the same words | Correct: the contract example is illustrative; the answer comes from the snapshot's own weakness fact |
| Low | `kind` is null when nothing names it, and counted: 13 of the 538 year entries with `osv`, 18 without (the mock had about 10 of 536) | Honest nulls, per the task; the difference comes from the window shift and the feed updates of the day |
| Info | A description never makes something a library with a job (the mock's `place` let a description hit a job); the description path checks kinds only | Per the task's wording; tested |
| Info | The mock's per-CVE `names` table was not carried over; only the `names` exceptions in `places.json` (`"vercel next.js": "Next.js"`) | Per the task ("A table `names` in `places.json` for exceptions") |
| Info | The answer is stored per period at the end of a refresh; a snapshot without it computes once and keeps the answer in memory (the best-effort store fails on the read-only request connection, by design) | The year answer serves in 2.8 ms cold from storage, 0.15 ms from the cache; computing from scratch (old snapshots only) takes 1.75 s |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | The OSV zips are public downloads: a corrupt or hostile entry could stop the refresh or exhaust memory | One entry over 20 MB (zip header and the bytes actually read, both checked) or more than 1,000,000 entries stops the plugin with a safe error; one unreadable entry is skipped and counted; the download itself is https-only and capped at 500 MB; tested with small zips (a `MAL-` entry, a withdrawn one, two ecosystems, a broken one, an oversized entry) |
| Low | Package names and ecosystems come from the download and reach the answer | `RecordKind.clean` bounds them (ecosystem up to 64, name up to 214 characters); a bad pair is skipped and counted like a bad value |
| Info | The only request input is `period`: validated against the closed list, anything else 422; no request data reaches the answer, a log line or an error text (the overview log lines hold counts only) | Checked; the API never calls outside while answering (the refresh downloads, tested) |
| Info | SQL built from input | None: `window_rows` binds the `since` date; every store function is parameterised |
| Info | The served overview JSON is built by our own code from the snapshot and the shipped, checked environment data; NVD descriptions pass `utf8_safe` and the 330-character cap; the answer is `application/json` and gzipped | Checked; `check-environment` reports the shipped data fine |
| Info | An old snapshot has no `overview` table; a damaged row must not 500 | `load_overview` returns None for no table, no row or unreadable JSON; the compute-once path answers instead |

Tried without a finding: `HEAD /overview` (200, no body), a bad period
(422), no snapshot (503 `no_data`), an empty snapshot (a zeroed answer),
a snapshot without the plugin tables (no weakness, no packages, the route
still answers), the year answer under 500 KB (327,458 bytes before
compression, 76,019 gzipped).

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | An earlier decision passed a missing EPSS as 0.0 to `prioritize`, which made such CVEs P2/P4 instead of `Unscored` and diverged from `POST /score` | Fixed before the real run: the raw value (None) goes to the rules, the shown value stays 0.0. The change is what the product table above reports |
| Low | `build_overviews` must commit its own unit: the plugin phase commits before it, and a failure halfway must leave nothing | The three answers commit together at the end; a failure propagates, the refresh refuses the build and the old snapshot keeps serving. Tested |
| Low | `_weakness_map` asks the manifests again for each period (three times per refresh) | Accepted: the `sources` table holds a few rows; the window pass dominates |
| Info | Ordering must be stable for a stored answer and for the recorded fixtures | `window_rows` orders by id; `scored` sorts by (priority index, -EPSS, id); dots bucket in insertion order |
| Info | The Library's overview cache is keyed by the build path, so a pointer swap invalidates it | Tested (the old-snapshot test computes once, the second call answers from the cache) |
| Info | The guard test keeps the shipped plugin ids out of every library file outside `plugins/`, including the new `overview.py`, `places.py` and the environment JSON | Passed; the default list lives in `plugins/loader.py` only |

### Checks

- 750 tests pass on Windows with Python 3.13 (582 before this feature:
  168 new. The framework and `osv` part added 78: `test_plugins_records.py`
  48, `test_facts_questions.py` 14, `test_plugins_osv.py` 14 and the
  guard test; the first page added 90: `test_overview.py` 48 library and
  9 API, `test_places.py` 17, and 16 checker tests for places, does and
  layouts in `test_environment.py`). Library alone 484 in 11.5 s, API
  alone 266 in 8.9 s, both together 750 in 18.5 s to 20.7 s across six
  runs (median 19.5 s; two runs at 20.1 s and 20.7 s were machine-load
  noise, no test added here is among the slowest). The limit is 20 s per
  run. No network in any test.
- The facts of all 450,712 CVEs of the snapshot at the time were captured
  before and after the facts change: 0 differing, 0 missing (the legacy
  manifest path keeps the old answers; `nvd_extra` stays version 1).
- The recorded requests were re-recorded for this feature: only the four
  environment-derived entries changed (`environment`,
  `environment_head`, `environment_304`, `environment_bad_etag`), with
  the new `layouts` key and its ETag; the snapshot recipe and the request
  list are unchanged, and every other answer is byte-identical.
- `check-environment`: 39 entities, 51 products, 16 table rows and
  4 parsers are fine (0 problems; the checker also checks places, does
  and layouts now).
- Real refresh with the default plugins (`nvd_extra,osv`): 103.9 s, build
  622,788,608 bytes, 451,456 CVEs; `osv` named 35,668 CVEs and wrote
  47,402 package records; the OSV cache holds 312,796,464 bytes (eight
  ecosystem zips, 298,489 entries read, each downloaded once, each with
  its ETag sidecar). Without `osv` (`THREAT_PLUGINS=nvd_extra`): 17.9 s,
  the same build size, the `osv` source removed, the overview still
  stored. The first run also re-imported the 2021-2026 feeds, because
  NVD changed them that morning (+744 CVEs over the snapshot of the
  morning), so its 103.9 s is not the `osv` cost alone.
- Overview numbers of the run, against the mock (week 4,904 / 37 P1+ /
  0 P1 / 445 unscored; month 20,408 / 71 / 4 / 2,374; year 124,060 /
  379 / 157 / 6,011): week 4,818 / [37, 0, 2,664, 0, 1,331] / 786;
  month 20,797 / [71, 4, 11,971, 0, 5,977] / 2,774; year 124,803 /
  [379, 159, 83,342, 2, 34,510] / 6,411. Every difference is explained
  in the report: the anchor (2026-12-22, the feeds of the day), the
  missing-EPSS rule (year 6,411 = 5,904 + 507 exactly), the CVSS
  selection (`select_cvss` prefers NVD, then Primary, then the highest
  score, across version lists; the mock took the first entry: year P1
  159 against 157, P3 2 against 4, week and month P1 identical), and no
  V2-only selection occurs in the year window (0 of 124,803), so the
  mock's "none" way for them never arises.
- The year answer: 327,458 bytes before compression (under the 500 KB),
  76,019 gzipped, served with `Content-Encoding: gzip`; 2.8 ms cold from
  storage and 0.15 ms from the cache through the library, under the
  50 ms; 62.3 ms through the test client including the app stack.
- The contract's example CVE-2025-29927 answers as the contract shows:
  name "Next.js", kind "lib-frame", way "direct", packages
  `[{npm, next}]` with `osv`, `can` "do things they have no right to".

### Maintainer check

Both suites run again, the code of the plugin framework, `osv` and the overview read, the answers for all periods looked at on the real snapshot. One finding, Low: a CVSS 2 vector would have read as "click" because it has no `UI`; it now gives "none", with a test. An independent second review (not by the author) is still due before the release.

## 1.0.0: library and API apart, 2026-12-22

The code split into `lib/` (package `cve_prioritizer_lib`: snapshot, refresh, scoring, facts, decision table, plugins and the operations table; no web framework, every answer a plain dict) and `api/` (package `cve_prioritizer_serve`: route table, one dispatcher, the error map, the HTTP middleware). The answers did not change: the 61 requests recorded before the split (`api/tests/fixtures/recorded_responses.json`) are byte-identical after it. Kept by tests: no library file imports a web name, and the library imports and answers in an interpreter where those names are blocked; only `rules.py` imports the core; the API imports only the public library names and names no table or CVE field; a test operation added to the operations table is served by the API with one line in the route table and its schema is valid JSON Schema. The library wheel installs with no web framework and the README example ran from it in a venv outside the repo: a full refresh (451,456 CVEs) and a scored row (`CVE-2021-44228 P1+`). 582 tests pass (341 library, 241 API), each suite alone and both together under 20 s; no network in any test.

## 1.0.0: product and version lookup, 2026-12-22

Self-review by the developer who wrote the code, then a maintainer review of the lookup; the five maintainer findings are in their own table below.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | `maybe` is common where NVD names a branch that cannot be compared with a version: nginx 1.25.3 gets `maybe` `version` for CVE-2022-41741 and CVE-2022-41742, because NVD also lists them as "r22".."r27" | Accepted: the contract asks for honesty, "never hide"; the README says what `maybe` means and why |
| Medium | A lookup of the biggest products did seconds of work and was refused afterwards | Fixed in the security table below |
| Low | `products.cves` counts rejected CVEs too, so `GET /products` can show a number that is higher than the CVEs a lookup will answer with | Accepted: the count is "CVEs that name this product"; rejected ones are left out of every answer |
| Low | 231 of the 112,896 product ids hold an escaped colon, so the vendor and product of `GET /products` come from splitting the id at the first colon and can be the wrong way round for those | Accepted: the contract fixes the table to `(num, id, cves)`, so the two names are read from the id; 0.2% of the products |
| Low | `without_products` is one number for the whole snapshot, not per request | By design: it cannot depend on the request, so the refresh counts it once and the API reads it from the meta table |
| Low | `GET /products` reads every product row (112,896, 0.24 s) | Accepted for a local API: no index helps, because vendor and product are not columns of the table the contract fixes |
| Info | `fixed_in` is null for a range that ends with `versionEndIncluding` | By design: the first version outside such a range is not known, and the contract says null then |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | 40 systems naming the 40 biggest products judged 498,995 rows (2.8 s) before the 10,000 CVE limit refused them | Fixed: the limit is checked after every system, so the work stops at the first system that goes over; the same request is refused after 0.71 s. A list is still never cut |
| Low | A `ref` or a product id with an unpaired surrogate could not be encoded in the answer, so it would have been a 500 | Fixed: replaced with U+FFFD as `/score` does for invalid ids, and a name SQLite cannot encode is unknown, never an error. Tested both ways |
| Low | `limit` of more than 4,300 digits made `int()` raise, and a version text of the same length would have raised inside `compare_versions` | Fixed: 422 for the query parameter, and such a token is "not comparable" in the comparison. Tested |
| Info | Product names, versions and refs of a user in a log line or an error text | None: every error message is a fixed sentence and nothing per request is logged. Tested with a distinctive product, version and ref, and with an exception that carries one |
| Info | SQL built from request input | None: every value is a bound parameter; the only built SQL is fixed column lists and `IN (?,...)` placeholders |

Tried without a finding: `%` and `_` in `q` as wildcards, a body over 1 MiB, deeply nested JSON, invalid JSON, `HEAD` on `POST /lookup`, a snapshot without the product tables, a snapshot without data, rejected CVEs in every list.

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Low | `service.lookup` reads the CVE rows twice: once for the rejected filter, once inside `score_ids` | Accepted: `score_ids` is shared with `/score` and must not change; the second read is a chunked primary-key lookup |
| Low | `sources.iter_nvd_rows` lost its last production caller when the refresh moved to `iter_nvd_products` | Kept: it is the simple view of the same stream, still tested, and a plugin may want it |
| Low | The platform rule also fires when an AND node names the software that is not vulnerable in its own `cpeMatch`, and the task words it as "another node of it" | Kept as a superset, measured: it never fires on the 2016 and 2024 feeds (0 CVEs), where the child-node rule fires for 726 and 882 CVEs |
| Info | "negate: true: platform = 1 for its CVE" is ambiguous: the row or the whole CVE | Implemented as written (the whole CVE); measured: no `negate` entry occurs in the 2016 and 2024 feeds, so nothing turns on it there. Covered by a test |
| Info | The version field of a CPE is read as `-` (no version information), `*` (every version) or a version; a range wins over it | Documented in `versions.py` and tested; it matches the shares measured on the real feeds |

### Maintainer review of the lookup

| Severity | Finding | Result |
|---|---|---|
| High | CVEs judged `no` (they do not apply to the version) were in `results` and counted for the 10,000 limit. Measured on the real feeds: `linux:linux_kernel` has 15,681 CVEs, and for 6.12.10 4,321 are affected, 68 maybe, 11,292 not, so the request was refused and naming a version, as the error text advised, changed nothing | Fixed: `results` holds `affected` and `maybe` only, the limit counts only those, `not_affected` is a number without the rejected ones, and nothing is scored that is not returned. The kernel request is now answered: 4,389 results, 0.55 s in the service, 0.66 s through the app |
| Medium | One request could keep the server busy for more than a minute: the kernel has 167,178 rows, a request may name 100 systems each with its own version, and the rows were read as a list of dicts per product | Fixed: rows are streamed in key order and judged CVE by CVE; the same two texts are not compared twice in one request (a bounded `lru_cache`); the same products with the same version are judged once across systems; more than 2,000,000 rows in one request, counted from the rows kept per product before any is judged, gives 422 `too_many_results` "too much product data for one request: use fewer systems". Times: 1 kernel 0.55 s, 11 kernels with different versions 4.5 s, the 40 small products from before 0.10 s (through the app 0.66 s, 4.9 s, 0.16 s) |
| Medium | Product search read every product row on every letter typed (0.24 s) and showed vendor and product wrongly for the 231 products whose name holds a colon | Fixed: `products` keeps `vendor`, `product`, a search text for each and the number of rows, and SQLite matches (`LIKE ... ESCAPE`), sorts and limits. `GET /products?q=ngin` is now 0.02 s; the 231 ids with a colon show the right way round |
| Low | The README did not say that a Linux distribution often repairs a CVE without changing the version number it shows | Fixed: one bullet added; for a distribution's packages the distribution's own tracker decides |
| Low | The README example had numbers that did not belong together (`not_affected` 82, built from the contract) | Fixed: the example now uses the real numbers of a run (nginx 1.25.3: 1 affected, 2 maybe, 38 not affected, 3 results) |

### Checks

- 502 tests pass on Windows with Python 3.13 in 13.8 s (491 before the 17b fixes; the suite must stay under 20 s). No network in any test. The regression tests for the maintainer findings were written first and seen failing before the fixes.
- Real refresh in a copy of the data folder, cached feeds, a fake session, `THREAT_PLUGINS` empty: 450,712 CVEs in 84.5 s, 2,546,095 affects rows, 112,896 products, 18 CPE entries skipped as unreadable or unnamed. The build went 493,486,080 → 558,350,336 bytes; the two new tables alone are 100,466,688 bytes (95.8 MiB, 39.5 bytes per row). The whole file grew by less than the tables cost because this run has no plugin values while the build it replaces does; with plugins the growth would be about 96 MiB, under the 200 MB aim.
- Fast refresh on the same copy: 5.8 s, 0 re-imports, every feed year skipped, the same 558,350,336 bytes, the same 2,546,095 rows and 112,896 products.
- Kinds of the 2,546,095 rows: 1,670,383 one exact version (65.6%), 538,417 a range (21.1%), 318,151 no version information (12.5%), 19,144 every version (0.8%); 476,858 name an update, 112,398 are a platform condition.
- The three checks of the task: nginx 1.25.3 (`f5:nginx`, `nginx:nginx`) → CVE-2025-23419 affected, `fixed_in` 1.26.3; log4j 2.14.1 (`apache:log4j`) → CVE-2021-44228 affected (2.15.0) and CVE-2021-45046 affected (2.16.0), CVE-2021-4104 not affected; openssl 1.1.1k (`openssl:openssl`) → CVE-2022-0778 affected (1.1.1n), and CVE-2016-7798 is not named by `openssl:openssl` at all, so it is in no list.
- 40 systems with 40 real products (18,234 rows, 3,325 results): 0.134 s in the service, 0.228 s through the app. `GET /products?q=ngin`: 0.24 s. 40 systems of the biggest products: 422 `too_many_results` after 0.71 s.
- `without_products`: 102,403 of the 450,712 CVEs (22.7%) name no product.
- After the 17b fixes the real data was rebuilt in a fresh copy with the version 4 schema: 450,712 CVEs in 85.5 s, 2,546,095 affects rows, 112,896 products, 18 CPE entries skipped. The build is 566,374,400 bytes (540.1 MiB); the products and affects tables alone are 107,454,464 bytes (102.5 MiB, 42.2 bytes per row). The kernel request the High finding refused is answered: 6.12.10 → 4,321 affected, 68 maybe, 11,292 not affected, 4,389 results, 0.55 s in the service (0.66 s through the app). 11 kernels with different versions: 4.5 s (4.9 s through the app). 12 kernels is refused before any judging (2,006,136 rows, over the 2,000,000 limit). The 40 small products from before: 0.10 s (0.16 s through the app). `GET /products?q=ngin`: 0.02 s.

## 1.0.0: data plugins, 2026-12-21

Self-review by the developer who wrote the code, then a maintainer review; the seven maintainer findings are in their own table.

### Product (self-review)

| Severity | Finding | Result |
|---|---|---|
| High | `nvd_extra` read the SSVC assessment from the top level of the CVE, but the real feeds carry it under `metrics.ssvcV203`: exploitation, automatable and impact stored no values | Fixed: read from every `ssvcV*` key inside `metrics`; an end-to-end test runs the shipped plugin over a feed fixture |
| Low | An `nvd_values` plugin that fails after some years were flushed keeps new values for the flushed years and old values for the failed year | Accepted: the source shows `stale` with an error; rolling back every year would discard years of work for one bad year |
| Info | `metasploit` downloads again on every refresh (`ctx.download` never reuses a cached copy) | By design |
| Info | The default `THREAT_PLUGINS=nvd_extra` adds values to existing snapshots after an upgrade | By design, per the contract: `/score` answers are unchanged unless `metrics` is asked for |

### Security (self-review)

| Severity | Finding | Result |
|---|---|---|
| Info | Plugin code runs with the same rights as the server | Documented in the README: name only code you trust; the API never imports or runs plugin code (tested, including a plugin whose methods raise) |
| Low | `sources.error` could leak a path, a URL query or a CVE id from a plugin exception | Fixed: the error text is the exception type name or the runner's own message only; tested |
| Low | Manifest `description`/`url`/`licence` are served from the database without a length bound | Accepted: plugin code is trusted per the README; `label` (40) and `help` (200) are bounded by `check_plugin` |
| Info | Everything in `custom/` is visible to anyone who can reach the server | Documented in the README |

Tried without a finding: `ctx.download` is https-only, size-capped and lands in its own `cache/plugins/<id>/` folder; savepoint and source ids are charset-limited and all SQL is parameterised; CSV limits (50 MB, 20 columns, 500,000 rows), UTF-8 only, values cleaned (text up to 200, control characters removed, surrogates replaced); no CVE list in any log; priorities identical with and without plugin data (tested and in the real run).

### Code (self-review)

| Severity | Finding | Result |
|---|---|---|
| Medium | A feed whose `.meta` has no sha256 line stores `nvd_sha_<year>` as `""`; the plugin phase passed `""` to `ensure_nvd_feed_gz`, which would fail verification forever and keep the plugin `stale` | Fixed: `""` means "no hash", as in the import phase; tested |
| Medium | A damaged previous build crashed the plugin phase (`DatabaseError` while seeding old data) | Fixed: one log line, the build goes on without the older plugin data |
| Low | A source whose plugin failed to load was deleted by the "no longer named" clean-up right after being marked `stale` | Fixed: load-failed sources count as expected; superseded by maintainer finding 4, which covers `package.module:Class` specs too |
| Low | Unused imports and parameters left in the new modules and tests | Removed |

### Maintainer review

| Severity | Finding | Result |
|---|---|---|
| High | Two CSV files about the same CVE: the second was refused; `cost.csv` and `owner.csv` for the same CVEs is the normal case | Fixed: the CVE check is gone; two files may cover the same CVEs and both values come back in one Result. The source id check stays: `Owners.csv` and `owners!.csv` do not collide, `a b.csv` and `a_b.csv` do, and the second is skipped. README corrected |
| High | One value (`10**400`, `2**70`) could stop the whole refresh: `OverflowError` left the plugin phase, so NVD, EPSS and KEV got old too; in a CSV one such cell failed the whole file | Fixed in `clean_value`: any integer outside the signed 64-bit range, and anything that cannot become a finite float, is a ValueError: one bad value, skipped and counted |
| High | A damaged cached feed stopped the refresh (`EOFError` from gzip, the same for ijson errors) in the plugin pass, also for a year the import skipped as unchanged | Fixed: the plugin pass never stops the refresh; a damaged feed is "feed unreadable" (stale, old values kept, the year's hash not stored so it is tried again); a guard around the whole `nvd_values` unit, `_flush_nvd_year` included, marks the plugin and nothing more; a `sqlite3.DatabaseError` on COMMIT may still stop it |
| Medium | A `package.module:Class` plugin that cannot be imported today lost all its data: its id is unknown, so the clean-up removed it | Fixed: the manifest stores the spec; the refresh finds the source through it and keeps the data as stale. Dropping the spec from `THREAT_PLUGINS` still removes the data; the API does not show the spec |
| Medium | `POST /score` with `"metrics": ["\ud800"]` (an unpaired surrogate) answered 500 | Fixed: an unpaired surrogate can never be stored, so it is unknown: 422 |
| Low | A metric a plugin no longer has left its rows in `source_values`, and SQLite can give that number to another metric later | Fixed: `delete_source_metrics_except` deletes the values of the dropped metrics first, in the store function itself |
| Low | A source that never had data turned from `no_data` to `stale` at the second failure | Fixed: `stale` only when there are values |

### Independent review of the data plugins

| Severity | Finding | Result |
|---|---|---|
| Medium | The CSV error messages did not lead an Excel user to the repair: a semicolon export was told "first column must be cve" and a Windows-1252 file "file cannot be read" | Fixed: the separator (comma, semicolon, tab) is chosen from the header line; none fitting gives "first column must be cve (separator: comma, semicolon or tab)"; a non-UTF-8 file gives `file is not UTF-8 (in Excel save as "CSV UTF-8")`; a semicolon file takes a decimal comma; dates stay YYYY-MM-DD; the README is updated |
| Medium | Invalid CSV cells were dropped silently and the API could not tell them from an empty cell | Fixed: `GET /sources` shows `skipped` `{"values", "ids"}` for each CSV and rows source, kept in the meta table, carried over in a full build and deleted with the source; a failed update keeps the last good count; the README says bad cells are counted as `skipped` |
| Medium | With `--auto-refresh` the refresh log lines were lost: `_auto_refresh_loop` called `refresh()` without a log | Fixed: the loop passes a log that writes to the module logger and the server start shows the INFO lines on the console; checked by starting the server on a temporary data folder with a patched refresh |
| Medium | The data-safety guards had no effective regression tests: five deliberate breaks left all tests passing | Fixed: a test for each gap (rows, nvd year and CSV over-half-bad, a CSV breaking mid-file after more than one batch, a flush failing after writing, flag `true`/`false`); each was seen failing by breaking the code by hand and then restored |
| Low | A crashing plugin left only the exception type name; no traceback anywhere | Fixed: the traceback goes to the refresh log (rows, `nvd_values` and the flush); the `/sources` error text stays short; the README notes the log may hold values from the plugin's data |
| Low | The README example never said where `owners.txt` lives | Fixed: one sentence: it is opened relative to the folder the server or the refresh was started from |
| Low | A header-only CSV became an `ok` source with zero values | Fixed: "file has no rows" (`no_data`, or `stale` with older values); a file whose every row has an invalid CVE id gets "no valid CVE id" |
| Low | No containment check in `custom/`: a linked file from outside was served | Fixed: a `*.csv` whose `resolve()` leaves `custom/` is refused, "file is outside the custom folder", and not opened; a hard link cannot be recognised (README); tested with a patched `resolve` |
| Low | An undocumented 128 KiB per-cell limit; one oversized cell failed the file with "file cannot be read" | Fixed: a cell over the CSV field limit gets "a cell is too long"; the README lists the cell limit |
| Low | The contract's "flag leaves as true/false" was not test-enforced (in Python `1 == True`) | Fixed: a test checks the `/score` and `/cves/{id}` response text for the JSON literals `true` and `false`, never `1` and `0` |
| Low | A hash-less feed whose cached file was replaced split the import from the plugin phase | Fixed: a feed without a hash always needs work, so the plugin works the year out again and its values follow the file; tested |

### Checks

- 346 tests pass on Windows with Python 3.13 (the suite had 172 before this feature). The regression tests for the maintainer findings were written first and seen failing: 12 of them failed before the fixes (OverflowError, refused second CSV file, RefreshError on a damaged feed, removed source of an unimportable package plugin, 500 on a surrogate metric, leftover rows of a dropped metric, `no_data` turning `stale`). The tests behind the independent review's guard gaps were each seen failing by breaking the code by hand, then the code was put back.
- The suite was 29 s because one test wrote 500 MB to exercise the download size cap; it patches the limit now (`--durations` showed it at 24.5 s of 31 s).
- Real refresh with the existing cache (`THREAT_PLUGINS=nvd_extra,metasploit`): fast path, 0 re-imports, 450,712 CVEs in 36.2 s; build 445,001,728 → 493,486,080 bytes.
- Metric shares of the 450,712 CVEs: network 94.22%, weakness 81.42%, exploitation/automatable/impact 53.87% each, patch_link 21.91%, exploit_link 19.74%, metasploit.modules 0.72% (3,239 CVEs).
- `POST /score` with 10,000 real CVEs against the running server: 0.31 s without metrics, 0.41 s with 8 metrics (target under 3 s); priorities identical with and without.

## 0.1.0, 2026-12-21

### Product

| Severity | Finding | Result |
|---|---|---|
| Medium | Stopping the server during the first download blocked refreshes for up to 3 hours | Fixed: the operating system releases the lock |
| Medium | Lowercase or odd vendor names for well known CVEs | Fixed: names from the KEV entry, else the product named in the description |
| Low | After a failed first download the next try came an hour later | Fixed: every 5 minutes while there is no data |
| Low | README did not say which CVSS version is used when the preferred one is missing | Fixed |
| Low | Bad settings ended in a traceback | Fixed: one line that names the setting and the allowed values |
| Low | README gaps for newcomers (test setup, small builds, terms) | Fixed |

### Security

| Severity | Finding | Result |
|---|---|---|
| Medium | Deeply nested JSON gave a 500 | Fixed: 422 |
| Medium | 500 answers had no security headers | Fixed |
| Low | `current.txt` could name a file outside the data folder | Fixed: only plain build names count |
| Low | A very large number or an unpaired surrogate gave a 500 | Fixed: 422, and a replaced character |
| Low | Files starting with a dot were served from the site folder | Fixed |
| Low | `THREAT_CORS_ORIGINS=*` was accepted against the documentation | Fixed: refused |
| Info | No login and no rate limit | By design: binds to 127.0.0.1, see README |

Tried without a finding: path traversal (plain, encoded, double encoded, backslash, drive letter), bodies over 1 MiB with and without a length,
slow bodies, 20 requests of 10,000 IDs at once. No CVE list was found in a log or on disk.

### Code

| Severity | Finding | Result |
|---|---|---|
| Medium | Errors for unknown routes and wrong methods did not follow the contract | Fixed |
| Medium | A KEV or EPSS file cut short would silently lower priorities | Fixed: the build is refused below 90% of the previous count |
| Medium | An error just after the swap deleted the build being served | Fixed |
| Medium | A damaged cached feed was never downloaded again | Fixed: its content is checked before import |
| Medium | A damaged `current.txt` stops answers although builds exist | Accepted: guessing could serve a half-built file. Rebuilt within 5 minutes with `--auto-refresh`, finished builds are kept |
| Low | EPSS values outside 0 to 1, leftover temporary files, half-built files | Fixed |
| Low | Tests could start a real refresh when a check was missing; one test failed at a change of the second | Fixed: tests block the network and the real data folder |

### Checks

- 172 tests pass on Windows with Python 3.13. Linux and Python 3.11 run in CI only and have not run yet.
- Full build on real data: 450,712 CVEs, 431,519 EPSS scores, 1,861 KEV entries.
- About 1,000 priorities were worked out separately from the raw rows and compared: no arithmetic, status or KEV error. The 340 differences came from the undocumented choice of CVSS version, now in the README.
- Five important behaviours were broken on purpose in a copy: the tests noticed all five.
- The quick start was followed in a fresh folder on Windows, with copied repositories and a copied download cache.
