# API contract, v1

JSON over HTTP, prefix `/api/v1`. Open an issue before proposing a change.
All answers come from the local snapshot, so scoring is synchronous: no job IDs or polling.

## GET /health
`{"status": "ok" | "no_data", "refreshing": bool}`. 200 when data is present, 503 when not.

## GET /meta
    {"built_at": "2026-12-21T08:15:10Z", "epss_date": "2026-12-21", "kev_version": "2026.12.18",
     "cve_count": 330000, "kev_count": 1234, "stale": false, "refreshing": false,
     "last_refresh_error": null | "short safe text",
     "limits": {"max_cves": 10000},
     "defaults": {"cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3},
     "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD."}
`stale` is true when built_at is more than 48 h old.
`kev_count` counts the KEV table: CISA's list plus the CVEs NVD's record marks as exploited (its CISA fields) that CISA's own file does not list.

## GET /sources
Where the data comes from and which metrics each source adds. Built-in sources first, then plugins by id.

    {"sources": [{"id": "nvd_extra", "name": "CISA assessment and links", "description": "…",
      "url": "https://nvd.nist.gov" | null, "licence": "…", "builtin": false,
      "status": "ok" | "stale" | "no_data", "updated_at": "2026-12-21T08:15:10Z" | null,
      "cves": 212000, "error": null | "short safe text",
      "skipped": {"values": 2, "ids": 0} | null,
      "metrics": [{"id": "nvd_extra.exploitation", "label": "Exploitation", "help": "…",
        "type": "category", "scale": null, "field": "extra",
        "values": [{"value": "none", "label": "None known"}, …]}],
      "records": []}],
     "not_loaded": 0}

`type` is `number`, `percent` (0 to 1), `date`, `flag` (true or false), `category` or `text`. `values` is only there for
`category`, ordered from low to high. `scale` is `linear` or `log` for `number`, else null.
`field` says where a Result holds the value: `extra` for plugins, a path such as `cvss.score` for built-in ones.
`records` lists the record kinds a source declares, each `{"id", "label"}`, empty when it declares none; built-in sources have no `records` field.
`skipped` counts what the last good update left out: values that do not fit their type and rows without a valid CVE id.
For NVD it counts records with a wrong id (`ids`) and wrong scores or dates that became null (`values`), null when there were none. null for the other built-in sources, for plugins that read the NVD feeds, and before the first good update.
`not_loaded` is the number of configured plugins that could not be loaded; the server log says which and why.
`stale` means the last update of this source failed and older data is shown. Plugins never change a priority.
503 `no_data` when there is no snapshot.

## POST /score
Request (only `cves` is required):

    {"cves": ["CVE-2021-44228"], "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3,
     "metrics": ["nvd_extra.exploitation"]}

`metrics` (optional, at most 20) names plugin metrics to add to each Result. An unknown one gives 422.

IDs are trimmed, uppercased and deduplicated. Response:

    {"meta": {"built_at", "epss_date", "cvss_threshold", "epss_threshold", "cvss_version"},
     "summary": {"submitted": 1, "P1+": 1, "P1": 0, "P2": 0, "P3": 0, "P4": 0, "Unscored": 0},
     "invalid": ["not-a-cve"],
     "results": [Result]}

`results` has exactly one entry per unique valid ID, in request order.
Invalid strings are cut to 64 characters.

### Result
    {"cve": "CVE-2021-44228", "priority": "P1+", "reason": "…",
     "status": "ok" | "rejected" | "awaiting analysis" | "not found",
     "cvss": {"score": 10.0, "version": "3.1", "severity": "CRITICAL", "vector": "…", "source": "…"} | null,
     "epss": {"score": 0.99999, "percentile": 1.0} | null,
     "kev": {"added": "2021-12-10", "due": "2021-12-24", "ransomware": true, "name": "…"} | null,
     "vendor": "Apache" | null, "product": "Log4j2" | null, "published": "2021-12-10T10:15:09.143" | null,
     "extra": {"nvd_extra.exploitation": "active" | null},
     "facts": {"kev": true, "automatable": true, "impact": "total" | "partial", "estimated": ["automatable"],
               "network": true | false | null, "weakness": "CWE-89" | null, "exploit": true | null} | null}

`extra` is only there when the request names `metrics`, and then has each of them. null means unknown, never "no".
A CVE that CISA lists before NVD publishes it has a row too: status "awaiting analysis", CISA's description, `cvss` and `published` null, until NVD has it.
`facts` is only there when the request has `"facts": true` (default false; also in `POST /lookup`), and always in `GET /cves/{id}`. They are
the answers for the table of `GET /environment`. `estimated` names those worked out from the CVSS vector, or assumed as CISA
does without one (not automatable, total), because CISA has not assessed the CVE. null for rejected and unknown CVEs.
`exploit` is true when CISA or an NVD reference says an exploit is public, else null: nobody can say there is none. It never changes a priority.

## GET /environment
What the page needs to judge CVEs for the systems a user drew. The drawing itself is never sent. Works without a snapshot.

    {"decision": {"name": "CISA BOD 26-04, table 1", "source": "https://…", "licence": "…",
       "rows": [{"exposed": true, "kev": true, "automatable": true, "impact": "total", "days": 3, "triage": true}, … 16]},
     "weakness_groups": {…}, "entities": […], "products": […], "parsers": […], "layouts": […],
     "places": {"firewall": ["edge"], "webapp": ["lib", "lib-frame", …], …},
     "does": {"79": "run script in a visitor's browser", "89": "read or change the database", …}}

`days` null means "at the next upgrade". `triage` means: look for signs of compromise too. The fields of `entities`, `products`
and `parsers` are described in `lib/src/cveque_lib/environment/README.md`. Has an `ETag`; `If-None-Match` gives 304.

`does` is the table of what each weakness allows, as it is: a CWE number to the plain words an attacker can do with it.
The page writes "Attackers can …" for a CVE's weakness from it, where it knows the weakness from `facts`. The rule of
`can_of` (one sentence): the first number in the weakness text, and the words of that number; an unknown number, or no
number, is no sentence.

`layouts` are pictures of a typical setup for the first page: `{"id": "saas", "name": "SaaS", "top": "Internet", "use": "…" | null, "by": "kind" | "way", "rows": [[{"name": "Email", "accepts": ["mail"], "size": 2}]]}`.
`accepts` holds values of `kind` or `way` from `GET /overview`. A layout only arranges CVEs, it never changes a priority. A kind layout may also carry an optional `start`: `{"systems": [{"id", "kind", "name"}, …], "uses": [["internet", "lb"], …]}`, the drawing of the way in and the dependencies; `kind` is an entity id, `"internet"` is fixed and is not listed as a system.

`places` says which `kind` values of `GET /overview` can stand in a box that has no product yet: an entity id to a list of kinds. An entity without a line has none. The page uses it to say "could be yours", never to say a CVE is there.

## GET /overview
The newest CVEs, ranked. For the first page.

    GET /overview?period=day|week|month|year      default week
    {"period": "week", "since": "2026-12-14", "total": 4904, "unscored": 445,
     "counts": {"P1+": 37, "P1": 0, "P2": 2934, "P3": 0, "P4": 1488}, "first_total": 37,
     "first": [{"cve": "CVE-2025-29927", "priority": "P1+", "name": "Next.js", "product": "vercel:next.js" | null, "kind": "lib-frame" | null, "way": "direct",
       "packages": [{"ecosystem": "npm", "name": "next"}], "packages_total": 1, "can": "do things they have no right to" | null,
       "weakness": "CWE-285" | null, "cvss": 9.1 | null, "epss": 0.997 | null, "kev_added": "2026-12-16" | null, "exploit": true | null, "description": "…"}],
     "next_total": 206, "next": [ … entries as in "first", "priority": "P2" … ],
     "dots": [[2, 98, 41, 3]]}

Counts a CVE when it was published, or added to CISA's list, in the 7, 30 or 365 days before the newest date in the snapshot. `day` counts 24 hours back from the newest publication time in the snapshot; CISA gives only a day, so what it added on the days those hours touch counts. `since` is always a day.
`first` holds every P1+ and P1, most urgent first, at most 1,000. `dots` holds the others: index of the priority (2 to 4), CVSS times 10, cube root of EPSS times 220, number of CVEs.
`next` holds the P2 CVEs CISA itself calls easy to automate with full control (`facts.automatable` true, `facts.impact` `total`, both said by CISA, never estimated), highest EPSS first, then id, at most 40; `next_total` gives the full number. The entries are as in `first`, and those CVEs stay counted in `dots` too. A reader that does not know `next` can ignore it.
`product` is the id to ask `POST /lookup` with for that name: a product the snapshot lists for this CVE, or null when it lists none.
`kind` says what the product is, never where someone runs it. `way` is `direct`, `account`, `click`, `open`, `near`, `in` or `none`, from the CVSS vector.
At most 4 `packages`; `packages_total` counts all. `description` has at most 330 characters. 422 for another period, 503 `no_data` when there is no snapshot.

## GET /products
Find a product by name, for `POST /lookup`.

    GET /products?q=ngin&limit=20
    {"products": [{"id": "f5:nginx", "vendor": "f5", "product": "nginx", "cves": 41}]}

`q` has 2 to 64 characters and is matched in vendor and product; upper and lower case count as the same, and so do space, `_` and `-`.
Order: a product matches when its vendor or product name holds the whole `q`, or when it is a maker, or when it is a maker and product. The words of a text are its name lower cased with space, `_` and `-` as one space, split at spaces, `&` read as `and`, the other words with the signs `. , ( ) \` stripped from both ends and the empty ones left out. The company words are inc, incorporated, corp, corporation, co, company, ltd, limited, llc, gmbh, ag, ab, plc, software, networks, network, systems, technologies, technology, labs, communications, foundation, group and project. The forms of a list of words are the words glued together and the words glued without their company words at the end (at least one word stays), so "juniper networks" is both "junipernetworks" and "juniper". A row is a maker when the forms of the query and the forms of its vendor's words have a text in common ("red hat" finds "redhat", "juniper networks" finds "juniper"). It is a maker and product when a cut after any of the query's words but the last has its glued head among the vendor's forms and leaves a rest, the words after the cut without their company words at the front, that is not empty; the product is then exact when its glued words are the glued rest ("juniper junos" finds "junos") and part when every word of the rest begins a word of the product ("oracle virtualbox" finds "vm virtualbox"); one exact cut is enough for exact, else one part cut is enough for part. Each match takes the first group that fits, "big" meaning its own CVE count at least 10: big and (product name equal to `q` or maker and product exact); big, a maker, and one of the three such rows with the most CVEs (equal counts: the lower id first); big and maker and product part; not big and (product name equal to `q` or maker and product exact); product name starting with `q`, or maker and product part and not big; the rest. Inside a group most CVEs first, then the id. The order is worked out before `limit` cuts, so a maker's products are never cut off by many products that only start with `q`. `limit` is 1 to 50, default 20. The names the data joins under one name (`same`) are one hit: the group's id, at the best place any of its names would have, with `cves` the number of different CVEs of the whole group and `also` the other names, only when there are some, so a search for a name of the group finds it too.
Software and operating systems only, no hardware. 503 `no_data` when there is no snapshot.

## POST /lookup
Which CVEs affect the products and versions someone runs. The options are those of `POST /score`.

    {"systems": [{"ref": "t1", "products": ["f5:nginx", "nginx:nginx"], "version": "1.25.3" | null}],
     "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3, "metrics": []}

1 to 100 `systems`, each with a unique `ref` (1 to 64 characters), 1 to 40 `products` and an optional `version` (up to 64 characters). The limit counts the products asked for. The products are widened by the data's joined groups before anything is judged: a `same` group brings its other names in, both ways, and a `see` adds its targets one way from the id only, capped at a maybe (reason `version`), never an affected and a "no" of one counting nothing.
A `v` before a digit is removed; an empty version means null. Response:

    {"meta": {as in /score, plus "without_products": 100240},
     "systems": [{"ref": "t1", "unknown_products": [], "not_affected": 82,
       "version_form": "ok" | "unknown", "version_example": "10.0.22631.4037" | null,
       "version_where": "the OS build, for example from winver" | null, "version_used": "10.0.22631.3000" | null,
       "update": {"version": "1.27.4", "later_than": false, "repairs": 12, "maybe": 1, "of": 14,
                  "own": 2, "own_urgent": 1} | null,
       "near": {"version": "1.26.3", "later_than": false, "repairs": 1, "maybe": 0, "of": 14,
                "own": 0, "own_urgent": 0} | null,
       "affected": [{"cve": "CVE-2025-23419", "fixed_in": "1.26.3" | null, "last_affected": null,
                     "repaired_by": {"update": true, "near": false}}],
       "maybe": [{"cve": "…", "why": "platform" | "update" | "version", "fixed_in": null}]}],
     "results": [Result]}

`systems` is in request order. `affected` and `maybe` start with the highest priority, then the highest EPSS, then by id.
Inside P2, the CVEs CISA itself calls automatable with total impact come first (`facts.automatable` true, `facts.impact` `total`, neither
in `estimated`), each half by EPSS and id. The order is the same whether or not `facts` was asked for. It changes no priority.
`results` has every CVE named in `systems` once, with the content `/score` gives.
`maybe` means the data cannot decide: `platform`, only together with other software; `update`, only a certain update or
release candidate, or the version is that of a package (`2.4.52-1ubuntu4`), which may hold the repair; `version`, no version was given, the versions cannot be compared, or one version is only the beginning
of the other (a row that names `8.0` against `8.0.2` is a maybe, never a "no"). A version in another numbering is a maybe too: a build
number such as `11305` cannot be ordered against the version `11.3` it is a build of, so it is never a wrong "no". A year numbering such as
`2023.1` against an old `0.77` is not in this, and that "no" stays. Show these, never hide them.
`fixed_in` is the first version outside the range that matched, null when the data does not name one. `last_affected` is the
last version the range names when it ends inclusively, null otherwise. An entry carries only one of the two, the bound of
the range that matched it; the two are never both set, so nothing counts an entry in both a fix and a last reach.
`repaired_by` says whether this system's `update` and `near` each repair this CVE, so no one has to work it out from the
bounds. A CVE is repaired by a version when judging that version against every row of the CVE for these products gives
"no"; a "maybe" there is not a repair and is counted apart.
`update` is the version that repairs the most affected CVEs. Its candidates are the end of every row of the affected CVEs
that lies above the system's version: an exclusive end is that version; an inclusive end gives two, that version itself
and the version just after it (`later_than` true). A "later than" candidate is judged at the next real version the data names above it too, in the
same numbering: the answer is the worse of the two judgements (the fewer repairs, with its maybes), and a CVE is
repaired by it only when both say "no". The best is the one with the most `repairs`; with equal repairs the fewest
`maybe`, then the lowest version; of two spellings of one version the first in plain text order. A candidate numbered like another product (one of its numbers from the second on is
1000 or more at a place where the system's version has a number below 100; the first number is skipped, so a date-form
patch level like Android's 2024-10-05 is not another product's numbering) is taken only when no other candidate repairs
at least one CVE. Updating to it repairs `repairs` of the `of` affected CVEs and leaves `maybe` undecided; `repairs` +
`maybe` is at most `of`. After the best is found the advice walks on in the version line: it moves to a newer version
in the line that still repairs at least those `repairs` of the affected CVEs with no more maybes, at most 8 steps, so
the advised version is the newest one in its line that still holds what it counts. The update walk reads a version of
exactly two numbers one number wide (the first number). After the walk, when the advised version is attacked there
(urgent CVEs of its own), the advice leaves the line for a version in another line that still repairs at least those
`repairs` with no more maybes and has fewer urgent CVEs of its own. null when no candidate repairs anything.
`own` is how many CVEs of these products affect the advised version for certain (after the walk); `own_urgent` how many
of those are P1+ or P1 at the options of this request. For a "later than" advice both are judged at the next real
version, or null when the data names none.
`near` is the same answer, but only candidates in the version line of the system's own `version`: three numbers for a
four number build (a Windows 10.0.26100.x), two otherwise, one for a lone major. So a person on 8.0 is told about the
8.0 line, not about a jump to 8.4; its walk stays inside that line, and its next real version stays in that line too,
so past the end of the line its `own` is null. null without a version, without a candidate in the line, when it would
repair nothing, or when it equals the `update`.
`version_form` is "unknown" when the system's version is in a form these products' data does not use (a Windows build
number where the rows hold `10.0.x`, an Exchange `15.2` where the rows hold the full build): every CVE of such a product
is then a maybe and `version_example` shows the form the data uses, with `version_where` (the product's `where`) telling where that version is found.
"ok" otherwise, and always when no version was given.
A version that is a model number answers as a version that fits no declared form: every CVE of the system, the `see` ones as they are capped, is a maybe (reason `version`), `version_form` is "unknown", `version_example` and `version_where` are null unless a declared form gives them, and there is no update and no near.
A text is a model number when, trimmed and without a leading `v`, it is ONE number of 2 to 6 digits, with at most two letters directly behind it and at most `-` and one letter after that (`60F`, `9300`, `410`, `2000s`, `5506-x`; a dot, a second number or other signs, and a bare year from 1990 to 2100, make it a version), and over `known`, the biggest first number of the `version`, `start` and `end` texts of the rows of the system's normal products (the joined groups widen them; the `see` rows do not count), its first number is more than twice `known` and at least 20 above it.
The rule is off for the system when the version fits a version form (`versions.starts`) one of its products declares.
`version_used` is the version that was judged when it is not the one given: `22631.3000`, as `winver` shows it, is judged as
`10.0.22631.3000`. null when the version was judged as given.
`unknown_products` lists ids that were asked for and that neither the snapshot's CVEs nor their joined group knows. `not_affected` counts CVEs of these products that do not apply to this version.
`without_products` counts CVEs without product data; a lookup cannot find them. Rejected CVEs are left out.
More than 30,000 different CVEs give 422 `too_many_results`, naming the systems with the most CVEs so the page can say which one to
remove; a list is never cut.

## GET /cves/{id}
A Result plus `description`, `modified` and an `extra` with every plugin metric known for this CVE; accepts the same three options as query
parameters. 404 when unknown, 422 when malformed.

## /data/ (the data files)
With `THREAT_EXPORT` on (the default with `start.py`, off for the plain server), the server writes the export to `<data>/files/` after every good refresh and serves it here, read-only, `GET` and `HEAD`; a snapshot without an export at the start is exported in the background, the page answers meanwhile:

- `GET /data/index.json`: the map of the set, `Cache-Control: no-cache`, revalidated with its `ETag` (304 on a match).
- `GET /data/<name>` for every file of the set with a hash in its name that the index (or the index of the generation before, kept a day for open pages) lists: `Cache-Control: public, max-age=31536000, immutable`.
- A file over 1 KB is sent from the `.gz` sidecar the export writes beside it, with `Content-Encoding: gzip` and `Vary: Accept-Encoding`, when the browser accepts it; the sidecar is never served by name.
- Everything else is 404 `not_found` with `Cache-Control: no-store`: no listing, the plain names (`cases.json`, `index.prev.json`) are not served, and no path leaves the folder (`..`, encoded, absolute, drive letters, symbolic links).

The files themselves, their layouts and the rules a page follows: `docs/data-files.md`.

## Errors
`{"error": {"code": "too_many_cves", "message": "…"}}`, codes: `validation` 422,
`too_many_results` 422, `too_many_cves` 413, `body_too_large` 413 (over 1 MiB), `not_found` 404,
`method_not_allowed` 405, `no_data` 503, `internal` 500 (never with exception text).
`invalid_host` 403: the request's Host name is not one the server serves
(only 127.0.0.1, localhost, [::1], the bind address and `THREAT_ALLOWED_HOSTS`,
any port); a missing or malformed Host gets it too, and the Host value is never
echoed back.
