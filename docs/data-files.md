# The data files

The export is the whole snapshot and the environment data as plain static
files, so a web page can rank a list of CVEs and look up products with no
server. It is the same data the API serves, in another form:

    lib.export("out")                          # from Python
    python -m cveque_lib export out   # from the command line

This document describes every file of the set. It is complete on its own:
the priority rules and the version comparison rules are here in full, and
`cases.json` carries 4,119 test cases with their expected answers, so the
rules can be implemented and checked without reading any Python.

Guarantees the export keeps:

- Every binary file starts with a format number and is written little
  endian, without compression of our own; the web server compresses.
- File names carry a hash of the content (the first 16 hex characters of
  the sha256); `index.json` does not, and lists every other file.
- The files always hold the default thresholds (`cvss_threshold` 6.0,
  `epss_threshold` 0.2, `cvss_version` 3), whatever the operator's
  `THREAT_*` settings are. A page works out other thresholds itself, with
  the rules and the cases below.
- Only public data: no path, no setting, no name of the machine in any
  file, and never anything a user asked. The records and the values come
  from the snapshot by kind and by metric id; nothing names a plugin.
- Only public sources: a source's manifest carries `"public": true` for
  the plugins that ship with the server, and false (or nothing, for an
  older manifest) for the plugins from others. The export takes only the
  public sources, in every file it writes: the sources file, the `extra`
  values and the `records` of the c/ parts hold none of the others' names,
  labels or values. The local API still shows every source.
- The set is written to a temporary folder beside the target and swapped
  in; an old set is kept for one day, so open pages go on working.
- Before a set goes out, 2,000 random rows are read back from the written
  files and must give the same fields as the library scores for those
  ids ("A Result from the files" below); the export stops with an error
  when one does not, rather than publish files that disagree with the API.

## The files

    out/index.json                  the map of the set: format, dates, counts,
                                    the fixed defaults, and every file with
                                    its size and sha256
    out/scores.<hash>.bin           every CVE, one row each, by columns
    out/weakness.<hash>.bin         the CWE number per CVE, in the same order
    out/names.<hash>.txt            the different vendor/product pairs, one
                                    per line, sorted
    out/names.<hash>.bin            the pair of every CVE, by its line number
                                    in names.txt, in the same order
    out/kev.<hash>.json             CISA's list: one entry per KEV CVE
    out/products.<hash>.txt         product id and number of CVEs, one per line
    out/p/<00 to ff>.<hash>.json    version ranges by product, in buckets
    out/c/<000 to nnn>.<hash>.json  details of about 1,000 CVEs each
    out/overview-day.<hash>.json    the answers of the three operations,
    out/overview-week.<hash>.json   unchanged (see "The operation files")
    out/overview-month.<hash>.json
    out/overview-year.<hash>.json
    out/environment.<hash>.json
    out/sources.<hash>.json
    out/cases.json                  test cases for other implementations

`<hash>` is the first 16 hex characters of the sha256 of the file's exact
bytes. `index.json` and `cases.json` keep their plain names, by the task's
file list; every other file carries its hash. The JSON files are written
with compact separators (`,` and `:`, no spaces), as UTF-8, with no
trailing newline. Hashes are over the exact bytes on disk: do not compare
them against re-serialised JSON.

Every file over 1 KB gets a gzip sidecar beside it, `<name>.gz`, level 6:
the file compressed from byte 0, deterministic (no timestamp in the
header). The sidecars are not part of the format and are not listed in
`index.json`; a server that serves the set sends them with
`Content-Encoding: gzip` and `Vary: Accept-Encoding` when the browser
accepts it (the API does, at `/data/`; `docs/api-contract.md`). A file of
1 KB or less has no sidecar.

A page reads `index.json` first. It gives the names of the other files
(their hashes change with the data), so a page never hard-codes a name.

## index.json

    {"format": 2,
     "built_at": "2026-12-22T09:31:45Z",
     "environment_version": "9f2c1e...",
     "epss_date": "2026-12-21",
     "kev_version": "2026.12.18",
     "counts": {"cves": 451456, "epss": 449000, "kev": 1500, "products": 112897, "without_products": 102817},
     "defaults": {"cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3},
     "limits": {"max_cves": 10000},
     "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
     "files": {"scores.ac095655de70470f.bin": {"bytes": 6771908,
                 "sha256": "ac0956...64 hex..."}, ...}}

| key | meaning |
| --- | --- |
| `format` | the format number of the set; 2 today. A reader that expects 2 refuses any other number with a plain sentence. |
| `built_at` | when the snapshot was built, UTC. |
| `environment_version` | the version of the environment data: the sha256 of its canonical JSON, the same text the `environment.<hash>.json` name and the `GET /environment` ETag carry. A server compares it and `built_at` with today's at the start and exports again when either differs, so `/data/` never answers older data than the API. |
| `epss_date` | the date of the EPSS file, `null` when the snapshot has none. |
| `kev_version` | the version of the KEV catalogue, `null` when there is none. |
| `counts` | how many CVEs, EPSS scores, KEV entries and products the set holds; `without_products` is the number of CVEs a lookup cannot find (no product data, not rejected). |
| `defaults` | the thresholds the files hold. Always the defaults, never the operator's settings. |
| `limits` | `max_cves`: the most CVEs one answer may name (10000), as the API's limit. |
| `notice` | the NVD notice, shown with the data. |
| `files` | every file of the set except `index.json`, by name, with its size in bytes and its full sha256. Sorted by name. |

## The columnar binary format

`scores.bin`, `weakness.bin` and `names.bin` are columnar: every column is
one array of the same type, stored one after another. Little endian
throughout. The header of every one of them says the format number 2.

The header, from byte 0:

| offset | size | type | meaning |
| --- | --- | --- | --- |
| 0 | 4 | uint32 | the format number (2) |
| 4 | 4 | uint32 | the row count |
| 8 | 4 | uint32 | the header size in bytes: 12 + 8 per column |
| 12 | 8 per column | two uint32 | the offset table: for every column, its offset from the start of the file and its length in bytes |

The columns start at `header_size` and follow the order of the offset
table. Column *i* holds `length / width` values of its type, where `width`
is the size of the type below.

## scores.bin

One row per CVE of the snapshot, in ascending CVE id order. Eight columns:

| # | column | type | width | meaning |
| --- | --- | --- | --- | --- |
| 0 | year_delta | int32 | 4 | the year minus the previous row's year; row 0 holds the year itself |
| 1 | number_delta | int32 | 4 | the number minus the previous row's number; row 0 holds the number itself |
| 2 | priority | uint8 | 1 | the priority code, at the default thresholds |
| 3 | cvss10 | uint16 | 2 | round(CVSS base score * 10); 0 when there is no score |
| 4 | cvss_version | uint8 | 1 | the version code, 0 when there is no score |
| 5 | epss100000 | uint32 | 4 | EPSS times 100,000, exact; `0xFFFFFFFF` when there is no EPSS score |
| 6 | percentile10000 | uint16 | 2 | EPSS percentile times 10,000, rounded; `0xFFFF` when there is none |
| 7 | flags | uint16 | 2 | the flag bits below |

The deltas can be negative (a new year can carry a smaller number). Row 0
holds absolute values; every other row holds the difference from the row
before it. To rebuild one row, add its deltas to the previous row's:

    year += year_delta
    number += number_delta

### The CVE id

The id is rebuilt from the year and the number:

    text = number >= 10000 ? String(number)
                           : String(number).padStart(4, "0")
    id   = "CVE-" + String(year).padStart(4, "0") + "-" + text

The number part is written with its natural width, except below 10000,
where it is padded to four digits (the contract allows no shorter number
text). The export checks that every id of the snapshot round-trips this
way and stops with an error rather than emit a wrong id; on the real
snapshot (451,456 CVEs, 2026) every id does round-trip. Both the year and
the number are below 2^31.

### The priority codes

| code | priority |
| --- | --- |
| 0 | P1+ |
| 1 | P1 |
| 2 | P2 |
| 3 | P3 |
| 4 | P4 |
| 255 | Unscored |

The codes are in rank order: the smaller the code, the better the CVE.

### The CVSS version codes

| code | version |
| --- | --- |
| 0 | no CVSS score |
| 2 | 2.0 |
| 30 | 3.0 |
| 31 | 3.1 |
| 40 | 4.0 |

The selected CVSS is the one the library picks at the default version (3):
the first metric list in the order V31, V30, V40, V2 that holds a numeric
base score; within a list the NVD source first, then the `Primary` type,
then the highest score. A CVE that only carries a CVSS 2 score keeps
version code 2.

`cvss10` is the score times ten, rounded (halves to even, Python's
`round`). It is 0 both for "no score" and for a real score of 0.0; the
version code and the `NO_SCORE` flag tell the two apart: no score has
version code 0 and the flag set, a score of 0.0 has its version code and
no flag.

### The EPSS values

`epss100000` is the EPSS probability times 100,000, exact: EPSS carries
five decimals, and every score of the real snapshot (431,519 of them,
2026) is an integer at that scale, so nothing is lost. `0xFFFFFFFF`
means "no EPSS score"; a real probability of 1.0 is 100000, so the two
never mix. Dividing back gives the stored value exactly, so a reason
worked out from the files says the same percentage as the API's.

`percentile10000` is the EPSS percentile times 10,000, rounded, halves
to even (Python's `round`). The stored percentiles carry a fifth decimal
too (388,366 of the snapshot's 431,519), so the file's percentile is at
four decimals and can differ from the API's by at most half of 0.0001.
At an exact tie in the fifth decimal (0.91255; the snapshot holds 19,090
of them) the file takes the even side, as the rule says. `0xFFFF` (65535)
means "no percentile".

### The flag bits

| bit | name | meaning |
| --- | --- | --- |
| 1 | KEV | the CVE is in the CISA KEV catalogue |
| 2 | automatable | the fact "can the attack be automated" is true |
| 4 | impact total | the fact "how bad is the impact" is `total` |
| 8 | network | the fact "is the attack on the network" is true |
| 16 | estimated automatable | the automatable fact was estimated, not stored |
| 32 | estimated impact | the impact fact was estimated, not stored |
| 64 | rejected | the CVE status is rejected |
| 128 | no score | no CVSS score was selected |
| 256 | awaiting analysis | the CVE status is "awaiting analysis" |
| 512 | exploit | the fact "is an exploit public" is true |

The four facts come from the CISA decision table: a stored plugin value
wins, and `automatable` and `impact` are estimated from the CVSS vector
when no plugin has a value (that is what the two `estimated` bits say).
`automatable` is AV:N with AC:L, PR:N and UI:N for CVSS 3 and 4 (and not
AT:P for version 4), AV:N with AC:L and Au:N for CVSS 2; `impact` is
`total` when C and I are both the highest band. With no usable vector the
CISA defaults stand in: not automatable, total impact. A rejected CVE gets
no facts at all: its flags hold `rejected` (and `no_score` when it has no
CVSS), nothing else.

The `exploit` bit (512) is the exploit fact, true when CISA or an NVD
reference says an exploit is public. It is never false and never estimated:
a CVE with no known exploit has the bit clear and the fact null, because
nobody can say there is none. It is not part of the decision table and
changes no priority, no order. The format number stays 2, so an old reader
ignores the bit.

The `awaiting analysis` bit is not a fact: it carries the status of the
row, the one the contract allows beyond `ok` and `rejected`. The snapshot
holds exactly the three statuses the format names (the 2026 snapshot:
405,115 `ok`, 26,787 `awaiting analysis`, 19,554 `rejected`), so a row
carries at most one of `rejected` and `awaiting analysis`. A CVE that CISA
lists before NVD publishes it is a row with this bit, without a CVSS score.

### The status of a row

The status of a row is worked out from its flags, in this order:

    rejected (bit 64)  ->  "rejected"
    else awaiting analysis (bit 256)  ->  "awaiting analysis"
    else  ->  "ok"

A page that shows a status reads it from here, not from the c/ parts. The
read-back check below proves the status of every sampled row is the one
the library answers for it.

A page that shows the flags as "estimated" must say so in the UI: the bit
is there for exactly that.

## Ranking a list from the files

The API ranks a scored list by priority, inside P2 the CVEs that CISA calls
automatable with total impact first, then the highest EPSS, then the id.
From the files the same order is:

    sort by (priority code ascending,
             in P2 only: automatable bit set, impact-total bit set and
                 neither estimated bit set, first,
             epss100000 == 0xFFFFFFFF last,
             epss100000 descending,
             id ascending)

`epss100000` is exact, so two CVEs tie on the file's value exactly when
their raw probabilities are equal: the file's order is the API's order,
with no rounding between. (The percentile is rounded, but it never takes
part in the ranking.)

To rank with other thresholds, the page works the priority out itself
from the row's inputs: `kev` is the KEV bit, `attacked` is always false
in the export (see "The priority rules"), `cvss` is `cvss10 / 10` or
`null` when the version code is 0, and `epss` is `epss100000 / 100000` or
`null` when it is `0xFFFFFFFF`. The rules are under "The priority rules".

## A Result from the files

Ranking a list from the files answers one Result per CVE without reading
the c/ parts. The fields, and where each comes from:

| field | from |
| --- | --- |
| `cve`, `priority`, `reason`, `status` | scores.bin and the rules |
| `cvss` | `{"score", "version", "severity", "vector": null, "source": null}`. `score` is `cvss10 / 10`, `version` from its code. severity from the score: version 3 and 4: 0 NONE, below 4 LOW, below 7 MEDIUM, below 9 HIGH, else CRITICAL; version 2: below 4 LOW, below 7 MEDIUM, else HIGH |
| `epss` | `{"score", "percentile"}`, the percentile with four decimals: `score` is `epss100000 / 100000` (exact), `percentile` is `percentile10000 / 10000`, either `null` on `0xFFFFFFFF` / `0xFFFF` |
| `kev` | the entry of kev.json for the CVE, or `null` |
| `vendor`, `product` | the names pair of the row; an empty side is `null` |
| `published`, `cvss.vector`, `cvss.source` | `null` in a list; the c/ part has them when one CVE is opened |

`priority` is the code's name ("P1+", "P1", "P2", "P3", "P4", or
"Unscored" for 255). `reason` is the priority rule worked out from the
row's own inputs (`kev` is the KEV bit, `attacked` is always false, `cvss`
and `epss` as above), so it says the same percentage as the API's, to the
letter. `status` is the status of the row (above).

The export checks this itself on every run: 2,000 random rows are read
back from the written files and must give the same fields as the library
scores for those ids, and the export stops with an error when one does
not. The severity rule is not a guess on the data: it is the stored
severity of every CVE of the real snapshot (451,456, 2026) to the letter,
because the stored severity is worked out from the score the same way.

## weakness.bin

The same columnar format, one uint32 column: the CWE number of each CVE,
0 when the CVE names none. The rows are in the same order as `scores.bin`
(row *i* of both files is the same CVE), so the two files are read
together. The environment view is the only reader; a ranking page does
not need it.

The number is the first run of digits in the weakness fact (`CWE-502`
gives 502); it is 0 when there is no such run or the number does not fit
in 32 bits.

## names.txt and names.bin: vendor and product

`names.txt` holds one line per different (vendor, product) pair:

    vendor<TAB>product\n

sorted by the line text, UTF-8, no header, one line per pair with a
trailing newline. An empty side means null (a CVE that knows a vendor but
no product, or the reverse). Tabs and line ends inside a name become a
space; the real names hold none of either (checked on the 2026 snapshot).
The pairs are the values a Result carries: KEV's `vendorProject` and
`product` win over the CPE-derived ones, falling back to them when the KEV
entry lacks either field. The real snapshot (2026) holds 67,289 different
pairs.

`names.bin` is the columnar format with one uint32 column, one row per row
of scores.bin (row *i* of both files is the same CVE): the line number in
names.txt, from 0. `0xFFFFFFFF` means neither vendor nor product is known
(the 2026 snapshot holds 120,215 such rows). A pair with one side known
is a line with an empty side.

## kev.json: CISA's list

`kev.<hash>.json` holds exactly the CVEs with the KEV bit, by CVE id:

    {"CVE-2021-44228": {"added": "2021-12-10", "due": "2021-12-24",
                        "ransomware": true, "name": "..."}, ...}

the entry is the content of the `kev` of a Result: `added` and `due` are
`YYYY-MM-DD` dates (`due` may be `null`), `ransomware` a bool, `name` a
string. The real snapshot (2026) holds 1,861 entries, the same CVEs the
KEV bit marks in scores.bin. A page that needs the KEV dates of a list
reads this file; the c/ parts carry the same entry (with `vendorProject`
and `product` added) for one CVE opened.

## products.txt

One line per product, sorted by product id:

    <product id>\t<number of CVEs>\n

The product id is `vendor:product` (for example `apache:log4j`). The
count is the number of CVEs the product names; it is for the search box
and the product list, not for a lookup. A product id holding a tab or a
newline is skipped (real ids never hold one).

## The p/ buckets: version ranges

A product's version ranges live in `p/<bucket>.<hash>.json`, where the
bucket is the first two hex characters of the sha1 of the product id
(UTF-8 bytes), lower case:

    bucket = sha1(product_id).hexdigest()[:2]

Every product is in exactly one bucket; a bucket file holds every product
whose sha1 starts with those two characters. The file is one JSON object,
the product id as key, the rows as value:

    {"apache:log4j": [row, row, ...], "f5:nginx": [row, ...], ...}

A row is one `affects` entry, with the columns a lookup judges with:

| field | type | meaning |
| --- | --- | --- |
| `cve` | string | the CVE the row is about |
| `version` | string | the exact version text, or `""`/`"*"` for every version, or `"-"` for none; only used when the row has no range |
| `version_update` | string | the update the version belongs to, `""` when there is none, or `"package"` for a package release (below) |
| `start` | string | the range's lower limit text, `""` when there is none |
| `start_incl` | bool | whether the lower limit belongs to the range |
| `end` | string | the range's upper limit text, `""` when there is none |
| `end_incl` | bool | whether the upper limit belongs to the range |
| `platform` | bool | whether the row is a platform condition |

Rows of one product are ordered by CVE; rows of the same CVE are in no
guaranteed order, so a lookup must merge them, never pick the first.
Rejected CVEs keep their rows here; a lookup leaves them out through the
`rejected` flag of `scores.bin`.

The rows come from NVD's CPE matches. A CVE whose configurations hold no
cpeMatch takes them from the reporter's `affected` field of the same feed
instead, so it is still named; a rejected CVE gets none of those. An old
NVD record (a CVE id below 2018) that names no versions at all, a cpeMatch
with `"*"` as its version, no range and no update, becomes a `"-"` row
("check by hand"), not an every-version one: from 2018 on such a match is
written on purpose, for "all versions, no repair".

A release line is named by its first number. NVD writes
`redhat:enterprise_linux:7.0` to mean Red Hat Enterprise Linux 7,
whatever the minor release, and `debian:debian_linux:12.0` to mean Debian
12. So a cpeMatch of one of these products (redhat:enterprise_linux and
its enterprise_linux_* kinds, debian:debian_linux) with the exact version
`N.0`, no range and no update becomes a row of version `N`: reading "7.0"
as the one release 7.0 would tell a person on 7.9 "not affected" for CVEs
that may be theirs, and the row `N` makes that a "check by hand" maybe.
The long-support kinds that name a minor release on purpose (`_eus`,
`_aus`, `_tus`, `_els`, `_e4s` anywhere in the name) and every other
product (oracle:solaris, microsoft:*, vmware:esxi: there `N.0` is a real
release) keep their `N.0`.

`version_update` is `""` for most rows and carries one more value,
`"package"`. A reporter `affected` entry that would be a single unsure row,
when the CPE it came from names a version (the release in
`cpe:/o:redhat:enterprise_linux:9`, say), becomes a row whose `version` is
that release and whose `version_update` is `"package"`. The word marks the
version as the package release the reporter named, not a software update,
and it keeps the row a maybe: a version of the same release is a maybe
(reason `update`), a version of a different release is outside (`no`). The
word `"package"` is never read as a version number.

NVD files a release two ways: the product itself
(`microsoft:windows_server_2012_r2`) and the general product with the
release as its exact version (`microsoft:windows_server_2012`, version
`r2`). At the end of a refresh, before the products are counted, every row
of the second kind also gets a row under the release product
`<vendor>:<product>_<key(version)>`, and, when the row names an update,
also `<vendor>:<product>_<key(version)>_<key(update)>`; the key is the
text lower case, every run of signs other than a-z, 0-9 and `.` folded to
one `_`, none at the ends. The release product must exist already as a
product; none is ever made. The added row names version `-` ("check by
hand"), carries no range, the same platform, and the update of the row, or
no update when the update was part of the name; it is added only when the
release product has no row of its own for that CVE, because its own rows
are more precise. The rows of the general product stay, and the overview
names a CVE with the products it named before the step.

## Version comparison

`compare_versions(a, b)` gives -1, 0 or 1, or `null` when the two texts
cannot be compared safely. It never raises. Letter case never decides
(`RC1` is `rc1`). Every rule, in order:

1. When either text is not a string: `null`.
2. Trim both texts.
3. When either is `""`, `"*"` or `"-"`: `null` (these name "every
   version" or "none", not a version).
4. When the trimmed texts are equal: `0`.
5. Split each text on the separators `[._+\-~()]` (one or more of them)
   and on stray backslashes; drop empty tokens.
6. When either text has no tokens left: `null`.
7. Pad the shorter token list with `"0"` tokens to the length of the
   longer one.
8. Walk the tokens in order. When the two tokens are the same text, go on.
   Otherwise classify each token:

   | kind | pattern | example |
   | --- | --- | --- |
   | `n` | digits only | `12` |
   | `nm` | digits, 1 to 6 letters, digits | `7p1`, `4rc1`, `0u3` |
   | `nl` | digits then letters | `1rc`, `2a` |
   | `ln` | letters then digits | `rc1`, `x64` |
   | `l` | letters only | `rc`, `beta` |
   | `x` | anything else | `3f2a1b`, `1!` |

   A digit token too long to fit an integer (more than 4300 digits, the
   limit of Python's `int()`) is `x`, not comparable. In JavaScript such
   a token must be treated as `x` too, even though `BigInt` could read
   it. A number with a mark is different: its leading and last numbers are
   read as whole numbers of any length (by the digits themselves, never by
   `int()`), so a very long run of digits neither raises nor turns `x`. A
   token with more parts (`3f2a1b`, a commit) is not `nm`.

   Then, for the two kinds:

   - at least one `nm` and the other `nm`, `n` or `nl`: **only when at
     least one earlier token pair was compared and equal**; as the first
     token it is `null` (another numbering, a Windows `22h2` against
     `10.0.19045`). The leading numbers decide when they differ (`9.7p1` >
     `9.6`, `9.7p1` < `9.8`, `3.4rc1` > `3.3`, `6.0u3` < `6.5`). When the
     leading numbers are equal and both are `nm` with the same letters, the
     last numbers decide (`9.7p1` < `9.7p2`). Everything else is `null`: a
     mark against a whole number or a number with a letter with equal
     leading numbers (`9.7p1` against `9.7`, `3.4rc1` against `3.4`), or
     different marks (`3.4rc1` against `3.4p1`) - nobody knows here whether
     the mark means before or after, and an exact row "9.3, update p1" must
     keep fitting "9.3p1".
   - `n` or `nl` on both sides: compare the numbers; the first that
     differs decides. When the numbers are equal, compare the letter
     parts: an empty letter part (a plain number) is smaller than any
     letters, otherwise the letter parts compare as lower-cased text.
     `1` < `1a`, `1a` < `1b`.
   - `ln` on both sides: the letter parts must be equal, else `null`
     (`rc1` and `beta1` are not comparable); then the numbers decide,
     so `x86` > `x64` (both letter `x`, 86 over 64).
   - anything else: `null`.

9. When every token pair matched: `0`.

So `9` < `10` (a number, not a text), `01` = `1`, `1.0` = `1.0.0`
(padding with `0`), `1.0` < `1.0.1`, `1.0-rc1` < `1.0-rc2`, `9.7p1` >
`9.6`, `v1.0` = `1.0` only after normalisation (below), and `1a` vs
`1b` compares the letters.

### The version the user gave

`normalize_version(value)` gives the text a user typed, or `null`:

- not text: `null`;
- trimmed; empty after trimming: `null`;
- a leading `v` or `V` before a digit is removed (`v1.25.3` is `1.25.3`);
  a lone `v` stays `v`;
- a leading `build` or `version` word is removed (`Build 11305` is
  `11305`).

### Another numbering

Two texts can be comparable and still say nothing about each other: a
build number typed (`11305`) against the version it is a build of
(`11.3`). `other_numbering(text, limit)` is true when one of the two has a
first number below 1000 and at least two numbers, and the other starts
with 1000 or more (a typed text of 1000 or more must be one whole number).
A range with such a limit is judged "maybe" (reason `version`), never "not
affected". `lib/src/cveque_lib/versions.py` holds this rule and the ones of
the update advice (`foreign_numbering`, `same_walk_line`, `fixed_in_line`,
`answer_version`), each with its reason.

## The verdict of one row

`judge(row, version)` answers what one `affects` row says about one
version the user gave (`version` already normalised, `null` when there is
none). The answer is one of three verdicts: `affected`, `maybe` (with a
reason) or `no`. `maybe` never means "drop it": the data cannot decide,
and the page shows it as a maybe.

The rules, in order:

1. `text` is the version trimmed, `null` when empty.
2. `platform` is the row's `platform` as a bool.
3. `update` is the row's `version_update` trimmed; `null` when empty,
   `*` or `-` (those name no update).
4. `start` and `end` are the row's range limits: the text and the
   inclusive bool, or `null` when the text is empty.
5. When the row has a range (`start` or `end`), the range decides and
   the row's `version` field names nothing:
   - no version: the range cannot be checked, so the inside is unknown;
   - otherwise check each limit that exists:
     - the lower limit: the version is at or above it (`>=` when
       inclusive, `>` when exclusive);
     - the upper limit: the version is at or below it (`<=` when
       inclusive, `<` when exclusive);
     - a limit whose text cannot be compared with the version makes that
       limit unknown.
   - one limit already false: outside (`no`);
   - no limit false and one unknown: inside unknown;
   - all limits true: inside.
6. When the row has no range, the `version` field decides:
   - `""` or `"*"`: every version, so inside;
   - `"-"`: no version information at all, so inside unknown;
   - no version from the user: inside unknown;
   - otherwise compare the version with the field: equal means inside; not
     comparable means inside unknown; different means outside, unless one of
     the two is only the beginning of the other, when it is inside unknown.
     "The beginning" is whole numbers token by token: `8.0` is the beginning
     of `8.0.2`, so a row that names `8.0` against `8.0.2` is a maybe, never
     a "no"; `8.0` is not the beginning of `8.01` (the second token differs),
     so that stays a "no". One exception, to avoid noise: when the same CVE
     lists, for the same product name, more precise exact versions in the same line
     (it names `1.2`, `1.2.1` and `1.2.2`), then `1.2.5` is outside, a "no":
     the CVE has said precisely which versions it means. The exact versions
     are kept per product name: the names of one `same` group of `joined`
     count as one product and share one set, and the exact versions of
     another product name say nothing about this one.
7. A range limit that puts the version outside is a maybe, not a "no", when
   the version is only the beginning of that limit and that is what decides
   it: a version `15.0.2000` against a range that starts at `15.0.2000.5` is
   below the start, but `15.0.2000` may be the `15.0.2000` line, so the
   answer is inside unknown. The same when both compare equal: `1.2`
   against "before `1.2.0`". (The version is the beginning of the limit; the
   other way round, a version `8.0.2` past an end `8.0`, is a clear "no".)
8. The fix candidate (`fixed_in`) of the row: the row's upper limit when
   it exists, is exclusive, and compares greater than the version
   (`compare_versions(version, end) == -1`); else `null`.
9. The verdict, in this order:
   - outside: `no` (no reason, no fix);
   - platform: `maybe`, reason `platform`;
   - an update that the version does not end with: `maybe`, reason
     `update` (the version `1.2.3u2` ends with the update `u2`);
   - inside unknown: `maybe`, reason `version`;
   - inside: `affected`.

The reason is set for a maybe only. The fix candidate comes along with
`maybe` and `affected`.

### The patch mark: a version that is "base and patch"

The letter `p` in a version mark always means "patch, after the plain
version": OpenSSH `9.7p1`, sudo `1.9.5p2`, NTP `4.2.8p15`, FreeBSD
`13.2-p4`, Adobe Commerce `2.4.7-p3`. The letters `rc`, `u`, `b`, `sp`,
`r` and the rest keep their meaning. A version is "base and patch" when
it ends in a number, the letter `p` in any case, and a number of at most
9 digits (the same limit holds for the update); the part
before is the base and the number after the `p` is the patch. A token
with more parts (`3f2a1b`) is not of this form, and neither is a mark
whose letters are not `p`.

`judge` reads such a version against a row before the rules above, and
only for the letter `p`. With `base` the part before the `p` and `patch`
the number after it:

- a range whose end equals the base and is excluded ("before 10.6"):
  outside, base+patch comes after the base (`10.6p2`);
- a range whose end equals the base and is included: inside unknown, as
  above;
- a range whose start equals the base, inclusive or excluded: that limit
  is met, base+patch is above the base;
- an exact row (no range) whose `version` equals the base:
  - update `p<n>` or `patch<n>` (any case, leading zeros ignored): the
    same number is inside; the user's patch above the row's is outside;
    the user's patch below it is a maybe, reason `update`, since the row
    can mean "before `p<n+1>`" and a lower patch is then affected, so it
    is never a wrong "no";
  - update `p<n>-<something>` (`p2-rc1`, `p1-beta1`): the user's patch
    above the row's is outside; the same or a lower number is a maybe,
    as above;
  - no update: outside when the same CVE names a patch of this base in an
    exact row of its own (the lookup passes those bases as
    `patched_bases`), else inside unknown, as above;
  - any other update, or a `version` that is not the base: the rules
    above answer, unchanged;
- an exact row whose `version` itself carries the patch (`4.2.8p15`):
  the rules above compare it, the patch rule does not reach it.

A `platform` row stays a maybe unless the patch rule puts it outside.

### Package versions

`2.4.52-1ubuntu4`, `2.4.52-3.el9`, `8.9p1-3ubuntu0.6`: the part from the
first hyphen before a digit on is the number of the package, not of the
program. When the rules above answer `no` for such a version, the row is
judged once more against the version before that hyphen. If that is not a
`no`, the answer is a maybe (reason `update`, or `platform` for a platform
row), with the `fix` and `last` of the whole version: whether the package
holds the repair cannot be known. A row that ends before the
packaged version stays a `no`, and a `past` judgement skips this step. So
does a row whose own `version` or `end` has such a hyphen behind an equal
version ("before 13.1-49.15" for `13.1-51.15`): its maker counts that way,
and the row decides. Behind another version it does not (`7.1-42661` against
"before 7.1.1-42962" is a maybe). The hyphens of a date at the beginning (`2024-10-05`) are none.

### Merging the rows of one CVE

`better(a, b)` picks the better judgement of two for one CVE:

- `affected` beats `maybe`, `maybe` beats `no`;
- of two maybes, when one reason is earlier in the order `platform`,
  `update`, `version`, that judgement wins outright, reason and fix;
- otherwise the verdict and the reason stay and the fix candidate is the
  smaller of the two by `compare_versions`, or the only one there is;
  texts that cannot be compared keep the candidate they already have;
- `last_affected` is the larger one there is, whichever judgement wins. An
  affected CVE with a fix names no `last_affected`.

The version "later than X" of an update is judged as a version just after
X: a limit that compares equal to X lies below it.

All rows of one CVE fold with `better`. No rows at all means
`no`, which is what a CVE with nothing to say about the version is.

## The product lookup from the files

One lookup answers for one system: a list of product ids and one version
text (or none). The whole algorithm:

1. Normalise the version (above).
2. For every product id: the bucket is `sha1(id)[:2]`; load
   `p/<bucket>.<hash>.json` (names from `index.json`) and take the rows
   of that product. A product id the snapshot does not know is reported
   back as unknown.
3. Judge every row of every product with the version; merge the rows of
   one CVE with `better`.
4. Leave the CVEs with the `rejected` flag out everywhere.
5. A CVE is named by the system when its verdict is `affected` or
   `maybe`; every other judged CVE counts as `not_affected`.
6. For each named CVE, take its row from `scores.bin`:
   - `affected`: `{cve, fixed_in, last_affected, repaired_by}`. Exactly one
     of `fixed_in` and `last_affected` is set, the bound of the range that
     matched it, the other `null`; `repaired_by` is filled in step 8.
   - `maybe`: `{cve, why, fixed_in}`.
7. Sort both lists by the ranking key (priority, then EPSS, then id), as
   the API does.
8. The `update` of the system. A CVE is repaired by a version when judging
   that version against every row of the CVE for these products gives `no`;
   a `maybe` there is not a repair. The candidates are the end of every row
   of the affected CVEs that lies above the system's version: an excluding
   end is that version; an inclusive end gives two candidates, that version
   itself and the version just after it (`later_than` true). The walk below
   takes an inclusive end only as the version just after it. A "later than" candidate is judged at the next real
   version the rows of these products name anywhere above it (their
   `version`, `start` and `end` texts, in the same numbering as the
   system's version) too: the answer is the worse of the two judgements
   (the fewer repairs, with its maybes), and a CVE is repaired by it only
   when both say `no`. Without a real version above it the candidate stays
   the "just after" judgement alone. Read the version texts and the
   candidates in plain text order first: of two spellings of one version
   (`4.24.11M`, `4.24.11m`), and of two that cannot be compared, the first
   in that order stands, so every reader gives the same answer. Judge the affected CVEs at each
   candidate and count the repairs; the best is the candidate with the most
   repairs, with equal repairs the fewest maybes, then the lowest version. A
   candidate whose second or a later number is 1000 or more at a place where
   the system's version has a number below 100 (another product's numbering;
   the first number is skipped, so a date-form patch level like Android's
   2024-10-05 is not another product's numbering) is taken only when no
   other candidate repairs at least one CVE. The answer is
   `{"version": best, "later_than": bool, "repairs": n, "maybe": k, "of": m, "own": o, "own_urgent": u}`
   or `null` when no candidate repairs anything; `repairs` + `maybe` is at
   most `of`. `own` is how many CVEs of these products affect the advised
   version for certain, and `own_urgent` how many of those are P1+ or P1
   at the options of the request; for a "later than" answer both are
   judged at the next real version, or `null` when there is none. After
   the best is found the advice walks on in the version line: the CVEs of
   these products that affect the advised version are found; if there are
   any, their own candidates in the version line are taken, the one that
   repairs the most of them moves the answer there when it still repairs
   at least `n` of the affected CVEs with no more maybes, and this repeats
   at most 8 times, stopping when a candidate comes back. The update walk
   reads a version of exactly two numbers one number wide (the first
   number), so PostgreSQL 14.23 walks on to the newest 14.x the data knows.
   After the walk, when the advised version is attacked there (urgent CVEs
   of its own), the advice leaves the line for a version in another line
   that still repairs at least `n` with no more maybes and has fewer urgent
   CVEs of its own. Each affected CVE's `repaired_by.update` is whether the
   final answer repairs it.
   Judging every affected CVE at every candidate is far too slow for a
   company-sized system, so the counting uses a difference array: sort the
   candidates; every row covers a contiguous stretch of them in which it is
   not `no`; join the stretches of one CVE and add them up over the CVEs
   with a difference array, which gives the repairs of every candidate in
   one pass. Only the candidates that reach the most repairs are judged
   again, row by row, to count their maybes and to fill `repaired_by`.
9. The `near` of the system: the same answer, but only candidates in the
   version line of the system's own `version`. The line is three numbers
   for a four number build (a Windows 10.0.26100.x), two otherwise, one
   for a lone major; a candidate is in the line when its first numbers,
   read with that width, equal the version's first numbers. So a person on
   8.0 is told about the 8.0 line, not about a jump to 8.4. The near's
   walk stays inside that line, and the near's next real version (for a
   "later than" candidate) stays in that line too, so past the end of the
   line the near's `own` is `null`. The `near` is
   `null` without a version, without a candidate in the line, when it would
   repair nothing, or when it equals the `update` (after both walks). Each affected CVE's
   `repaired_by.near` is whether the near repairs it.
10. The `version_form` of the system: when a product the system names
    carries a `versions` field (its version forms) and the system's version
    fits none of them, every CVE of that product is a `maybe` (reason
    `version`) and the system answers `version_form: "unknown"` with the
    product's `example` in `version_example` and its `where` in `version_where`. Otherwise `version_form` is
    `"ok"` and `version_example` and `version_where` are `null`. A version that begins with one
    of the `versions.starts` texts is taken as it is; otherwise each
    `versions.add` text is put in front of it and tried again. The version
    judged, and the one the update and the near are advised at, is the
    completed text; the system reports it as `version_used`, `null` when
    it is the same as the version given.
    A version that is a model number answers as a version that fits no
    declared form, whether or not the products declare one: trimmed and
    without a leading `v`, it is ONE number of 2 to 6 digits, with at
    most two letters directly behind it and at most `-` and one letter
    after that
    (`60F`, `9300`, `410`, `2000s`, `5506-x`; a dot, a second number or
    other signs make it a version, `9.0`, `22h2`, `8u351`, `2024-10-05`,
    and so does a bare year from 1990 to 2100, `2023`, while `2000s` with
    its letter is no year), and over `known`, the biggest first number of
    the `version`, `start` and `end` texts of the rows of the system's
    normal products (the joined groups widen them; the `see` rows do not
    count), its first number is more than twice `known` and at least 20
    above it (60 against 8 is a model; 19c against 23, Chrome 170 against
    159 and 30 against 21 are versions). Every CVE of the system, the
    `see` ones as they are capped, is then a `maybe` (reason `version`),
    `version_form` is `"unknown"` with `version_example` and
    `version_where` `null` unless a declared form gives them, and there is
    no update and no near. The rule is off for the system when the version
    fits a version form (`versions.starts`) one of its products declares.

The API answers one system as
`{"ref", "unknown_products", "not_affected", "version_form", "version_example", "version_where", "version_used", "update", "near", "affected", "maybe"}`
and the whole answer also carries the scored results of every named CVE
(the same shape as POST /score, `docs/api-contract.md`). The API bounds
the work of a request: at most 30,000 named CVEs and 2,000,000 judged
rows; a page may bound itself the same way.

## How to answer a lookup from the files

Step by step, for one system (a list of product ids and one version, or
none), with the files of one export. The worked example is nginx 1.25.3,
the product and version the API contract uses.

1. **Find the product.** Read `products.txt` (one line per product,
   `id<TAB>count`). The line of `f5:nginx` says the product exists and
   how many CVEs it names. A product id that is not there is reported
   back as unknown; the lookup goes on with the others.
2. **Find the file.** The bucket is the first two hex characters of the
   sha1 of the product id, lower case: `sha1("f5:nginx")[:2]` is `36`.
   Read `index.json`, find the file that starts with `p/36.` (its name
   carries the hash of the content), and read it. It is one JSON object,
   the product id as key, the rows as value: `{"f5:nginx": [row, ...]}`.
   The file holds every product whose sha1 starts with `36`, so read the
   rows of your product only.
3. **The row format.** A row is one `affects` entry (the table above):
   `version`, `version_update`, `start`, `start_incl`, `end`, `end_incl`,
   `platform`, and the `cve` it is about. The `version` field names an
   exact version (or `""`/`"*"` for every version, `"-"` for none); the
   range (`start`/`end` with their inclusive flags) decides when present.
4. **Judge every row.** With the version the user gave (normalised,
   above), judge each row with the rules of "The verdict of one row".
   The inclusive/exclusive ends: a range's `end` with `end_incl` true
   includes the version at the end; with it false, the version at the end
   is outside. `start` works the same at the lower end.
5. **Merge the rows of one CVE.** A product can have several rows for one
   CVE (different ranges); merge them with `better` (above), never pick
   the first; the merged judgement is the verdict.
6. **Platforms and "maybe".** A row with `platform` true is a maybe
   (reason `platform`), a row with a `version_update` the version does
   not end with is a maybe (reason `update`), a row whose range cannot be
   checked is a maybe (reason `version`). A maybe is never dropped: show
   it. A CVE whose verdict is `no` is not affected.
7. **Rejected CVEs.** Read `scores.bin` (the columnar format above); the
   `rejected` flag bit (64) is set for a rejected CVE. Leave those out
   everywhere: they are not affected, not maybe, not counted.
8. **The priority with other thresholds.** The `priority` code in
   `scores.bin` is at the default thresholds. To rank with other
   thresholds, work the priority out yourself from the row's inputs:
   `kev` is the KEV bit, `attacked` is always false in the export, `cvss`
   is `cvss10 / 10` (or null when the version code is 0), `epss` is
   `epss100000 / 100000` (or null when it is `0xFFFFFFFF`). The rules are
   under "The priority rules".
9. **The facts.** The CISA facts (KEV, automatable, impact, network,
   weakness, exploit) are the flag bits of `scores.bin` and the
   `weakness.bin` file (the CWE number per CVE, 0 for none). The exploit
   fact is bit 512: true when an exploit is public, clear otherwise (it is
   never false). A page that shows the facts reads them from there.
10. **The KEV dates.** The KEV `added` and `due` dates are not in
    `scores.bin`; they are in `kev.json` (one entry per KEV CVE, the
    content of the `kev` of a Result), in the `c/` parts (the `kev` entry
    of each CVE) and in `overview-*.json` (the `kev_added` of each first
    entry). A lookup that needs the dates of a list reads `kev.json`; the
    c/ parts carry them for one CVE opened.
11. **`without_products`.** The count of CVEs the lookup cannot find (no
    product data, not rejected) is `counts.without_products` of
    `index.json`.

**The worked example, nginx 1.25.3.** The system is
`{"ref": "t1", "products": ["f5:nginx"], "version": "1.25.3"}`. The
bucket is `36`; the file holds the rows of `f5:nginx` (703 rows).
Judging them at 1.25.3 gives one affected CVE (CVE-2025-23419, fixed in
1.26.3), two maybes (CVE-2022-41742 and CVE-2022-41741, reason
`version`: their ranges do not name 1.25.3), and 38 not affected. The
`update` is `{"version": "1.26.3", "later_than": false, "repairs": 1,
"maybe": 0, "of": 1, "own": 0, "own_urgent": 0}`: judging CVE-2025-23419's rows at 1.26.3 gives `no`,
so it is repaired, and nothing is a maybe there; no CVE of f5:nginx affects 1.26.3 itself, so `own` is 0 and
`own_urgent` is 0. The `near` is
`null`: 1.26.3 is not in the 1.25 line of 1.25.3, so there is no near.

## The c/ parts: the details of every CVE

`c/<part>.<hash>.json` holds the details of about 1,000 CVEs each, the
parts in ascending CVE id order, `c/000` first. Each part is
`{"cves": [entry, ...]}`. An entry:

| field | meaning |
| --- | --- |
| `cve` | the CVE id |
| `description` | the NVD description, with characters UTF-8 cannot encode replaced |
| `cvss` | the selected CVSS: `{"score", "version", "severity", "vector", "source"}`, or `null` |
| `reason` | the priority reason at the default thresholds (the text below) |
| `kev` | the KEV entry or `null`: `{"added", "due", "ransomware", "name", "vendor_project", "product"}` |
| `extra` | the plugin values of the CVE, from the public sources: `{"<source>.<metric>": value}`, only the metrics that have a value; a flag metric holds a bool, the others their stored value, `null` when unknown |
| `records` | the CVE's records by kind, from the public sources: `{"packages": [[key, value], ...], ...}` |
| `published` | when NVD published the record, as in a Result (`null` when unknown) |
| `vendor` | the vendor of a Result: KEV's `vendorProject` when the KEV entry has one, else the CPE-derived vendor, `null` when neither is known |
| `product` | the same, for the product |

The records are every kind the snapshot holds, today `packages`, from
the public sources: the export reads them by kind and never names a
plugin. The pairs of one kind have no guaranteed order (the API's answer
is the same); treat them as a set. The values and records of a source
that is not public (a plugin from others) are in no file of the set.

`cvss.score` is a number, `cvss.version` is `"2.0"`, `"3.0"`, `"3.1"` or
`"4.0"`, `cvss.severity` the band (`"LOW"`, `"MEDIUM"`, `"HIGH"`,
`"CRITICAL"`, `"NONE"`, or `""`), `cvss.vector` the vector string (may be
`""`), `cvss.source` the rating source (may be `""`).

The KEV entry: `added` and `due` are `YYYY-MM-DD` dates (`due` may be
`null`), `ransomware` a bool, the rest strings.

## The operation files

`overview-day.<hash>.json`, `overview-week.<hash>.json`,
`overview-month.<hash>.json`, `overview-year.<hash>.json`,
`environment.<hash>.json` and
`sources.<hash>.json` hold the answers of those operations, unchanged:
the same bytes the API serves for `GET /overview/day`,
`GET /overview/week`,
`GET /overview/month`, `GET /overview/year`, `GET /environment` and
`GET /sources` (`docs/api-contract.md` describes their shapes). The
sources file is the one exception to "the same bytes": it holds only the
public sources, so when the snapshot also holds a source that is not
public (a plugin from others) the API lists it under `GET /sources` and
the file does not list it.

The top-level keys, for orientation:

- an overview: `period`, `since`, `total`, `unscored`, `counts`,
  `first_total`, `first`, `next_total`, `next`, `dots`;
- the environment: `decision`, `weakness_groups`, `entities`, `products`,
  `parsers`, `layouts`, `places`, `does`, and one key the API does not
  have: `joined` (below);
- the sources: `sources` (built-in first, then plugins by id) and
  `not_loaded`.

Two of those keys carry the product and the box of the first page. Every
entry of an overview's `first` carries `product`: the id of a product the
snapshot's product data names for that CVE (`vendor:product`, as
`POST /lookup` and `GET /products` name it), or null when it names none,
so the page can look the readable name up instead of guessing from it.
Every entry also carries `exploit`, between `kev_added` and `description`:
the exploit fact, true when CISA or an NVD reference says an exploit is
public, else null (never false); it changes no priority. An overview
stored before this key existed (its first entries carry no `exploit` key)
is computed again, in the API and in the export, as the one stored before
the `product` key is. An overview stored before the `next` keys existed
(an answer without a `next` key) is computed again too, even when it has
no first entry; `next` holds the P2 CVEs CISA itself calls automatable
with total impact, at most 40, and a reader that does not know it can
ignore it.
`places` (in `GET /environment` and in the environment file) maps an
entity id to the kinds and jobs of `GET /overview` that can stand in that
entity's box when it has no product yet: for every entity, its line in
the `boxes` table of `places.json`, else the one kind of its role, else
no key. The page uses it to say "could be yours", never to say a CVE is
there.

### Joined products

NVD files one product under several names (`sudo_project:sudo` and
`todd_miller:sudo`). `joined` of the environment file is `{"version": 1,
"joined": [...]}`, one entry per group:

- `{"id", "same": [names], "cves"}`: the same product. A lookup of any of
  the names reads the rows of all of them, and a search shows them as one
  hit, with `cves` as its count.
- `{"id", "see": [names], "cves"}`: a product whose rows may matter to
  `id`, one way only. A CVE that only a `see` name carries is at most a
  "maybe" (reason `version`).

These groups are the hand-written ones and the ones a rule works out at
every refresh, merged into one list. The rule joins the names that differ
only in signs, in the maker's own name, or in filler words (two keys, one
per name: a maker key and a product key; equal keys, one product), so a
product the records file under a second spelling is found by either name.
The hand-written groups decide first: a name the file already puts in two
`same` groups is never joined by the rule, a `see` id never enters a rule
group, and a pair the file lists under `apart` is never put in one group.
Every id stands once in the list and every name stands in at most one
`same` group, so a reader that refuses a file with either twice takes this
one. The rule adds no group for a name that stands alone, and the
`cves` of a merged group counts the CVEs of all its names once.

A name without rows in the set is skipped. A set without `joined` is read
as one without groups.

## The priority rules

`prioritize(kev, attacked, cvss, epss, cvss_threshold, epss_threshold)`
gives `(priority, reason)`. The rules, in order:

1. `kev` or `attacked` true: **P1+**, even with no scores at all.
   - both: "Listed in CISA KEV: attackers are known to use it, and the
     CVSS vector shows active exploitation"
   - KEV only: "Listed in CISA KEV: attackers are known to use it"
   - attacked only: "CVSS vector shows active exploitation (E:A)"
2. `cvss` or `epss` missing (`null`): **Unscored**, the reason naming
   what is missing: "CVSS score missing", "EPSS score missing" or
   "CVSS and EPSS score missing".
3. Otherwise the ladder, with the two thresholds (a score exactly equal
   to its threshold counts as meeting it; 0.0 is a real score):

   | CVSS | EPSS | priority | reason |
   | --- | --- | --- | --- |
   | meets | meets | P1 | "CVSS {score} meets {threshold} and EPSS {epss%} meets {threshold%}" |
   | meets | below | P2 | "CVSS {score} meets {threshold}, but EPSS {epss%} is below {threshold%}" |
   | below | meets | P3 | "CVSS {score} is below {threshold}, but EPSS {epss%} meets {threshold%}" |
   | below | below | P4 | "CVSS {score} is below {threshold} and EPSS {epss%} is below {threshold%}" |

`attacked` is true only for a CVSS 4.0 vector whose components include
exactly `E:A`. In the export it is always false: the files hold the
default CVSS version 3, and only version-4 vectors count. So a P1+ in
`scores.bin` comes from the KEV bit alone. `cases.json` carries
`attacked: true` cases anyway, for an implementation of the full rule.

The score and the thresholds in a reason are written as Python writes a
float (`str(9.8)` is "9.8"); JavaScript's `String(9.8)` agrees for the
values the data holds.

### The percentage

The EPSS and the EPSS threshold appear as a percentage:

1. below 0.0001: "<0.01%";
2. otherwise the value times 100, formatted to two decimals, trailing
   zeros and a trailing dot stripped, then "%": 0.19 is "19%", 0.1234 is
   "12.34%";
3. a value below 1 whose formatting would be "100" shows ">99.99%", so
   the output never claims certainty.

The two-decimal formatting rounds halves to even on the exact binary
value (Python's `f"{x:.2f}"`). JavaScript's `toFixed` rounds halves up,
so on an exact tie (a value like 0.15625, whose 15.625 sits exactly
between two answers) the two differ by one in the last place. The cases
of `cases.json` are the authority: an implementation that agrees with
every case is right.

## cases.json

Test cases for other implementations: 2,000 priorities, 2,000 version
cases, 300 update cases, the search cases and the search order cases,
each with its input and its expected answer. The expected answers come
from the library that works today, so a correct implementation agrees
with every case.

    {"format": 1, "seed": 27,
     "priorities": {"cvss_threshold": 6.0, "epss_threshold": 0.2,
                    "cases": [...]},
     "versions": {"comparisons": [...], "judgements": [...]},
     "updates": {"cases": [...]},
     "search": {"cases": [...]},
     "search_order": {"cases": [...]}}

- `priorities.cases` (2,000): every case is
  `{"kev", "attacked", "cvss", "epss", "priority", "reason"}`; the
  expected answer is `prioritize(kev, attacked, cvss, epss, 6.0, 0.2)`.
  The first cases are every edge of the thresholds, missing scores and
  KEV (the CVSS around 6.0, the EPSS around 0.2 and around the two
  percent edges of the reason text, with and without KEV, with and
  without an exploited vector); then real values of the snapshot and
  random constructed ones, chosen with the fixed seed.
- `versions.comparisons` (1,000): every case is
  `{"a", "b", "result"}`, the expected answer
  `compare_versions(a, b)`. The odd ones come first (the texts that must
  not raise and must not answer 0 or 1 by accident), then pairs that
  walk every rule of the comparison, then real version texts of the
  snapshot and random ones.
- `versions.judgements` (1,000): every case is
  `{"version", "row", "verdict", "why", "fixed_in", "last_affected"}`, where `row` is a
  p/ row and `version` the text the user gave (or `null`); the expected
  answer is `judge(row, normalize_version(version))`. The structural
  cases come first (every rule of `judge` and their order), then real
  rows and versions of the snapshot and random ones.
- `updates.cases` (300): every case is
  `{"version", "rows", "update", "near"}`, where `version` is the
  text the user gave (or `null`), `rows` the affects rows of the affected
  CVEs (each a p/ row carrying its own `cve`), and the expected answers
  are `update` and `near`, each
  `{"version", "later_than", "repairs", "maybe", "of", "own", "own_urgent"}` or `null`. They
  come from the new rule: a CVE is repaired by a version when judging that
  version against every one of its rows gives `no`; a `maybe` there is not
  a repair. A "later than" answer is judged at the next real version the
  rows name above it too, the worse of the two judgements; `own` counts
  the CVEs of the case's rows that affect the advised version for certain
  (after the walk), and `own_urgent` is `null` in every case, because the
  cases carry no CVE metadata to score a priority with. The structural
  cases come first (no bound, one bound, a tie, a
  near that equals the update, a near in a different line), then the 13
  products of the update/near table (each over every CPE id the product
  names, merged, at the version the table gives), then real products of
  the snapshot, each with a version picked from the rows' own bounds.
- `search.cases`: every case is one of `{"word", "first"}`,
  `{"word", "any"}` or `{"word", "first": null, "why"}`, where `word` is
  a search-box query. `first` is the id of the first entry the search must
  give; `any` lists ids that must all be among the first 8, for a word
  several products legitimately match (aws, azure, cloud, cisco);
  `first` null with a `why` means the word has no honest answer. The query
  is lower cased, and text in brackets in a name counts as a name of its
  own ("Web filter (WAF)" is found by "waf"). The search matches a name,
  an alias or a tag of an entity or a product: equal, then at the
  beginning, then at the beginning of a whole word inside one, then one
  typing error from five letters on, ranked last. A part inside a word
  never counts, so "ai" is not in "email" and "ad" is not in "load".
  Several words must all match, but they may match in different fields of
  one entry ("git self-hosted"). Within one rank a product whose own name
  or alias is equal to the whole query comes first (the concrete thing a
  person meant, "Active Directory" for "active directory"); then the
  entities, a name before an alias before a tag; then the other products;
  then the name.
- `search_order.cases`: the order of the product search (GET
  /products; the `joined.search` cases answer with the same order), each
  case `{"query", "hits"}`, the first 10 hits of the library for that query.
  A product row matches the query when its vendor or product key holds the
  whole query key, or when it is a maker, or when it is a maker and
  product. The key of a text is its name lower cased, with space, `_` and
  `-` all one space; "%" and "_" in a query are plain characters, never
  wildcards. The rule, in order:

  - The words of a text: its key split at spaces, "&" read as "and", the
    other words with the signs `. , ( ) \` stripped from both ends, and
    the empty words left out.
  - The company words: inc, incorporated, corp, corporation, co, company,
    ltd, limited, llc, gmbh, ag, ab, plc, software, networks, network,
    systems, technologies, technology, labs, communications, foundation,
    group, project.
  - The forms of a list of words: the words glued together (nothing
    between them) and the words glued without their company words at the
    end, at least one word staying. "juniper networks" is both
    "junipernetworks" and "juniper".
  - Maker: the forms of the query and the forms of the vendor's words
    have a text in common. "arista" finds "arista networks", "red hat"
    finds "redhat", "juniper networks" finds "juniper".
  - Maker and product: a cut of the query after any of its words but the
    last, whose glued head (the words before the cut, glued) is one of
    the vendor's forms, and whose rest (the words after the cut, without
    their company words at the front) is not empty. Then the product is
    exact when its glued words are the glued rest ("mikrotik routeros"
    finds "routeros") and part when every word of the rest begins a word
    of the product ("oracle virtualbox" finds "vm virtualbox", "idrac"
    finds "idrac9 firmware"). One exact cut is enough for exact; else one
    part cut is enough for part.

  Every matching row gets the first group that fits ("big" is the row's
  own CVE count at least 10):

  1. big, and the product key equals the query, or maker and product is
     exact;
  2. big, a maker, and one of the three such rows with the most CVEs
     (equal counts: the lower id first);
  3. big, and maker and product is part;
  4. not big, and the product key equals the query, or maker and product
     is exact;
  5. the product key starts with the query, or maker and product is part
     and not big;
  6. the rest.

  Inside a group: most CVEs first, then the id. "Its own" count is the
  number of the row, never the number of a joined group. The order is
  worked out before `limit` cuts, so a maker's products are never cut
  off by many products that start with the word. The names the data
  joins under one name (`same`) are one hit: the group's id, at the best
  place any of its names would have, with `cves` the number of different
  CVEs of the whole group and `also` the other names, only when there
  are some.

The file is deterministic: the same snapshot always gives the same
bytes (the fixed seed, the real values in their stored order).

## How the export is written

For the operator, not the page:

- The target must be new, empty or a set of ours; any other folder is
  refused before anything is written. Files are ours when an index names
  them or when their name is one the export gives (a stem of this document
  and the hash), so a run that was stopped does not lock its folder.
- The set is built in a temporary folder beside the target
  (`<folder>.tmp-<stamp>-<pid>`), then the old `<folder>` is renamed to
  `<folder>.old-<stamp>` and the temporary one renamed in. A page that
  holds the old set open goes on working.
- An old set is kept for one day; the next export deletes the `.old-*`
  and `.tmp-*` siblings older than a day whose content is ours. The age comes from the time
  stamp in the folder name (the stamp the export writes), not from an
  mtime that anything can move; a name without a readable stamp falls
  back to its mtime. Both ways of writing sweep, the swap and the
  in-place one, so an old set is deleted at once or never. A folder that
  cannot be deleted (a file in it is open) keeps its place; the next
  export tries again.
- When the swap cannot happen (a file in place is open), the files are
  written into the old folder one by one, `index.json` last, so a page
  never sees an index without its files.
- The folder the server serves (`<data>/files/`) is written in
  place instead: on Windows a folder with an open file cannot be renamed,
  and a page holds files open while it reads. The new files go in beside
  the old (their names carry the hash, nothing is overwritten), the
  previous `index.json` is kept as `index.prev.json`, `index.json` is
  replaced last, with retries while a reader holds it, and the files that
  neither index names are deleted. A page that opened before the change
  still gets its files: the generation before stays until the export
  after next. A failure leaves the old set in place; the temporary files
  of an interrupted run are deleted, so nothing half-built stays.
- The export fails with a safe message (no path, no data) when the
  snapshot is missing, a CVE id does not fit the format, or a row read
  back from the written files does not give the library's answer; it
  stops rather than emit a wrong file.
- On the real snapshot (451,456 CVEs, 112,897 products, 2026): about 38
  seconds, 736 MB of files (75 MB gzipped), 721 files. The read-back
  check reads 2,000 rows back from the written files and compares them
  with the library's own answers. The task's limits are 60 seconds and
  1 GB.
