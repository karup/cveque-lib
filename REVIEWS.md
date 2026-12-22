# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

## Unreleased: data plugins, 2026-12-21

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

### Checks

- 309 tests pass on Windows with Python 3.13 (the suite had 172 before this feature). The regression tests for the maintainer findings were written first and seen failing: 12 of them failed before the fixes (OverflowError, refused second CSV file, RefreshError on a damaged feed, removed source of an unimportable package plugin, 500 on a surrogate metric, leftover rows of a dropped metric, `no_data` turning `stale`).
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
