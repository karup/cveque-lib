# Reviews

Every feature gets a product, a security and a code review before release. Findings and results are kept here.
The reviews below were AI-assisted: independent first and final passes, then a maintainer check of each finding and fix.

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
