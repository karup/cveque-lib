# API contract, v1

JSON over HTTP, prefix `/api/v1`. Open an issue before proposing a change.
All answers come from the local snapshot, so scoring is synchronous: no job IDs or polling.

## GET /health
`{"status": "ok" | "no_data", "refreshing": bool}`. 200 when data is present, 503 when not.

## GET /meta
    {"built_at": "2026-12-21T08:15:10Z", "epss_date": "2026-12-21", "kev_version": "2026.12.18",
     "cve_count": 330000, "stale": false, "refreshing": false,
     "last_refresh_error": null | "short safe text",
     "limits": {"max_cves": 10000},
     "defaults": {"cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3},
     "notice": "This product uses data from the NVD API but is not endorsed or certified by the NVD."}
`stale` is true when built_at is more than 48 h old.

## POST /score
Request (only `cves` is required):

    {"cves": ["CVE-2021-44228"], "cvss_threshold": 6.0, "epss_threshold": 0.2, "cvss_version": 3}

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
     "vendor": "Apache" | null, "product": "Log4j2" | null}

## GET /cves/{id}
A Result plus `description`, `published`, `modified`; accepts the same three options as query
parameters. 404 when unknown, 422 when malformed.

## Errors
`{"error": {"code": "too_many_cves", "message": "…"}}`, codes: `validation` 422,
`too_many_cves` 413, `body_too_large` 413 (over 1 MiB), `not_found` 404,
`method_not_allowed` 405, `no_data` 503, `internal` 500 (never with exception text).
