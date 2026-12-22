# Security policy

## Supported versions

Only the latest version is supported. No response time is promised;
reports are triaged on a best-effort basis.

## Reporting a vulnerability

Please report security vulnerabilities through GitHub's private
vulnerability reporting (Security advisories) for this repository, not
through public issues, email or chat.

## What is in scope

- The HTTP API: request validation, error responses, and anything that
  could leak data about submitters or the snapshot.
- The refresh job: downloads from NVD, EPSS and CISA, parsing of their
  data, and handling of the local snapshot files.
- Optional static site serving: path handling and the headers applied to
  served files.

## What is out of scope

- Vulnerabilities in the upstream data sources themselves.
- Problems in a reverse proxy or deployment you configure yourself. The
  service has no login and is meant to stay on 127.0.0.1 or behind your
  own access control.
