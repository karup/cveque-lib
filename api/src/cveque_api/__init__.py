# AGPL-3.0-or-later with an additional term, see LICENSE and NOTICE.
"""Read-only HTTP API over the CVE prioritization library.

The API only passes through: it turns a request into a library call and sends
the library's answer. All the work is in ``cveque_lib``.
"""

__version__ = "0.1.0"