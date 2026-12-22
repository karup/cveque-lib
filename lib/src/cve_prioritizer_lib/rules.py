"""The priority rules, from the installed core library.

The core (CVE_Prioritizer) installs itself as the package ``scripts``. This
is the only file in the library that imports it, so a later rename of the
core is one line here and nowhere else. The rules themselves are never
reimplemented: ``prioritize``, ``is_attacked`` and ``select_cvss`` come
straight from the core.
"""

from scripts.scoring import is_attacked, prioritize, select_cvss

__all__ = ["is_attacked", "prioritize", "select_cvss"]