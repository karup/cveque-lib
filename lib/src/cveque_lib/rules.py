"""
The priority rules, imported from CVE_Prioritizer.

They are those of CVE_Prioritizer by Mario Rojas Chinchilla (BSD
3-Clause), <https://github.com/TURROKS/CVE_Prioritizer>. This library
uses our fork, <https://github.com/karup/CVE_Prioritizer>, at the commit
named in ``requirements-core.txt``. The fork differs in four things:
NVD's own score comes first when several sources rate a CVE, a CVE with
only a CVSS 4.0 score is scored too, a missing score gives "Unscored",
and every answer has a reason.

The module is ``scripts.scoring`` because the original names its package
``scripts``; it needs nothing but the standard library. No other file of
this library imports the fork.
"""

from scripts.scoring import is_attacked, prioritize, select_cvss

__all__ = ["is_attacked", "prioritize", "select_cvss"]
