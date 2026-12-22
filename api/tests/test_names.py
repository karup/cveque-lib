"""The rename (task 25): the old names live only in the allowed places.

Every tracked file is scanned for the names before the rename; a hit
outside the list below is a failure. The list is the whole policy: each
entry is a place with its reason, and a stale entry (a place without the
names any more) fails too, so the list cannot grow quietly.
"""

import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# The names before the rename: the two packages, in their import and
# distribution forms, and the product name. The core's names
# (CVE_Prioritizer, cve_prioritizer, cve-prioritizer) are NOT old names:
# the core is the fork of the original project and keeps them.
OLD_NAMES = (
    "cve_prioritizer_lib",
    "cve_prioritizer_serve",
    "cve-prioritizer-lib",
    "cve-prioritizer-serve",
    "CVE Prioritizer",
)

# The places an old name may live in, each with its reason (task rule 8).
ALLOWED = {
    "CHANGELOG.md": "history entries keep the names of their time, and "
                    "the rename entry names what changed",
    "REVIEWS.md": "history entries keep the names of their time",
    "README.md": "GitHub addresses and repository folder paths (rule 2); "
                 "the lead renames them later",
    "CONTRIBUTING.md": "the repository folder path in the setup snippet "
                       "(rule 2)",
    "lib/pyproject.toml": "the GitHub URLs stay (rule 2)",
    "api/pyproject.toml": "the GitHub URLs stay (rule 2)",
    ".github/workflows/test.yml": "repository folder paths on CI (rule 2); "
                                  "the lead renames the folder later",
    "start.py": "the site candidates and the old-package migration name "
                "the old names (rules 3 and 6)",
    "api/tests/test_start.py": "the migration tests name the old packages "
                               "(rule 6)",
    "api/tests/test_names.py": "the test itself names what it looks for",
}


def tracked_files():
    """Every file git tracks, by its repo-relative path."""
    result = subprocess.run(
        ["git", "ls-files"], cwd=REPO, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    return [line for line in result.stdout.splitlines() if line]


def _text_of(rel):
    try:
        return (REPO / rel).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def test_old_names_live_only_in_the_allowed_places():
    problems = []
    for rel in tracked_files():
        if rel in ALLOWED:
            continue  # the whole file is allowed, with its reason
        text = _text_of(rel)
        for name in OLD_NAMES:
            if name in text:
                problems.append(f"{rel}: {name}")
    assert not problems, (
        "old names outside the allowed places; remove them, or add the "
        "place to the list with its reason: " + "; ".join(problems)
    )


def test_the_allowed_list_has_no_stale_entries():
    stale = [rel for rel in ALLOWED
             if not any(name in _text_of(rel) for name in OLD_NAMES)]
    assert not stale, (
        "allowed places without the old names any more: drop them from "
        "the list: " + "; ".join(stale)
    )
