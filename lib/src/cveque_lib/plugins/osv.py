"""OSV package names: which package a CVE affects, in which ecosystem.

Downloads the per-ecosystem vulnerability dumps from osv.dev (osv.dev, the
GitHub advisories under CC-BY 4.0), one ecosystem at a time, at most once
in 7 days (refresh_hours) and only when the ETag changed. The zip is read
entry by entry, never unpacked to disk. A failed download keeps that
ecosystem's last good file; without one the plugin fails and its old data
stays, like every plugin.

Entries starting with "MAL-" (harmful packages, no CVE) are skipped by
name, withdrawn entries are skipped, and one entry over ENTRY_MAX_BYTES or
more than ENTRY_MAX_COUNT entries stops the plugin with a safe error.

Every download is checked before it replaces the good one (task 36): a
damaged zip (an error page, a cut transfer) fails the check, the last
good file and its ETag stay, and the plugin fails with its old data.
"""

import json
import zipfile

from . import Plugin
from .runner import PluginRunError

URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

# The ecosystems the dumps are downloaded for, in the task's order.
ECOSYSTEMS = (
    "npm", "PyPI", "Maven", "Go", "Packagist", "RubyGems", "NuGet",
    "crates.io",
)

ENTRY_MAX_BYTES = 20 * 1024 * 1024  # one entry over this: stop
ENTRY_MAX_COUNT = 1_000_000  # more entries than this: stop


def check_zip(path):
    """The download check (task 36): a readable zip whose entry list can
    be read. A damaged download fails it before the file replaces the
    good one and before the ETag is stored."""
    with zipfile.ZipFile(path) as archive:
        archive.infolist()


def _cve_ids(entry):
    """The CVE ids of one OSV entry: its own id and its aliases, when they
    start with "CVE-"; deduplicated, in order. An entry without one gives
    an empty list (nothing to store it under)."""
    ids = []
    seen = set()
    candidates = [entry.get("id")]
    aliases = entry.get("aliases")
    if isinstance(aliases, (list, tuple)):
        candidates.extend(aliases)
    for raw in candidates:
        if isinstance(raw, str) and raw.startswith("CVE-") and raw not in seen:
            seen.add(raw)
            ids.append(raw)
    return ids


class OsvPlugin(Plugin):
    id = "osv"
    name = "OSV package names"
    description = (
        "The package a CVE affects and its ecosystem, from the OSV "
        "vulnerability dumps"
    )
    url = "https://osv.dev"
    licence = "CC-BY 4.0"
    version = 1
    metrics = ()  # records only
    records = ("packages",)
    refresh_hours = 168  # at most once in 7 days

    def record_rows(self, ctx):
        for ecosystem in ECOSYSTEMS:
            yield from self._ecosystem_records(ctx, ecosystem)

    def _ecosystem_records(self, ctx, ecosystem):
        """One ecosystem: download (ETag, last good file kept, the zip
        checked before it replaces the good one), then read the zip entry
        by entry and yield the package records."""
        url = URL.format(ecosystem=ecosystem)
        # keep_on_error: a failed download keeps this ecosystem's last good
        # file; without one the SourceError goes out and the runner keeps
        # the plugin's old data. A failed check is not kept over: the
        # plugin fails and its status says so (task 36).
        path = ctx.download(
            url, name=f"{ecosystem}-all.zip", etag=True, keep_on_error=True,
            check=check_zip,
        )
        unreadable = 0
        without_cve = 0
        count = 0
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                count += 1
                if count > ENTRY_MAX_COUNT:
                    raise PluginRunError(
                        f"more than {ENTRY_MAX_COUNT} entries in {ecosystem}"
                    )
                if info.is_dir():
                    continue
                if info.filename.startswith("MAL-"):
                    continue  # harmful packages, no CVE: skipped by name
                if info.file_size > ENTRY_MAX_BYTES:
                    raise PluginRunError(
                        f"entry over {ENTRY_MAX_BYTES} bytes in {ecosystem}"
                    )
                try:
                    with archive.open(info) as handle:
                        data = handle.read(ENTRY_MAX_BYTES + 1)
                except Exception:  # noqa: BLE001 - one unreadable entry is
                    # skipped and counted, never fatal (a corrupt zip
                    # raises out of the ZipFile constructor above)
                    unreadable += 1
                    continue
                if len(data) > ENTRY_MAX_BYTES:
                    raise PluginRunError(
                        f"entry over {ENTRY_MAX_BYTES} bytes in {ecosystem}"
                    )
                try:
                    entry = json.loads(data)  # a ValueError covers bad UTF-8
                except ValueError:
                    unreadable += 1
                    continue
                if not isinstance(entry, dict):
                    unreadable += 1
                    continue
                if entry.get("withdrawn"):
                    continue
                entry_id = entry.get("id")
                if isinstance(entry_id, str) and entry_id.startswith("MAL-"):
                    continue
                cves = _cve_ids(entry)
                if not cves:
                    without_cve += 1
                    continue
                affected = entry.get("affected")
                if not isinstance(affected, (list, tuple)):
                    affected = ()
                for item in affected:
                    if not isinstance(item, dict):
                        continue
                    package = item.get("package")
                    if not isinstance(package, dict):
                        continue
                    name = package.get("name")
                    eco = package.get("ecosystem")
                    if not isinstance(name, str) or not isinstance(eco, str):
                        continue
                    for cve in cves:
                        # key = the ecosystem, value = the package name
                        yield "packages", cve, eco, name
        ctx.log(
            f"osv {ecosystem}: {count} entries, {unreadable} unreadable, "
            f"{without_cve} without a CVE"
        )
