"""Metasploit module counts: how many db entries name each CVE.

Downloads the module metadata once per refresh and counts, per CVE id, how
many entries list it under "references".
"""

import ijson

from . import Metric, Plugin

URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/"
    "master/db/modules_metadata_base.json"
)


class MetasploitPlugin(Plugin):
    id = "metasploit"
    name = "Metasploit modules"
    description = "How many Metasploit modules name the CVE"
    url = URL
    licence = "BSD 3-Clause"
    version = 1
    metrics = (
        Metric("modules", "Metasploit modules", "number",
               help="Metasploit modules that name this CVE"),
    )

    def rows(self, ctx):
        path = ctx.download(URL)
        counts = {}
        # stream the (large) json object; never hold it all in memory twice
        with open(path, "rb") as handle:
            for _name, entry in ijson.kvitems(handle, ""):
                if not isinstance(entry, dict):
                    continue
                references = entry.get("references")
                if not isinstance(references, list):
                    continue
                for reference in references:
                    if isinstance(reference, str) and reference.startswith("CVE-"):
                        counts[reference] = counts.get(reference, 0) + 1
        ctx.log(f"metasploit: {len(counts)} CVE ids named")
        for cve_id in sorted(counts):
            yield cve_id, {"modules": counts[cve_id]}
