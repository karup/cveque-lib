"""CISA assessment and links: extra values from each NVD CVE record.

Reads the SSVC assessment (every key that starts with "ssvcV", newest
timestamp wins), reference tags, the CVSS attack vector and the first
weakness, and works out the exploit-public flag from them (CISA says poc
or active, or a reference is tagged Exploit). From one NVD CVE object
only; it downloads nothing.
"""

import re

from . import Metric, Plugin

# CWE-<number>, but not the "NVD-CWE-..." placeholders.
_CWE_RE = re.compile(r"(?<!NVD-)CWE-(\d+)")

# Known SSVC words; unknown words give no value.
_EXPLOITATION_WORDS = {"none", "poc", "active"}
_AUTOMATABLE_WORDS = {"yes": True, "no": False}
_IMPACT_WORDS = {"partial", "total"}

# Version order 3.1, 3.0, 4.0, 2.0 with the field each uses.
_VECTOR_FIELDS = (
    ("cvssMetricV31", "attackVector"),
    ("cvssMetricV30", "attackVector"),
    ("cvssMetricV40", "attackVector"),
    ("cvssMetricV2", "accessVector"),
)


def _pick_metric_entry(entries):
    """The entry that decides: nvd@nist.gov first, then Primary, then the first."""
    dicts = [entry for entry in entries if isinstance(entry, dict)]
    if not dicts:
        return None
    for entry in dicts:
        if entry.get("source") == "nvd@nist.gov":
            return entry
    for entry in dicts:
        if entry.get("type") == "Primary":
            return entry
    return dicts[0]


class NvdExtraPlugin(Plugin):
    id = "nvd_extra"
    name = "CISA assessment and links"
    description = (
        "CISA SSVC assessment, exploit and patch reference links, attack "
        "vector and first weakness, from the NVD record"
    )
    url = "https://nvd.nist.gov"
    licence = "Public domain"
    # version 2 (task 68): the exploit_public metric is new, so the next
    # refresh works every year out again, even when no feed changed.
    version = 2
    metrics = (
        Metric(
            "exploitation", "Exploitation", "category",
            help="CISA SSVC exploitation status",
            values=(("none", "None known"), ("poc", "Proof of concept"),
                    ("active", "In attacks")),
        ),
        Metric("automatable", "Automatable", "flag",
               help="CISA SSVC automatable assessment", fact="automatable"),
        Metric(
            "impact", "Impact", "category",
            help="CISA SSVC technical impact",
            values=(("partial", "Partial control"), ("total", "Full control")),
            fact="impact",
        ),
        Metric("exploit_link", "Exploit link", "flag",
               help="A reference tagged Exploit"),
        Metric("patch_link", "Patch link", "flag",
               help="A reference tagged Patch"),
        Metric("network", "Network vector", "flag",
               help="The CVSS attack vector is NETWORK", fact="network"),
        Metric("weakness", "Weakness", "text",
               help="The first CWE of the record, e.g. CWE-89",
               fact="weakness"),
        Metric("exploit_public", "Exploit public", "flag",
               help="CISA says poc or active, or a reference tagged Exploit",
               fact="exploit"),
    )

    def nvd_values(self, cve):
        values = {}
        if not isinstance(cve, dict):
            return values
        self._ssvc_values(cve, values)
        self._reference_values(cve, values)
        self._network_value(cve, values)
        self._weakness_value(cve, values)
        self._exploit_public_value(values)
        return values

    # ---- SSVC ---------------------------------------------------------

    def _ssvc_values(self, cve, values):
        # the assessment lives inside the metrics object: metrics.ssvcV203
        # (and whatever ssvcV keys appear there later)
        metrics = cve.get("metrics")
        if not isinstance(metrics, dict):
            return
        best = None
        best_timestamp = None
        for key, entries in metrics.items():
            if not key.startswith("ssvcV") or not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                data = entry.get("ssvcData")
                if not isinstance(data, dict):
                    continue
                timestamp = data.get("timestamp")
                if (
                    isinstance(timestamp, str)
                    and (best_timestamp is None or timestamp > best_timestamp)
                ):
                    best, best_timestamp = data, timestamp
        if best is None:
            return
        options = best.get("options")
        if not isinstance(options, list):
            return
        for option in options:
            if not isinstance(option, dict):
                continue
            word = option.get("exploitation")
            if isinstance(word, str) and word.strip().lower() in _EXPLOITATION_WORDS:
                values["exploitation"] = word.strip().lower()
            word = option.get("automatable")
            if isinstance(word, str) and word.strip().lower() in _AUTOMATABLE_WORDS:
                values["automatable"] = _AUTOMATABLE_WORDS[word.strip().lower()]
            word = option.get("technicalImpact")
            if isinstance(word, str) and word.strip().lower() in _IMPACT_WORDS:
                values["impact"] = word.strip().lower()

    # ---- reference tags ------------------------------------------------

    def _reference_values(self, cve, values):
        references = cve.get("references")
        if not isinstance(references, list):
            return
        exploit = False
        patch = False
        for reference in references:
            if not isinstance(reference, dict):
                continue
            tags = reference.get("tags")
            if not isinstance(tags, list):
                continue
            for tag in tags:
                if not isinstance(tag, str):
                    continue
                lowered = tag.strip().lower()
                if lowered == "exploit":
                    exploit = True
                elif lowered == "patch":
                    patch = True
        # flags are only stored when true
        if exploit:
            values["exploit_link"] = True
        if patch:
            values["patch_link"] = True

    # ---- attack vector -------------------------------------------------

    def _network_value(self, cve, values):
        metrics = cve.get("metrics")
        if not isinstance(metrics, dict):
            return
        for key, field in _VECTOR_FIELDS:
            entries = metrics.get(key)
            if not isinstance(entries, list):
                continue
            entry = _pick_metric_entry(entries)
            if entry is None:
                continue
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            vector = data.get(field)
            if not isinstance(vector, str):
                continue
            values["network"] = vector.strip().upper() == "NETWORK"
            return
        # no usable CVSS entry: no value

    # ---- weakness ------------------------------------------------------

    def _weakness_value(self, cve, values):
        weaknesses = cve.get("weaknesses")
        if not isinstance(weaknesses, list):
            return
        ordered = sorted(
            (entry for entry in weaknesses if isinstance(entry, dict)),
            key=lambda entry: 0 if entry.get("type") == "Primary" else 1,
        )
        for entry in ordered:
            descriptions = entry.get("description")
            if not isinstance(descriptions, list):
                continue
            for description in descriptions:
                if not isinstance(description, dict):
                    continue
                text = description.get("value")
                if not isinstance(text, str):
                    continue
                match = _CWE_RE.search(text)
                if match is not None:
                    values["weakness"] = f"CWE-{match.group(1)}"
                    return

    # ---- exploit public ------------------------------------------------

    def _exploit_public_value(self, values):
        """exploit_public: true when an exploit is public, from the values
        already worked out: the CISA exploitation is poc or active, or a
        reference is tagged Exploit. Never false: with neither, no value is
        stored, because nobody can say there is none."""
        exploitation = values.get("exploitation")
        if exploitation in ("poc", "active") or values.get("exploit_link"):
            values["exploit_public"] = True
