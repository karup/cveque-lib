"""
The priority rules.

The rules are those of CVE_Prioritizer by Mario Rojas Chinchilla (BSD
3-Clause, ``LICENSE-CVE_Prioritizer`` beside this file),
<https://github.com/TURROKS/CVE_Prioritizer>, with these differences:
NVD's own score comes first when several sources rate a CVE, a CVE with
only a CVSS 4.0 score is scored too, a missing score gives
"Unscored", and every answer has a reason.
"""

# Metric list keys, in preference order, per requested CVSS version. In
# version-3 mode the V40 list is the fallback for the ~2.5% of CVEs that only
# carry a CVSS 4.0 score; version-4 mode is unchanged.
_METRIC_LISTS = {
    3: ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"),
    4: ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"),
}

# CVSS version string behind each NVD metric list key
_VERSION_BY_KEY = {
    "cvssMetricV40": "4.0",
    "cvssMetricV31": "3.1",
    "cvssMetricV30": "3.0",
    "cvssMetricV2": "2.0",
}

# The source we trust first when several vendors rate the same CVE
_PREFERRED_SOURCE = "nvd@nist.gov"


def severity_for(score, version):
    """
    Map a numeric CVSS score to a severity label.

    Returns "" when score is None. CVSS v2 uses its own banding; every other
    version uses the standard zero-to-ten bands.
    """
    if score is None:
        return ""
    if version == "2.0":
        if score < 4:
            return "LOW"
        if score < 7:
            return "MEDIUM"
        return "HIGH"
    if score == 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


def select_cvss(metrics, cvss_version=3):
    """
    Pick the single CVSS metric to display from an NVD 2.0 "metrics" object.

    Metric lists are tried in preference order for the requested version
    (3 -> V31, V30, V40, V2; 4 -> V40, V31, V30, V2) and the first list holding at
    least one entry with a numeric baseScore wins. The V40 fallback in version-3
    mode keeps CVEs that only carry a CVSS 4.0 score from coming out Unscored;
    is_attacked still only applies when the caller asked for version 4. Within
    a list the NVD source is preferred, then the "Primary" type, then the
    highest score. "source" and "type" may be missing. Returns None when no
    list has a numeric score.
    """
    metrics = metrics or {}

    for key in _METRIC_LISTS.get(cvss_version, _METRIC_LISTS[3]):
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue

        candidates = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cvss_data = entry.get("cvssData")
            if not isinstance(cvss_data, dict):
                continue
            score = cvss_data.get("baseScore")
            if not isinstance(score, (int, float)) or isinstance(score, bool):
                continue
            candidates.append((entry, cvss_data, float(score)))

        if not candidates:
            continue

        def sort_key(candidate):
            entry = candidate[0]
            return (
                entry.get("source") != _PREFERRED_SOURCE,
                entry.get("type") != "Primary",
                -candidate[2],
            )

        entry, cvss_data, score = min(candidates, key=sort_key)
        version = _VERSION_BY_KEY[key]
        severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity") \
            or severity_for(score, version)

        return {
            "key": key,
            "version": version,
            "score": score,
            "severity": severity,
            "vector": cvss_data.get("vectorString") or "",
            "source": entry.get("source", ""),
        }

    return None


def is_attacked(cvss, cvss_version):
    """
    True only for a CVSS 4.0 vector whose metrics include the E:A component.

    The vector is split on "/" so a trailing E:A still matches; the component
    must be exactly "E:A", not a substring of another component. A null or
    missing vectorString counts as "".
    """
    if cvss_version != 4 or not cvss:
        return False
    components = (cvss.get("vector") or "").split("/")
    return "E:A" in components


def _format_percent(value):
    """
    Format a 0..1 probability as a percent string with no trailing zeros.

    Values below 0.01% show as "<0.01%", and a value under 1 that would round
    to "100%" shows as ">99.99%" so the output never claims certainty.
    """
    if value < 0.0001:
        return "<0.01%"
    text = f"{value * 100:.2f}".rstrip("0").rstrip(".")
    if value < 1 and text == "100":
        return ">99.99%"
    return text + "%"


def prioritize(kev, attacked, cvss_score, epss, cvss_threshold=6.0, epss_threshold=0.2):
    """
    Return (priority, reason) for one CVE.

    KEV listing or an exploited CVSS 4.0 vector means "P1+" even with no
    scores at all. Without either, a missing CVSS or EPSS score means
    "Unscored". Otherwise the CVSS/EPSS ladder applies; a score exactly equal
    to its threshold counts as meeting it, and 0.0 is a real score. Reasons
    show EPSS as a percentage.
    """
    if kev or attacked:
        if kev and attacked:
            reason = ("Listed in CISA KEV: attackers are known to use it, "
                      "and the CVSS vector shows active exploitation")
        elif kev:
            reason = "Listed in CISA KEV: attackers are known to use it"
        else:
            reason = "CVSS vector shows active exploitation (E:A)"
        return "P1+", reason

    if cvss_score is None or epss is None:
        missing = []
        if cvss_score is None:
            missing.append("CVSS")
        if epss is None:
            missing.append("EPSS")
        return "Unscored", " and ".join(missing) + " score missing"

    cvss_meets = cvss_score >= cvss_threshold
    epss_meets = epss >= epss_threshold
    epss_text = _format_percent(epss)
    threshold_text = _format_percent(epss_threshold)

    if cvss_meets and epss_meets:
        return "P1", f"CVSS {cvss_score} meets {cvss_threshold} and EPSS {epss_text} meets {threshold_text}"
    if cvss_meets:
        return "P2", f"CVSS {cvss_score} meets {cvss_threshold}, but EPSS {epss_text} is below {threshold_text}"
    if epss_meets:
        return "P3", f"CVSS {cvss_score} is below {cvss_threshold}, but EPSS {epss_text} meets {threshold_text}"
    return "P4", f"CVSS {cvss_score} is below {cvss_threshold} and EPSS {epss_text} is below {threshold_text}"

__all__ = ["is_attacked", "prioritize", "select_cvss"]
