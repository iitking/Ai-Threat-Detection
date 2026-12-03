"""
©AngelaMos | 2026
mitre.py

MITRE ATT&CK technique mapping for detected rule matches

Maps each rule name from the detection engine to one or more
MITRE ATT&CK techniques. get_mitre_techniques returns a
deduplicated list of technique dicts for a given set of
matched rule names. get_primary_tactic returns the highest-
priority tactic name from matched rules based on a fixed
severity ordering

Connects to:
  core/detection/rules        - source of rule names
  services/threat_service     - called during event creation
  models/threat_event         - stored in mitre_techniques
  schemas/threats             - serialized via MITRETechnique
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# MITRE ATT&CK technique definitions
# ---------------------------------------------------------------------------

_T = dict[str, str]

_TECHNIQUES: dict[str, _T] = {
    "T1190": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1059": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1059.007": {
        "technique_id": "T1059.007",
        "technique_name": "JavaScript",
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "url": "https://attack.mitre.org/techniques/T1059/007/",
    },
    "T1005": {
        "technique_id": "T1005",
        "technique_name": "Data from Local System",
        "tactic": "Collection",
        "tactic_id": "TA0009",
        "url": "https://attack.mitre.org/techniques/T1005/",
    },
    "T1090": {
        "technique_id": "T1090",
        "technique_name": "Proxy",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "url": "https://attack.mitre.org/techniques/T1090/",
    },
    "T1565": {
        "technique_id": "T1565",
        "technique_name": "Data Manipulation",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "url": "https://attack.mitre.org/techniques/T1565/",
    },
    "T1083": {
        "technique_id": "T1083",
        "technique_name": "File and Directory Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "url": "https://attack.mitre.org/techniques/T1083/",
    },
    "T1598": {
        "technique_id": "T1598",
        "technique_name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "tactic_id": "TA0043",
        "url": "https://attack.mitre.org/techniques/T1598/",
    },
    "T1027": {
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "url": "https://attack.mitre.org/techniques/T1027/",
    },
    "T1595": {
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
        "tactic": "Reconnaissance",
        "tactic_id": "TA0043",
        "url": "https://attack.mitre.org/techniques/T1595/",
    },
    "T1498": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "tactic_id": "TA0040",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
}

# ---------------------------------------------------------------------------
# Rule → technique ID(s) mapping
# ---------------------------------------------------------------------------

_RULE_TO_TECHNIQUE_IDS: dict[str, list[str]] = {
    "LOG4SHELL":        ["T1190"],
    "COMMAND_INJECTION": ["T1059"],
    "SQL_INJECTION":    ["T1190", "T1005"],
    "XXE_INJECTION":    ["T1190"],
    "XSS":              ["T1059.007"],
    "FILE_INCLUSION":   ["T1190"],
    "SSRF":             ["T1090"],
    "CRLF_INJECTION":   ["T1565"],
    "PATH_TRAVERSAL":   ["T1083"],
    "OPEN_REDIRECT":    ["T1598"],
    "DOUBLE_ENCODING":  ["T1027"],
    "SCANNER_UA":       ["T1595"],
    "RATE_ANOMALY":     ["T1498"],
    "HIGH_ERROR_RATE":  ["T1110"],
}

# ---------------------------------------------------------------------------
# Tactic priority order (index 0 = highest priority)
# ---------------------------------------------------------------------------

_TACTIC_PRIORITY: list[str] = [
    "Execution",
    "Initial Access",
    "Defense Evasion",
    "Credential Access",
    "Collection",
    "Command and Control",
    "Discovery",
    "Impact",
    "Reconnaissance",
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def get_mitre_techniques(matched_rules: list[str]) -> list[dict]:
    """
    Return deduplicated MITRE ATT&CK technique dicts for matched rules.

    Parameters
    ----------
    matched_rules:
        Rule names as produced by the detection engine (e.g. ``["LOG4SHELL",
        "SQL_INJECTION"]``).

    Returns
    -------
    list[dict]
        A list of technique dicts, each containing ``technique_id``,
        ``technique_name``, ``tactic``, ``tactic_id``, and ``url``.
        Techniques are deduplicated by ``technique_id``; ordering follows
        first-seen insertion order across the supplied rules.
    """
    seen: set[str] = set()
    result: list[dict] = []

    for rule in matched_rules:
        for tid in _RULE_TO_TECHNIQUE_IDS.get(rule, []):
            if tid not in seen:
                seen.add(tid)
                technique = _TECHNIQUES.get(tid)
                if technique:
                    result.append(dict(technique))

    return result


def get_primary_tactic(matched_rules: list[str]) -> str | None:
    """
    Return the most severe/relevant tactic from matched rules.

    Tactic priority (highest first):
        Execution > Initial Access > Defense Evasion > Credential Access >
        Collection > Command and Control > Discovery > Impact > Reconnaissance

    Parameters
    ----------
    matched_rules:
        Rule names as produced by the detection engine.

    Returns
    -------
    str | None
        The highest-priority tactic name, or ``None`` if no rules map to a
        known technique.
    """
    techniques = get_mitre_techniques(matched_rules)
    if not techniques:
        return None

    tactics_present = {t["tactic"] for t in techniques}

    for tactic in _TACTIC_PRIORITY:
        if tactic in tactics_present:
            return tactic

    # Fallback: return whatever tactic appeared first
    return techniques[0]["tactic"]
