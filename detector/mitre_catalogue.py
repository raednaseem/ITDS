"""
detector/mitre_catalogue.py
────────────────────────────
Verified MITRE ATT&CK reference data.

WHY THIS EXISTS
───────────────
Technique metadata (IDs, official names, tactics, URLs) is reference
data, not something a language model should recall from memory. Small
models exhibit unreliable recall over large taxonomies — during testing
llama-3.1-8b-instant labelled T1057 as "Network Service Scanning"
(it is Process Discovery) and assigned the Discovery tactic techniques
to "Reconnaissance" (a PRE-ATT&CK tactic).

Supplying verified metadata at inference time and letting the model
reason over it — rather than recall it — is standard retrieval-augmented
generation practice, and mirrors how commercial SIEM/EDR platforms ship
a local ATT&CK reference set rather than deriving it at runtime.

The catalogue is DECLARATIVE: extending technique coverage means adding
data here, not writing detection logic.

Source: https://attack.mitre.org (Enterprise ATT&CK)
"""

# ── Technique reference data ─────────────────────────────────────
CATALOGUE = {
    "T1003": {
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials to obtain "
                       "account login and credential material, normally in the "
                       "form of a hash or a clear text password.",
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to access credential material "
                       "stored in the process memory of the Local Security "
                       "Authority Subsystem Service (LSASS).",
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may look for details about the network "
                       "configuration and settings, such as IP and/or MAC "
                       "addresses, of systems they access.",
    },
    "T1018": {
        "name": "Remote System Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of other "
                       "systems by IP address, hostname, or other logical "
                       "identifier on a network.",
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use valid accounts to log into a "
                       "service that accepts remote connections, such as "
                       "telnet, SSH, and VNC.",
    },
    "T1033": {
        "name": "System Owner/User Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to identify the primary user, "
                       "currently logged in user, or set of users that commonly "
                       "use a system.",
    },
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "description": "Adversaries may abuse the Windows Task Scheduler to "
                       "perform task scheduling for initial or recurring "
                       "execution of malicious code.",
    },
    "T1057": {
        "name": "Process Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get information about "
                       "running processes on a system, which may inform "
                       "follow-on behaviours.",
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts "
                       "for execution, often using encoded or obfuscated "
                       "commands to evade detection.",
    },
    "T1070.001": {
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": "Adversaries may clear Windows Event Logs to hide the "
                       "activity of an intrusion and remove forensic evidence.",
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "description": "An adversary may attempt to get detailed information "
                       "about the operating system and hardware, including "
                       "version, patches, hotfixes, and architecture.",
    },
    "T1087.001": {
        "name": "Account Discovery: Local Account",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of local "
                       "system accounts, which may help in follow-on "
                       "behaviours such as privilege escalation.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries may transfer tools or other files from an "
                       "external system into a compromised environment.",
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain "
                       "access to accounts when passwords are unknown or when "
                       "password hashes are obtained.",
    },
    "T1136.001": {
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "description": "Adversaries may create a local account to maintain "
                       "access to victim systems.",
    },
    "T1543.003": {
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "description": "Adversaries may create or modify Windows services to "
                       "repeatedly execute malicious payloads as part of "
                       "persistence.",
    },
}


# ── Indicator → candidate technique mapping ──────────────────────
# Which techniques become CANDIDATES when a given detector indicator
# fires. The LLM decides which candidates genuinely apply and explains
# why — this only constrains it to verified, plausible options rather
# than allowing free recall from parametric memory.
INDICATOR_CANDIDATES = {
    "suspicious_process_count": ["T1003", "T1003.001"],
    # NOTE: recon techniques are NOT listed here. They are resolved from
    # the 'recon_techniques' field, which records only those techniques
    # whose commands were actually observed. Attributing all Discovery
    # techniques whenever a burst fires would claim behaviour that did
    # not occur — see candidates_for().
    "log_clearing":             ["T1070.001"],
    "account_creation":         ["T1136.001"],
    "encoded_command":          ["T1059.001"],
    "ingress_transfer":         ["T1105"],
    "scheduled_tasks_created":  ["T1053.005"],
    "services_installed":       ["T1543.003"],
    "failed_login_count":       ["T1110"],
    "unique_computers":         ["T1021"],
}

# Threshold above which an indicator is considered to have fired.
INDICATOR_THRESHOLDS = {
    "suspicious_process_count": 0,
    "log_clearing":             0,
    "account_creation":         0,
    "encoded_command":          0,
    "ingress_transfer":         0,
    "scheduled_tasks_created":  0,
    "services_installed":       0,
    "failed_login_count":       5,
    "unique_computers":         3,
}


def url_for(technique_id: str) -> str:
    """Build the canonical MITRE ATT&CK URL for a technique ID."""
    return f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"


def candidates_for(row) -> list:
    """
    Return verified technique entries for every indicator that fired
    on this alert row. Output feeds the LLM prompt as grounded facts.
    """
    seen, out = set(), []

    # Recon techniques evidenced by the specific commands observed.
    recon_field = str(row.get("recon_techniques", "") or "")
    for tid in [t.strip() for t in recon_field.split(",") if t.strip()]:
        if tid in seen or tid not in CATALOGUE:
            continue
        seen.add(tid)
        entry = CATALOGUE[tid]
        out.append({
            "id":          tid,
            "name":        entry["name"],
            "tactic":      entry["tactic"],
            "description": entry["description"],
            "url":         url_for(tid),
            "triggered_by": "observed discovery command",
        })

    for indicator, technique_ids in INDICATOR_CANDIDATES.items():
        threshold = INDICATOR_THRESHOLDS.get(indicator, 0)
        try:
            value = float(row.get(indicator, 0) or 0)
        except (TypeError, ValueError):
            continue
        if value <= threshold:
            continue
        for tid in technique_ids:
            if tid in seen or tid not in CATALOGUE:
                continue
            seen.add(tid)
            entry = CATALOGUE[tid]
            out.append({
                "id":          tid,
                "name":        entry["name"],
                "tactic":      entry["tactic"],
                "description": entry["description"],
                "url":         url_for(tid),
                "triggered_by": indicator,
            })
    return out
