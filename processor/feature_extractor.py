"""
processor/feature_extractor.py
────────────────────────────────
Transforms raw Windows Event Log rows into per-user, per-day feature
vectors that the ML anomaly detector can work with.

FEATURES EXTRACTED (13 per user-day)
─────────────────────────────────────
login_count              — Successful logins
failed_login_count       — Failed login attempts
failed_login_ratio       — failed / (successful + failed)
unique_computers         — Lateral movement indicator
process_count            — Total processes launched
unique_processes         — Process diversity
suspicious_process_count — Matches against known threat tool names
off_hours_events         — Events outside 08:00-18:00
off_hours_ratio          — off_hours_events / total_events
scheduled_tasks_created  — Persistence mechanism
services_installed       — Another persistence signal
session_duration_avg     — Average login to logoff duration in minutes
activity_spread          — How many distinct hours had activity
"""

import logging
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

# ── Event ID constants ───────────────────────────────────────
EV_LOGON_OK   = 4624
EV_LOGON_FAIL = 4625
EV_LOGOFF     = 4634
EV_PROCESS    = 4688
EV_TASK       = 4698
EV_SERVICE    = 7045
SYSMON_PROCESS = 1  # Sysmon process creation

# ── Suspicious process names ─────────────────────────────────
# These are commonly used by attackers and red team tools.
# Atomic Red Team uses many of these during technique simulations.
SUSPICIOUS_PROCESSES = frozenset({
    # ── Genuine credential-dumping / attack tools ────────────
    # These have no legitimate use on a normal user workstation,
    # so their presence is a strong insider-threat signal.
    "mimikatz.exe", "psexec.exe", "netcat.exe", "nc.exe",
    "procdump.exe", "wce.exe", "wce32.exe", "wce64.exe",
    "fgdump.exe", "gsecdump.exe", "pwdump7.exe", "lazagne.exe",
    "wmiexec.py", "smbexec.py", "secretsdump.exe", "evil_service.exe",
    "ntdsutil.exe", "vssadmin.exe",
    # ── Known malicious / hacking utilities ──────────────────
    "nmap.exe", "mshta.exe",
})

# ── Reconnaissance / discovery commands ──────────────────────────
# These are native Windows tools used constantly for legitimate admin,
# so a SINGLE use is NOT suspicious. However, adversary reconnaissance
# (MITRE Discovery tactic) runs MANY of them in a short burst. We detect
# the BURST, not the individual command — this catches living-off-the-land
# recon (T1033, T1082, T1087, T1016, T1057, T1018) that tool-signature
# matching alone would miss.
# Discovery commands grouped by the MITRE technique they evidence.
# Attribution is done at COMMAND granularity, not at burst granularity:
# a recon burst only attributes techniques whose commands actually ran,
# so the system never claims a technique it did not observe.
RECON_BY_TECHNIQUE = {
    # T1033 System Owner/User Discovery
    "T1033": {
        "processes": {"whoami.exe", "quser.exe"},
        "cmdline":   ("whoami", "quser"),
    },
    # T1087.001 Account Discovery: Local Account
    "T1087.001": {
        "processes": {"wmic.exe", "dsquery.exe"},
        "cmdline":   ("useraccount get", "net user", "net group",
                      "net localgroup", "get-localuser"),
    },
    # T1082 System Information Discovery
    # NOTE: hostname.exe is deliberately EXCLUDED. It returns only the
    # machine name, which is insufficient evidence for "detailed
    # information about the operating system and hardware" as T1082 is
    # defined, and it appears incidentally in many benign scripts.
    # Requiring substantive enumeration keeps attribution defensible.
    "T1082": {
        "processes": {"systeminfo.exe"},
        "cmdline":   ("systeminfo", "get-computerinfo", "wmic os get",
                      "wmic computersystem get"),
    },
    # T1016 System Network Configuration Discovery
    "T1016": {
        "processes": {"ipconfig.exe", "arp.exe", "route.exe",
                      "nbtstat.exe", "netsh.exe"},
        "cmdline":   ("ipconfig", "arp -a", "route print", "nbtstat",
                      "get-netipconfiguration"),
    },
    # T1057 Process Discovery
    "T1057": {
        "processes": {"tasklist.exe"},
        "cmdline":   ("tasklist", "get-process", "wmic process"),
    },
    # T1018 Remote System Discovery
    "T1018": {
        "processes": {"qwinsta.exe", "nltest.exe", "netstat.exe"},
        "cmdline":   ("qwinsta", "net view", "nltest", "netstat -",
                      "get-adcomputer"),
    },
}

# Flattened set of every recon process name — used for volume counting.
RECON_COMMANDS = frozenset(
    proc
    for spec in RECON_BY_TECHNIQUE.values()
    for proc in spec["processes"]
)
# A recon burst is defined by the number of distinct DISCOVERY TECHNIQUES
# evidenced in the window, not the raw count of commands. Enumerating a
# system typically touches 2-3 techniques (who am I, what accounts exist,
# what else is on the network) using only a handful of commands, so a
# threshold of 3 distinct techniques captures genuine reconnaissance
# while a single incidental discovery command (1 technique) does not
# qualify. This replaces an earlier command-count threshold that missed
# compact recon sequences.
RECON_BURST_THRESHOLD = 3

# ── Behaviour-specific attack patterns (command-line substrings) ─
# Each maps to a specific MITRE technique that uses native tools, so it
# must be detected by the ACTION, not a tool name.
LOG_CLEARING_PATTERNS = (
    "wevtutil cl", "wevtutil.exe\" cl", "wevtutil.exe cl",
    "wevtutil  cl", "\" cl ", " cl microsoft-windows",
    "clear-eventlog", "clear-log", "limit-eventlog",
)                                          # T1070 Indicator Removal
# T1136 Create Account. Must require an explicit creation verb: a bare
# "net user" merely LISTS accounts and is Discovery (T1087), not
# Persistence. Matching it here produced false account-creation signals.
# T1136 Create Account. Patterns must require an explicit creation verb.
# A bare "/add" was previously included and matched any command line
# containing those four characters anywhere. During live testing it fired
# on Microsoft's own OneDrive updater —
#   OneDriveSetup.exe /update /restart /updateSource:ODSU /peruser
#   /childprocess /extractFilesWithLessThreadCount /renameReplaceOneDriveExe ...
# — producing a false account-creation signal from entirely routine
# software maintenance. The remaining patterns are specific enough to
# require the account-management command itself, and still match the
# T1136.001 Atomic test.
ACCOUNT_CREATION_PATTERNS = (
    "net user /add", "net localgroup administrators /add",
    "net localgroup administrators", "net user /ad",
    "new-localuser", "add-localgroupmember",
    "adduser", "useradd",
)
# T1059 Command and Scripting Interpreter. Covers both encoded/obfuscated
# invocation and in-memory execution of downloaded code. Note that the
# alias IEX may appear with or without a space before its argument
# ("iex(" vs "iex ("), and both forms must be matched — an earlier
# version matched only the former and missed a live Atomic test.
ENCODED_COMMAND_PATTERNS = (
    "-enc ", "-encodedcommand", "-e jab", "frombase64string",
    "-nop -w hidden", "-w hidden", "-noprofile -w",
    "iex(", "iex (", "iex  (", "invoke-expression",
    "new-object net.webclient", "downloadstring",
)
# T1053.005 Scheduled Task. Security Event 4698 requires the "Other
# Object Access Events" audit subcategory, which is DISABLED by default
# on Windows 10, so event-based detection is unreliable. Command-line
# detection works regardless of audit policy.
SCHEDULED_TASK_PATTERNS = (
    "schtasks /create", "schtasks.exe /create", "schtasks  /create",
    "schtasks /c ", "register-scheduledtask", "new-scheduledtask",
    "/tn ", "/sc onlogon", "/sc onstart", "/sc minute",
)
# T1543.003 Windows Service. Event 7045 is written to the SYSTEM log,
# which this agent does not read (Security + Sysmon only), so service
# creation is detected from the command line instead.
SERVICE_CREATE_PATTERNS = (
    "sc create", "sc.exe create", "sc  create", "new-service",
    "sc config", "sc.exe config",
)
INGRESS_TRANSFER_PATTERNS = (
    "certutil -urlcache", "certutil.exe -urlcache", "bitsadmin /transfer",
    "curl http", "wget http", "invoke-webrequest", "downloadstring",
)                                          # T1105 Ingress Tool Transfer


# NOTE ON TUNING
# ──────────────
# Common dual-use tools (powershell.exe, cmd.exe, rundll32.exe, reg.exe,
# net.exe, whoami.exe, systeminfo.exe, certutil.exe, etc.) were
# DELIBERATELY REMOVED from this list.
#
# During live testing these tools generated false positives because
# they are routinely used for legitimate administration and development.
# Flagging them as inherently suspicious produced a high false-positive
# rate for normal power-user / administrator activity.
#
# This is a documented evaluation finding: living-off-the-land binaries
# (LOLBins) cannot be treated as binary indicators of compromise. In a
# production system they would instead contribute to a weighted risk
# score based on command-line arguments, parent process, and frequency —
# not simple presence. For this prototype, only tools with no legitimate
# workstation use are treated as suspicious, which sharply reduces false
# positives while still detecting genuine credential-theft attacks.


def extract_features(logs: pd.DataFrame, window_hours=None) -> pd.DataFrame:
    """
    Extract one feature row per (user, time-window) pair.

    Parameters
    ----------
    logs : pd.DataFrame   Raw event log
    window_hours : int | None
        None  → group by calendar day
        int   → group into that many hours

    Returns
    -------
    pd.DataFrame  with one row per user-window and 13 feature columns.
    """
    if logs.empty:
        logger.warning("No log data supplied to feature extractor.")
        return pd.DataFrame()

    df = logs.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    if window_hours:
        df["window"] = df["timestamp"].dt.floor(f"{window_hours}h")
    else:
        df["window"] = df["timestamp"].dt.normalize()

    rows = []
    for (user, window), grp in df.groupby(["username", "window"]):
        rows.append(_compute_row(user, window, grp))

    feature_df = pd.DataFrame(rows)
    logger.info(
        f"Feature extraction complete: {feature_df['username'].nunique()} users, "
        f"{len(feature_df)} windows."
    )
    return feature_df


def _compute_row(username: str, window, grp: pd.DataFrame) -> dict:
    # Security log events
    logins   = grp[grp["event_id"] == EV_LOGON_OK]
    fails    = grp[grp["event_id"] == EV_LOGON_FAIL]
    logoffs  = grp[grp["event_id"] == EV_LOGOFF]
    tasks    = grp[grp["event_id"] == EV_TASK]
    services = grp[grp["event_id"] == EV_SERVICE]

    # Process events — both Security (4688) and Sysmon (Event ID 1)
    procs = grp[grp["event_id"].isin([EV_PROCESS, SYSMON_PROCESS])]

    # Auth features
    login_count = len(logins)
    fail_count  = len(fails)
    total_auth  = login_count + fail_count
    fail_ratio  = fail_count / total_auth if total_auth else 0.0

    # Lateral movement
    unique_computers = grp["computer"].nunique()

    # Process features
    # NOTE: Real Windows generates many background/system processes when
    # apps launch (RuntimeBroker, dllhost, etc.). To avoid false positives
    # from these normal bursts, raw process volume is capped — the model
    # should react to WHICH processes ran (suspicious tools), not just how
    # many. This was a key tuning decision following live-testing false
    # positives where normal browsing spawned 80+ background processes.
    proc_names   = procs["process"].str.lower().fillna("")
    raw_count    = len(procs)
    proc_count   = min(raw_count, 30)          # cap to reduce volume sensitivity
    unique_procs = min(proc_names.nunique(), 20)

    # Detect suspicious tools by BOTH process name and command line.
    # Adversary emulation (e.g. Atomic Red Team) frequently invokes attack
    # tools indirectly — "cmd.exe /c gsecdump.exe" — so the process Image is
    # a benign LOLBin while the real tool name appears only in the command
    # line. Scanning the command line as well ensures these are detected.
    name_hits = proc_names.isin(SUSPICIOUS_PROCESSES)

    if "command_line" in procs.columns:
        cmd_lower = procs["command_line"].str.lower().fillna("")
        cmd_hits = cmd_lower.apply(
            lambda c: any(tool in c for tool in SUSPICIOUS_PROCESSES)
        )
        susp_mask = name_hits | cmd_hits
    else:
        susp_mask = name_hits

    susp_count = int(susp_mask.sum())

    # ── Multi-modal detection features ───────────────────────────
    # Build a lowercase command-line series once (empty if column absent).
    if "command_line" in procs.columns:
        cmd_series = procs["command_line"].str.lower().fillna("")
    else:
        cmd_series = pd.Series([""] * len(procs), index=procs.index)

    def _cmd_any(patterns):
        """Count events whose command line contains any given pattern."""
        if cmd_series.empty:
            return 0
        return int(cmd_series.apply(
            lambda c: any(p in c for p in patterns)
        ).sum())

    # Recon attribution at COMMAND granularity: determine which specific
    # Discovery techniques were evidenced, rather than attributing every
    # Discovery technique whenever a burst occurs.
    observed_names = set(proc_names.unique())
    recon_techniques = []
    for tid, spec in RECON_BY_TECHNIQUE.items():
        hit = bool(observed_names & spec["processes"])
        if not hit:
            hit = any(
                cmd_series.apply(lambda c, pat=pat: pat in c).any()
                for pat in spec["cmdline"]
            )
        if hit:
            recon_techniques.append(tid)

    # Attribute Discovery techniques ONLY when the burst threshold is met.
    # Adversary emulation harnesses (e.g. Invoke-AtomicTest) run whoami
    # and hostname as part of their own execution logging, so isolated
    # discovery commands appear in the telemetry of every test regardless
    # of the technique under test. Requiring a burst prevents that
    # instrumentation being attributed as reconnaissance.

    # The burst is driven by the number of distinct DISCOVERY TECHNIQUES
    # evidenced (recon_techniques already computed above), which is a more
    # meaningful signal than the raw command count. recon_distinct is kept
    # for display and reflects distinct recon commands observed.
    recon_by_name  = set(proc_names[proc_names.isin(RECON_COMMANDS)].unique())
    recon_distinct = len(recon_by_name)
    recon_cmd_count = int(proc_names.isin(RECON_COMMANDS).sum())
    is_recon_burst = 1 if len(recon_techniques) >= RECON_BURST_THRESHOLD else 0
    if not is_recon_burst:
        # Below threshold, discovery commands are ordinary administration
        # or test-harness instrumentation — not attributable as recon.
        recon_techniques = []

    # Behaviour-specific technique signals
    log_clearing      = _cmd_any(LOG_CLEARING_PATTERNS)      # T1070
    account_creation  = _cmd_any(ACCOUNT_CREATION_PATTERNS)  # T1136
    encoded_command   = _cmd_any(ENCODED_COMMAND_PATTERNS)   # T1059
    ingress_transfer  = _cmd_any(INGRESS_TRANSFER_PATTERNS)  # T1105
    task_created_cmd  = _cmd_any(SCHEDULED_TASK_PATTERNS)    # T1053.005
    service_create_cmd = _cmd_any(SERVICE_CREATE_PATTERNS)   # T1543.003


    # Temporal features
    hours          = grp["timestamp"].dt.hour
    off_mask       = (hours < config.WORK_START_HOUR) | (hours >= config.WORK_END_HOUR)
    off_hours_evts = int(off_mask.sum())
    off_ratio      = off_hours_evts / len(grp) if len(grp) else 0.0
    activity_spread = int(hours.nunique())

    # Session duration
    session_avg = _avg_session_minutes(logins, logoffs)

    return {
        "username":                username,
        "window":                  str(window.date() if hasattr(window, "date") else window),
        "login_count":             login_count,
        "failed_login_count":      fail_count,
        "failed_login_ratio":      round(fail_ratio, 4),
        "unique_computers":        unique_computers,
        "process_count":           proc_count,
        "unique_processes":        unique_procs,
        "suspicious_process_count": susp_count,
        "off_hours_events":        off_hours_evts,
        "off_hours_ratio":         round(off_ratio, 4),
        # Persistence counts combine audit events with command-line
        # evidence, since the relevant Windows audit events are either
        # disabled by default (4698) or in a channel the agent does not
        # read (7045). Command-line detection makes these reliable.
        "scheduled_tasks_created": len(tasks) + task_created_cmd,
        "services_installed":      len(services) + service_create_cmd,
        "session_duration_avg":    session_avg,
        "activity_spread":         activity_spread,
        # ── Multi-modal detection features ───────────────────────
        "recon_command_count":     recon_cmd_count,
        "recon_distinct":          recon_distinct,
        "recon_burst":             is_recon_burst,
        # Comma-separated technique IDs actually evidenced by observed
        # commands — consumed by the MITRE catalogue for attribution.
        "recon_techniques":        ",".join(sorted(recon_techniques)),
        "log_clearing":            log_clearing,
        "account_creation":        account_creation,
        "encoded_command":         encoded_command,
        "ingress_transfer":        ingress_transfer,
    }


def _avg_session_minutes(
    logins: pd.DataFrame,
    logoffs: pd.DataFrame,
) -> float:
    if logins.empty or logoffs.empty:
        return 0.0

    login_times  = sorted(logins["timestamp"].tolist())
    logoff_times = sorted(logoffs["timestamp"].tolist())

    durations = []
    for lt in login_times:
        after = [t for t in logoff_times if t > lt]
        if after:
            mins = (after[0] - lt).total_seconds() / 60
            if 0 < mins < 720:
                durations.append(mins)

    return round(float(np.mean(durations)), 2) if durations else 0.0
