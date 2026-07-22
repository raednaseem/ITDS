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
        "scheduled_tasks_created": len(tasks),
        "services_installed":      len(services),
        "session_duration_avg":    session_avg,
        "activity_spread":         activity_spread,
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
