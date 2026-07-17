"""
processor/feature_extractor.py
────────────────────────────────
Transforms raw Windows Event Log rows into per-user, per-day feature
vectors that the ML anomaly detector can work with.

WHY FEATURE ENGINEERING MATTERS
────────────────────────────────
Raw logs are sequences of events.  A machine learning model needs
numbers.  Feature engineering bridges that gap by summarising the
"shape" of a user's behaviour within a time window into measurable
quantities.

FEATURES EXTRACTED (13 per user-day)
─────────────────────────────────────
login_count              — How many times the user logged in successfully
failed_login_count       — Failed login attempts (brute force indicator)
failed_login_ratio       — failed / (successful + failed)  → normalised
unique_computers         — How many distinct machines were accessed
                           (lateral movement indicator)
process_count            — Total processes launched
unique_processes         — Process diversity (compromised accounts often
                           run a narrow set of tools repeatedly)
suspicious_process_count — Matches against known threat-tool names
off_hours_events         — Events outside 08:00–18:00
off_hours_ratio          — off_hours_events / total_events
scheduled_tasks_created  — Persistence mechanism (APT TTPs)
services_installed       — Another persistence/privilege-escalation signal
session_duration_avg     — Average login→logoff duration in minutes
activity_spread          — How many distinct hours of the day had activity
                           (narrow spread at 2 AM is suspicious)

LEARNING NOTE:
  StandardScaler (in the detector pipeline) will z-score these features
  before feeding them to Isolation Forest.  That means absolute values
  don't matter — what matters is deviation from the per-feature mean.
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

# Process names known to be used by attackers / red teams
SUSPICIOUS_PROCESSES = frozenset({
    "mimikatz.exe", "psexec.exe", "netcat.exe", "nc.exe",
    "procdump.exe", "wce.exe", "fgdump.exe", "gsecdump.exe",
    "pwdump7.exe", "lazagne.exe", "wmiexec.py", "smbexec.py",
    "evil_service.exe",     # injected by log_simulator
})


# ── Public API ───────────────────────────────────────────────

def extract_features(logs: pd.DataFrame, window_hours: int | None = None) -> pd.DataFrame:
    """
    Extract one feature row per (user, time-window) pair.

    Parameters
    ----------
    logs : pd.DataFrame
        Raw event log as returned by the collector or simulator.
    window_hours : int | None
        If None (default) → group by calendar day.
        If int (e.g. 1) → group into that many hours.

    Returns
    -------
    pd.DataFrame  with one row per user-window and 13 feature columns.
    """
    if logs.empty:
        logger.warning("No log data supplied to feature extractor.")
        return pd.DataFrame()

    df = logs.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    # Assign each event to a time window
    if window_hours:
        df["window"] = df["timestamp"].dt.floor(f"{window_hours}h")
    else:
        df["window"] = df["timestamp"].dt.normalize()   # midnight of each day

    rows = []
    for (user, window), grp in df.groupby(["username", "window"]):
        rows.append(_compute_row(user, window, grp))

    feature_df = pd.DataFrame(rows)
    logger.info(
        f"Feature extraction complete: {feature_df['username'].nunique()} users, "
        f"{len(feature_df)} windows."
    )
    return feature_df


# ── Per-window computation ───────────────────────────────────

def _compute_row(username: str, window, grp: pd.DataFrame) -> dict:
    logins   = grp[grp["event_id"] == EV_LOGON_OK]
    fails    = grp[grp["event_id"] == EV_LOGON_FAIL]
    logoffs  = grp[grp["event_id"] == EV_LOGOFF]
    procs    = grp[grp["event_id"] == EV_PROCESS]
    tasks    = grp[grp["event_id"] == EV_TASK]
    services = grp[grp["event_id"] == EV_SERVICE]

    # ── Auth ─────────────────────────────────────────────────
    login_count  = len(logins)
    fail_count   = len(fails)
    total_auth   = login_count + fail_count
    fail_ratio   = fail_count / total_auth if total_auth else 0.0

    # ── Lateral movement ─────────────────────────────────────
    unique_computers = grp["computer"].nunique()

    # ── Process analysis ─────────────────────────────────────
    proc_names   = procs["process"].str.lower().fillna("")
    proc_count   = len(procs)
    unique_procs = proc_names.nunique()
    susp_count   = int(proc_names.isin(SUSPICIOUS_PROCESSES).sum())

    # ── Temporal patterns ────────────────────────────────────
    hours = grp["timestamp"].dt.hour
    off_mask       = (hours < config.WORK_START_HOUR) | (hours >= config.WORK_END_HOUR)
    off_hours_evts = int(off_mask.sum())
    off_ratio      = off_hours_evts / len(grp) if len(grp) else 0.0
    activity_spread = int(hours.nunique())

    # ── Session duration ─────────────────────────────────────
    session_avg = _avg_session_minutes(logins, logoffs)

    return {
        "username":               username,
        "window":                 str(window.date() if hasattr(window, "date") else window),
        # Features fed to the model:
        "login_count":            login_count,
        "failed_login_count":     fail_count,
        "failed_login_ratio":     round(fail_ratio, 4),
        "unique_computers":       unique_computers,
        "process_count":          proc_count,
        "unique_processes":       unique_procs,
        "suspicious_process_count": susp_count,
        "off_hours_events":       off_hours_evts,
        "off_hours_ratio":        round(off_ratio, 4),
        "scheduled_tasks_created": len(tasks),
        "services_installed":     len(services),
        "session_duration_avg":   session_avg,
        "activity_spread":        activity_spread,
    }


def _avg_session_minutes(
    logins: pd.DataFrame,
    logoffs: pd.DataFrame,
) -> float:
    """
    Pair each login with the first subsequent logoff to estimate session
    length.  Sessions longer than 12 hours are discarded as likely
    missed logoff events.
    """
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
