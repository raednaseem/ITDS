"""
collector/log_simulator.py
───────────────────────────
Generates realistic synthetic Windows Event Log data so the project can
be demonstrated without needing a live Windows environment.

WHAT IT SIMULATES
─────────────────
• 5 users with realistic 9-to-5 login patterns across 30 days
• Normal background noise: occasional failed logins, varied processes
• An "insider threat" user (default: "eve") whose behaviour CHANGES in
  the last 3 days:
    - Logs in during odd hours (1–3 AM)
    - Floods the log with failed login attempts (credential stuffing)
    - Executes known hacking tools (mimikatz.exe, psexec.exe …)
    - Creates scheduled tasks (persistence mechanism)
    - Logs into multiple computers (lateral movement)

LEARNING NOTE:
  Real-world UEBA (User & Entity Behaviour Analytics) works exactly like
  this simulation:
    1. Build a baseline from weeks of "normal" activity
    2. Look for statistical deviation from that baseline
  The anomaly detector doesn't need labelled data — it only needs enough
  history to learn what's normal.
"""

import random
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

# ── Population constants ─────────────────────────────────────
USERS = ["alice", "bob", "charlie", "dave", "eve"]

COMPUTERS = [
    "WKSTN-ALICE", "WKSTN-BOB", "WKSTN-CHARLIE",
    "WKSTN-DAVE",  "WKSTN-EVE", "SERVER-01",
]

NORMAL_PROCESSES = [
    "chrome.exe", "excel.exe", "word.exe", "outlook.exe",
    "explorer.exe", "teams.exe", "notepad.exe", "powershell.exe",
    "cmd.exe", "python.exe", "svchost.exe", "taskmgr.exe",
    "mmc.exe", "winword.exe", "acrobat.exe",
]

# Tools commonly flagged by threat intel feeds
SUSPICIOUS_PROCESSES = [
    "mimikatz.exe", "psexec.exe", "netcat.exe", "nc.exe",
    "procdump.exe", "wce.exe", "fgdump.exe", "gsecdump.exe",
    "pwdump7.exe", "lazagne.exe",
]


# ── Public API ───────────────────────────────────────────────

def generate_logs(days: int = 30, anomaly_users: list | None = None) -> pd.DataFrame:
    """
    Generate a synthetic event log DataFrame.

    Parameters
    ----------
    days : int
        Days of history to simulate.
    anomaly_users : list
        Usernames that should exhibit insider-threat behaviour
        in the final 3 days.  Defaults to ["eve"].

    Returns
    -------
    pd.DataFrame  sorted by timestamp ascending.
    """
    if anomaly_users is None:
        anomaly_users = ["eve"]

    logger.info(
        f"Simulating {days} days of Windows Event Log data "
        f"for {len(USERS)} users  (threat actors: {anomaly_users}) …"
    )

    all_events: list[dict] = []
    start_date = datetime.now() - timedelta(days=days)

    for user in USERS:
        all_events.extend(
            _generate_user_events(
                username=user,
                start_date=start_date,
                days=days,
                is_threat=user in anomaly_users,
            )
        )

    df = (
        pd.DataFrame(all_events)
          .sort_values("timestamp")
          .reset_index(drop=True)
    )
    logger.info(f"Generated {len(df):,} events total.")
    return df


# ── Per-user event generation ────────────────────────────────

def _generate_user_events(
    username: str,
    start_date: datetime,
    days: int,
    is_threat: bool,
) -> list[dict]:
    events: list[dict] = []
    anomaly_start = datetime.now() - timedelta(days=3)

    for day_offset in range(days):
        day = start_date + timedelta(days=day_offset)

        # Most users skip weekends
        if day.weekday() >= 5 and random.random() < 0.80:
            continue

        inject = is_threat and day >= anomaly_start

        # ── Login time ──────────────────────────────────────
        if inject:
            login_hour = random.choice([1, 2, 3, 23])
        else:
            login_hour = int(np.clip(random.gauss(9, 1), 7, 11))

        login_time = day.replace(
            hour=login_hour,
            minute=random.randint(0, 59),
            second=random.randint(0, 59),
        )

        # Choose the user's primary computer (or roam if threat)
        user_computer = f"WKSTN-{username.upper()}"
        computer = (
            random.choice(COMPUTERS) if inject
            else user_computer
        )

        # ── 4624 — Successful logon ─────────────────────────
        events.append(_ev(login_time, 4624, username, computer))

        # ── 4625 — Failed logons ────────────────────────────
        fail_count = random.randint(0, 1) if not inject else random.randint(8, 18)
        for _ in range(fail_count):
            ft = login_time + timedelta(minutes=random.randint(1, 20))
            events.append(_ev(ft, 4625, username, computer))

        # ── 4688 — Process creation ─────────────────────────
        logout_hour = int(np.clip(random.gauss(17, 1), 15, 20))
        session_mins = max(10, (logout_hour - login_hour) * 60)
        proc_count = (
            random.randint(20, 45) if inject
            else random.randint(5, 20)
        )
        proc_pool = (
            NORMAL_PROCESSES + SUSPICIOUS_PROCESSES if inject
            else NORMAL_PROCESSES
        )

        for _ in range(proc_count):
            pt = login_time + timedelta(minutes=random.randint(1, session_mins))
            proc = random.choice(proc_pool)
            events.append(_ev(pt, 4688, username, computer, process=proc))

        # ── 4698 — Scheduled task (persistence) ────────────
        if inject and random.random() < 0.70:
            tt = login_time + timedelta(minutes=random.randint(5, 30))
            events.append(_ev(tt, 4698, username, computer))

        # ── 7045 — New service installed (persistence) ──────
        if inject and random.random() < 0.30:
            st = login_time + timedelta(minutes=random.randint(5, 60))
            events.append(_ev(st, 7045, username, computer, process="evil_service.exe"))

        # ── 4634 — Logoff ───────────────────────────────────
        logoff_time = day.replace(
            hour=logout_hour,
            minute=random.randint(0, 59),
            second=random.randint(0, 59),
        )
        events.append(_ev(logoff_time, 4634, username, computer))

    return events


def _ev(
    timestamp: datetime,
    event_id: int,
    username: str,
    computer: str,
    process: str = "",
) -> dict:
    """Build a single event dict."""
    return {
        "timestamp": timestamp,
        "event_id":  event_id,
        "username":  username,
        "computer":  computer,
        "process":   process,
        "source":    "Microsoft-Windows-Security-Auditing",
        "message":   "",
    }
