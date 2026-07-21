"""
collector/log_simulator.py
───────────────────────────
Generates realistic synthetic Windows Event Log data.

USERS
─────
  Victim  — the monitored user (matches real Windows 10 machine username)
  alice, bob, charlie, dave — background users for baseline contrast

BASELINE BEHAVIOUR (days 1-30)
───────────────────────────────
  Victim logs in at exactly 09:00 every weekday
  Runs only standard office processes
  Never works off-hours
  Never accesses other computers
  Zero failed logins
  This creates a very tight, predictable cluster for the Isolation Forest
  so ANY deviation (folder access at odd hours, attack tools) stands out clearly
"""

import random
import logging
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

USERS = ["Victim", "alice", "bob", "charlie", "dave"]

COMPUTERS = [
    "DESKTOP-6SSLK6R",   # Victim's real machine hostname
    "WKSTN-ALICE",
    "WKSTN-BOB",
    "WKSTN-CHARLIE",
    "WKSTN-DAVE",
]

# Processes Victim normally runs — deliberately narrow and predictable
VICTIM_NORMAL_PROCESSES = [
    "chrome.exe",
    "outlook.exe",
    "winword.exe",
    "excel.exe",
    "explorer.exe",
    "teams.exe",
    "notepad.exe",
    "acrobat.exe",
]

# Background user processes — slightly more varied
NORMAL_PROCESSES = VICTIM_NORMAL_PROCESSES + [
    "powershell.exe",
    "cmd.exe",
    "mmc.exe",
    "taskmgr.exe",
    "python.exe",
    "code.exe",
    "slack.exe",
]


def generate_logs(days: int = 30, anomaly_users=None) -> pd.DataFrame:
    """
    Generate synthetic event log data.

    Parameters
    ----------
    days         : int   Days of history to generate
    anomaly_users: list  Users to inject threat behaviour into (last 3 days)
                        Pass [] for clean baseline (no attacks)
    """
    if anomaly_users is None:
        anomaly_users = []

    logger.info(
        f"Generating {days} days of logs for {len(USERS)} users "
        f"(threat actors: {anomaly_users if anomaly_users else 'none'}) ..."
    )

    all_events = []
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
    logger.info(f"Generated {len(df):,} events.")
    return df


def _generate_user_events(
    username: str,
    start_date: datetime,
    days: int,
    is_threat: bool,
) -> list:
    events = []
    anomaly_start = datetime.now() - timedelta(days=3)

    for day_offset in range(days):
        day = start_date + timedelta(days=day_offset)

        # Skip weekends for all users
        if day.weekday() >= 5:
            continue

        inject = is_threat and day >= anomaly_start

        if username == "Victim" and not inject:
            # Victim has VERY consistent normal behaviour
            # Always logs in at exactly 09:00, logs off at 17:30
            login_hour   = 9
            login_minute = 0
            logout_hour  = 17
            logout_minute = 30
            computer     = "DESKTOP-6SSLK6R"
            proc_pool    = VICTIM_NORMAL_PROCESSES
            proc_count   = random.randint(6, 10)
            fail_count   = 0   # Victim never has failed logins normally
        else:
            # Background users have more varied but still normal behaviour
            login_hour   = int(np.clip(random.gauss(9, 0.5), 8, 10))
            login_minute = random.randint(0, 59)
            logout_hour  = int(np.clip(random.gauss(17, 0.5), 16, 18))
            logout_minute = random.randint(0, 59)
            computer     = f"WKSTN-{username.upper()}"
            proc_pool    = NORMAL_PROCESSES
            proc_count   = random.randint(5, 15)
            fail_count   = random.randint(0, 1)

        login_time  = day.replace(hour=login_hour,  minute=login_minute,  second=0)
        logout_time = day.replace(hour=logout_hour, minute=logout_minute, second=0)

        # 4624 — Logon
        events.append(_ev(login_time, 4624, username, computer))

        # 4625 — Failed logins
        for _ in range(fail_count):
            ft = login_time + timedelta(minutes=random.randint(1, 10))
            events.append(_ev(ft, 4625, username, computer))

        # 4688 — Process creation
        session_mins = max(10, (logout_hour - login_hour) * 60)
        for _ in range(proc_count):
            pt = login_time + timedelta(minutes=random.randint(1, session_mins))
            proc = random.choice(proc_pool)
            events.append(_ev(pt, 4688, username, computer, process=proc))

        # 4634 — Logoff
        events.append(_ev(logout_time, 4634, username, computer))

    return events


def _ev(
    timestamp: datetime,
    event_id:  int,
    username:  str,
    computer:  str,
    process:   str = "",
) -> dict:
    return {
        "timestamp": timestamp,
        "event_id":  event_id,
        "username":  username,
        "computer":  computer,
        "process":   process,
        "source":    "Microsoft-Windows-Security-Auditing",
        "message":   "",
    }
