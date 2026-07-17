"""
collector/windows_collector.py
───────────────────────────────
Reads events directly from Windows Security Event Log (requires pywin32).
Falls back gracefully when running on non-Windows systems or when pywin32
is unavailable — in that case use log_simulator.py or load_logs_from_csv().

HOW TO USE (on a real Windows machine):
    logs = collect_windows_logs(
        event_ids=list(config.MONITORED_EVENT_IDS.keys()),
        hours_back=24
    )

LEARNING NOTE:
  Windows Event Log entries carry structured "StringInserts" — a tuple
  whose positional meaning changes per Event ID.  The helper
  _extract_field() maps those positions to readable field names.
"""

import sys
import os
import logging
import pandas as pd
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

# ── Field position map per Event ID ─────────────────────────
# (index into event.StringInserts)
_FIELD_MAP = {
    4624: {"username": 5,  "logon_type": 8,  "computer": 11},
    4625: {"username": 5,  "logon_type": 10, "computer": 13},
    4634: {"username": 1,  "logon_type": 4},
    4648: {"username": 1},
    4688: {"username": 1,  "process": 5},
    4689: {"username": 1,  "process": 6},
    4698: {"username": 1},
    4720: {"username": 0},
    4732: {"username": 0},
    4756: {"username": 0},
    7045: {"process": 0},
}


def collect_windows_logs(event_ids: list, hours_back: int = 24) -> pd.DataFrame:
    """
    Collect security events from the local Windows Event Log.

    Parameters
    ----------
    event_ids : list
        Windows Event IDs to collect (e.g. [4624, 4625, 4688]).
    hours_back : int
        How many hours of history to retrieve.

    Returns
    -------
    pd.DataFrame  (empty DataFrame if not on Windows / pywin32 missing)
    """
    if sys.platform != "win32":
        logger.warning(
            "Not running on Windows — cannot read live Event Logs.\n"
            "Use --mode demo  or  --mode csv  instead."
        )
        return pd.DataFrame()

    try:
        import win32evtlog  # type: ignore
    except ImportError:
        logger.error(
            "pywin32 is not installed.\n"
            "Run:  pip install pywin32\n"
            "Then: python Scripts/pywin32_postinstall.py -install"
        )
        return pd.DataFrame()

    cutoff = datetime.now() - timedelta(hours=hours_back)
    events = []

    handle = win32evtlog.OpenEventLog(None, "Security")
    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ |
        win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    try:
        while True:
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break

            for ev in batch:
                ts = datetime.fromtimestamp(ev.TimeGenerated.timestamp())
                if ts < cutoff:
                    # Events are returned newest-first; stop once past cutoff
                    return pd.DataFrame(events) if events else pd.DataFrame()

                if ev.EventID in event_ids:
                    events.append({
                        "timestamp": ts,
                        "event_id":  ev.EventID,
                        "username":  _extract_field(ev, "username"),
                        "process":   _extract_field(ev, "process"),
                        "computer":  ev.ComputerName,
                        "source":    ev.SourceName,
                        "message":   "; ".join(ev.StringInserts or []),
                    })
    finally:
        win32evtlog.CloseEventLog(handle)

    logger.info(f"Collected {len(events)} events from Windows Security Log.")
    return pd.DataFrame(events)


def load_logs_from_csv(filepath: str) -> pd.DataFrame:
    """
    Load previously exported log data from a CSV file.

    The CSV must have at minimum these columns:
        timestamp, event_id, username, computer

    Optional columns (filled with empty string if absent):
        process, source, message

    Parameters
    ----------
    filepath : str  Path to the CSV file.

    Returns
    -------
    pd.DataFrame
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Log file not found: {filepath}")

    df = pd.read_csv(filepath, parse_dates=["timestamp"])

    for col in ("process", "source", "message"):
        if col not in df.columns:
            df[col] = ""

    logger.info(f"Loaded {len(df):,} events from {filepath}")
    return df


# ── Internal helpers ─────────────────────────────────────────

def _extract_field(event, field: str) -> str:
    """
    Extract a named field from a Windows event's StringInserts tuple.
    Returns empty string when the field isn't available for this Event ID.
    """
    mapping = _FIELD_MAP.get(event.EventID, {})
    idx = mapping.get(field)
    if idx is None:
        return ""

    inserts = event.StringInserts or []
    try:
        return inserts[idx] or ""
    except IndexError:
        return ""
