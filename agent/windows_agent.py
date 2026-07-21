"""
agent/windows_agent.py
───────────────────────
Lightweight Windows Endpoint Agent for the Insider Threat Detection System.

HOW TO RUN
───────────
  python windows_agent.py --server http://192.168.100.10:5000
  python windows_agent.py --server http://192.168.100.10:5000 --interval 15
"""

import argparse
import json
import logging
import os
import pickle
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)-8s]  %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("agent.log", mode="a"),
    ],
)
logger = logging.getLogger("agent")

# ── Event IDs to monitor ─────────────────────────────────────
SECURITY_EVENT_IDS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4634: "Logoff",
    4648: "Logon with Explicit Credentials",
    4688: "Process Created",
    4689: "Process Terminated",
    4698: "Scheduled Task Created",
    4720: "User Account Created",
    4732: "User Added to Security Group",
    7045: "New Service Installed",
}

SYSMON_EVENT_IDS = {
    1:  "Process Create",
    3:  "Network Connect",
    5:  "Process Terminate",
    11: "File Create",
}

BOOKMARK_FILE = "agent_bookmark.pkl"
SYSTEM_ACCOUNTS = {"system", "local service", "network service", ""}


def load_bookmark() -> dict:
    if os.path.exists(BOOKMARK_FILE):
        with open(BOOKMARK_FILE, "rb") as f:
            return pickle.load(f)
    return {"Security": 0, "Sysmon": 0}


def save_bookmark(bookmark: dict) -> None:
    with open(BOOKMARK_FILE, "wb") as f:
        pickle.dump(bookmark, f)


def collect_events(bookmark: dict) -> tuple:
    if sys.platform != "win32":
        logger.error("Agent must run on Windows.")
        return [], bookmark

    try:
        import win32evtlog
    except ImportError:
        logger.error("pywin32 not installed. Run: pip install pywin32")
        return [], bookmark

    events = []
    new_bookmark = bookmark.copy()

    # ── Security Log ─────────────────────────────────────────
    try:
        handle = win32evtlog.OpenEventLog(None, "Security")
        flags  = (
            win32evtlog.EVENTLOG_FORWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        last_record   = bookmark.get("Security", 0)
        latest_record = last_record

        while True:
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break
            for ev in batch:
                if ev.RecordNumber <= last_record:
                    continue
                if ev.EventID in SECURITY_EVENT_IDS:
                    evt = _format_security_event(ev)
                    if evt:
                        events.append(evt)
                if ev.RecordNumber > latest_record:
                    latest_record = ev.RecordNumber

        new_bookmark["Security"] = latest_record
        win32evtlog.CloseEventLog(handle)
    except Exception as e:
        logger.warning(f"Security log error: {e}")

    # ── Sysmon Log ───────────────────────────────────────────
    try:
        handle = win32evtlog.OpenEventLog(
            None, "Microsoft-Windows-Sysmon/Operational"
        )
        flags  = (
            win32evtlog.EVENTLOG_FORWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        last_record   = bookmark.get("Sysmon", 0)
        latest_record = last_record

        while True:
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break
            for ev in batch:
                if ev.RecordNumber <= last_record:
                    continue
                if ev.EventID in SYSMON_EVENT_IDS:
                    evt = _format_sysmon_event(ev)
                    if evt:
                        events.append(evt)
                if ev.RecordNumber > latest_record:
                    latest_record = ev.RecordNumber

        new_bookmark["Sysmon"] = latest_record
        win32evtlog.CloseEventLog(handle)
    except Exception as e:
        logger.warning(f"Sysmon log error: {e}")

    return events, new_bookmark


def _clean_username(raw: str) -> str:
    """
    Clean and normalise a Windows username.
    - Strip domain prefix (DOMAIN\\user → user)
    - Strip SID-like strings (S-1-5-xx → skip)
    - Return empty string for system accounts
    """
    if not raw:
        return ""
    raw = raw.strip()

    # Skip SIDs
    if raw.startswith("S-1-"):
        return ""

    # Strip domain prefix
    if "\\" in raw:
        raw = raw.split("\\")[-1]

    # Skip system accounts
    if raw.lower() in SYSTEM_ACCOUNTS:
        return ""

    # Skip machine accounts (end with $)
    if raw.endswith("$"):
        return ""

    return raw


def _format_security_event(ev) -> dict | None:
    """Format a Security event, returning None if username is unusable."""
    inserts  = ev.StringInserts or []
    username = ""
    process  = ""

    if ev.EventID in (4624, 4625, 4634, 4648):
        # Subject username at index 5 for logon events
        raw = inserts[5] if len(inserts) > 5 else ""
        username = _clean_username(raw)
        # Also try target username at index 1 for logon events
        if not username:
            raw = inserts[1] if len(inserts) > 1 else ""
            username = _clean_username(raw)

    elif ev.EventID == 4688:
        raw = inserts[1] if len(inserts) > 1 else ""
        username = _clean_username(raw)
        process  = inserts[5] if len(inserts) > 5 else ""

    elif ev.EventID in (4698, 4720, 4732):
        raw = inserts[1] if len(inserts) > 1 else ""
        username = _clean_username(raw)

    # Skip events with no usable username
    if not username:
        return None

    return {
        "timestamp": datetime.fromtimestamp(
            ev.TimeGenerated.timestamp()
        ).isoformat(),
        "event_id":  ev.EventID,
        "username":  username,
        "computer":  ev.ComputerName,
        "process":   process.strip(),
        "source":    "Security",
        "message":   "; ".join(str(i) for i in inserts[:5]) if inserts else "",
    }


def _format_sysmon_event(ev) -> dict | None:
    """Format a Sysmon event, returning None if username is unusable."""
    inserts  = ev.StringInserts or []
    username = ""
    process  = ""

    if ev.EventID == 1:  # Process Create
        # Sysmon Event 1 fields: RuleName(0), UtcTime(1), ProcessGuid(2),
        # ProcessId(3), Image(4), FileVersion(5), Description(6),
        # Product(7), Company(8), OriginalFileName(9), CommandLine(10),
        # CurrentDirectory(11), User(12)...
        process  = inserts[4]  if len(inserts) > 4  else ""
        raw_user = inserts[12] if len(inserts) > 12 else ""
        username = _clean_username(raw_user)

        # Extract just the exe name from full path
        if "\\" in process:
            process = process.split("\\")[-1]

    elif ev.EventID == 3:  # Network Connect
        raw_user = inserts[12] if len(inserts) > 12 else ""
        username = _clean_username(raw_user)

    if not username:
        return None

    return {
        "timestamp": datetime.fromtimestamp(
            ev.TimeGenerated.timestamp()
        ).isoformat(),
        "event_id":  ev.EventID,
        "username":  username,
        "computer":  ev.ComputerName,
        "process":   process,
        "source":    "Sysmon",
        "message":   "",
    }


def send_events(events: list, server_url: str) -> bool:
    """POST events to the ITDS analysis server."""
    if not events:
        return True

    payload = json.dumps({
        "events":     events,
        "agent_host": os.environ.get("COMPUTERNAME", "unknown"),
        "timestamp":  datetime.now().isoformat(),
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{server_url}/api/ingest",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                logger.info(f"Sent {len(events)} events → {server_url}")
                return True
            logger.warning(f"Server returned {resp.status}")
            return False
    except urllib.error.URLError as e:
        logger.warning(f"Server unreachable ({server_url}): {e.reason}")
        return False
    except Exception as e:
        logger.warning(f"Send failed: {e}")
        return False


def run(server_url: str, interval: int) -> None:
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   ITDS Windows Endpoint Agent v1.0          ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
    logger.info(f"Server: {server_url}")
    logger.info(f"Poll interval: {interval}s")
    logger.info("Press Ctrl+C to stop.\n")

    bookmark = load_bookmark()
    consecutive_failures = 0

    while True:
        try:
            events, new_bookmark = collect_events(bookmark)

            if events:
                logger.info(f"Collected {len(events)} new events")
                success = send_events(events, server_url)
                if success:
                    bookmark = new_bookmark
                    save_bookmark(bookmark)
                    consecutive_failures = 0
                else:
                    consecutive_failures += 1
                    if consecutive_failures >= 5:
                        logger.error(
                            f"Server unreachable for {consecutive_failures} "
                            f"polls. Check ITDS server is running."
                        )
            else:
                logger.info("No new events.")
                bookmark = new_bookmark
                save_bookmark(bookmark)

            time.sleep(interval)

        except KeyboardInterrupt:
            logger.info("Agent stopped.")
            break
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ITDS Windows Endpoint Agent")
    parser.add_argument(
        "--server", default="http://192.168.100.10:5000",
        help="ITDS server URL (default: http://192.168.100.10:5000)"
    )
    parser.add_argument(
        "--interval", type=int, default=30,
        help="Poll interval in seconds (default: 30)"
    )
    args = parser.parse_args()
    run(args.server, args.interval)
