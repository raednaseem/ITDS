"""
agent/windows_agent.py
───────────────────────
Lightweight Windows Endpoint Agent for the Insider Threat Detection System.

WHAT IT DOES
─────────────
1. Runs continuously in the background on the Windows 10 victim machine
2. Polls Windows Security Event Log and Sysmon every 30 seconds
3. Collects new events since the last poll (never sends duplicates)
4. Forwards events to the ITDS analysis server on Ubuntu via HTTP POST
5. Saves a bookmark so it resumes correctly after restarts

HOW TO RUN
───────────
  Normal mode (foreground):
    python windows_agent.py

  Custom server address:
    python windows_agent.py --server http://192.168.100.10:5000

  Custom poll interval:
    python windows_agent.py --interval 15

REQUIREMENTS
─────────────
  - Python 3.11+ installed on Windows
  - pywin32 installed: pip install pywin32
  - Run as Administrator for Security Event Log access

LEARNING NOTE
─────────────
This agent follows the same pattern as commercial EDR agents like
CrowdStrike Falcon and Microsoft Defender for Endpoint:
  - Lightweight process running on the endpoint
  - Periodic telemetry forwarding to a central analysis server
  - Local bookmark to avoid duplicate event transmission
  - Graceful reconnection if the server is temporarily unavailable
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

# ── Logging setup ────────────────────────────────────────────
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
MONITORED_EVENT_IDS = {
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

# Sysmon Event IDs
SYSMON_EVENT_IDS = {
    1:  "Process Create",
    3:  "Network Connect",
    5:  "Process Terminate",
    11: "File Create",
    12: "Registry Create",
    13: "Registry Set",
}

# Bookmark file — stores last event record number per log
BOOKMARK_FILE = "agent_bookmark.pkl"


def load_bookmark() -> dict:
    """Load the last processed record number for each log."""
    if os.path.exists(BOOKMARK_FILE):
        with open(BOOKMARK_FILE, "rb") as f:
            return pickle.load(f)
    return {"Security": 0, "Sysmon": 0}


def save_bookmark(bookmark: dict) -> None:
    """Save the last processed record number for each log."""
    with open(BOOKMARK_FILE, "wb") as f:
        pickle.dump(bookmark, f)


def collect_events(bookmark: dict) -> tuple[list, dict]:
    """
    Collect new events from Windows Security Log and Sysmon
    since the last bookmark position.

    Returns
    -------
    events   : list of event dicts
    bookmark : updated bookmark
    """
    if sys.platform != "win32":
        logger.error("Agent must run on Windows. Use --mode demo on other platforms.")
        return [], bookmark

    try:
        import win32evtlog
        import win32evtlogutil
        import win32con
    except ImportError:
        logger.error(
            "pywin32 not installed.\n"
            "Run: pip install pywin32\n"
            "Then: python Scripts/pywin32_postinstall.py -install"
        )
        return [], bookmark

    events = []
    new_bookmark = bookmark.copy()

    # ── Security Event Log ───────────────────────────────────
    try:
        handle = win32evtlog.OpenEventLog(None, "Security")
        flags  = (
            win32evtlog.EVENTLOG_FORWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        last_record = bookmark.get("Security", 0)
        latest_record = last_record

        while True:
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break
            for ev in batch:
                if ev.RecordNumber <= last_record:
                    continue
                if ev.EventID in MONITORED_EVENT_IDS:
                    events.append(_format_event(ev, "Security"))
                if ev.RecordNumber > latest_record:
                    latest_record = ev.RecordNumber

        new_bookmark["Security"] = latest_record
        win32evtlog.CloseEventLog(handle)

    except Exception as e:
        logger.warning(f"Security log read error: {e}")

    # ── Sysmon Event Log ─────────────────────────────────────
    try:
        handle = win32evtlog.OpenEventLog(None, "Microsoft-Windows-Sysmon/Operational")
        flags  = (
            win32evtlog.EVENTLOG_FORWARDS_READ |
            win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        last_record = bookmark.get("Sysmon", 0)
        latest_record = last_record

        while True:
            batch = win32evtlog.ReadEventLog(handle, flags, 0)
            if not batch:
                break
            for ev in batch:
                if ev.RecordNumber <= last_record:
                    continue
                if ev.EventID in SYSMON_EVENT_IDS:
                    events.append(_format_event(ev, "Sysmon"))
                if ev.RecordNumber > latest_record:
                    latest_record = ev.RecordNumber

        new_bookmark["Sysmon"] = latest_record
        win32evtlog.CloseEventLog(handle)

    except Exception as e:
        logger.warning(f"Sysmon log read error: {e}")

    return events, new_bookmark


def _format_event(event, source: str) -> dict:
    """Format a Windows event into a clean dictionary."""
    inserts = event.StringInserts or []

    # Extract username based on event ID and source
    username = ""
    process  = ""

    if source == "Security":
        if event.EventID in (4624, 4625, 4634, 4648):
            username = inserts[5] if len(inserts) > 5 else ""
        elif event.EventID == 4688:
            username = inserts[1] if len(inserts) > 1 else ""
            process  = inserts[5] if len(inserts) > 5 else ""
        elif event.EventID in (4698, 4720, 4732):
            username = inserts[1] if len(inserts) > 1 else ""

    elif source == "Sysmon":
        if event.EventID == 1:  # Process Create
            # Sysmon Event 1: Image is at index 4, User at index 12
            process  = inserts[4]  if len(inserts) > 4  else ""
            username = inserts[12] if len(inserts) > 12 else ""
            # Strip domain prefix from username (DOMAIN\user → user)
            if "\\" in username:
                username = username.split("\\")[-1]

    return {
        "timestamp": datetime.fromtimestamp(
            event.TimeGenerated.timestamp()
        ).isoformat(),
        "event_id":  event.EventID,
        "username":  username.strip() or "SYSTEM",
        "computer":  event.ComputerName,
        "process":   process.strip(),
        "source":    source,
        "message":   "; ".join(str(i) for i in inserts[:5]) if inserts else "",
    }


def send_events(events: list, server_url: str) -> bool:
    """
    POST events to the ITDS analysis server.

    Returns True on success, False on failure.
    """
    if not events:
        return True

    payload = json.dumps({
        "events":    events,
        "agent_host": os.environ.get("COMPUTERNAME", "unknown"),
        "timestamp": datetime.now().isoformat(),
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
                logger.info(f"Sent {len(events)} events to {server_url}")
                return True
            else:
                logger.warning(f"Server returned {resp.status}")
                return False
    except urllib.error.URLError as e:
        logger.warning(f"Could not reach server ({server_url}): {e.reason}")
        return False
    except Exception as e:
        logger.warning(f"Send failed: {e}")
        return False


def run(server_url: str, interval: int) -> None:
    """Main agent loop — poll, collect, send, repeat."""

    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   ITDS Windows Endpoint Agent v1.0          ║")
    print("  ║   Insider Threat Detection System           ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
    logger.info(f"Agent starting — server: {server_url}")
    logger.info(f"Poll interval: {interval} seconds")
    logger.info("Press Ctrl+C to stop.\n")

    bookmark = load_bookmark()
    consecutive_failures = 0

    while True:
        try:
            # Collect new events
            events, bookmark = collect_events(bookmark)

            if events:
                logger.info(f"Collected {len(events)} new events")
                success = send_events(events, server_url)

                if success:
                    # Only save bookmark on successful send
                    save_bookmark(bookmark)
                    consecutive_failures = 0
                else:
                    consecutive_failures += 1
                    logger.warning(
                        f"Send failed ({consecutive_failures} consecutive). "
                        f"Events will be retried next poll."
                    )
                    # Reset bookmark so events are retried
                    bookmark = load_bookmark()
            else:
                logger.info("No new events since last poll.")
                save_bookmark(bookmark)

            # Warn if server is consistently unreachable
            if consecutive_failures >= 5:
                logger.error(
                    f"Server unreachable for {consecutive_failures} polls. "
                    f"Check that ITDS server is running at {server_url}"
                )

            time.sleep(interval)

        except KeyboardInterrupt:
            logger.info("Agent stopped by user.")
            break
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ITDS Windows Endpoint Agent"
    )
    parser.add_argument(
        "--server",
        default="http://192.168.100.10:5000",
        help="ITDS server URL (default: http://192.168.100.10:5000)"
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=30,
        help="Poll interval in seconds (default: 30)"
    )
    args = parser.parse_args()
    run(args.server, args.interval)
