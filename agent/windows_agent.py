r"""
agent/windows_agent.py
───────────────────────
ITDS Windows Endpoint Agent — XML parsing version.

Uses the modern EvtQuery + EvtRender API to read Windows Event Log
and Sysmon events as XML. This is reliable across all Sysmon versions
(the older StringInserts method returned empty fields on some versions).

HOW TO RUN (Administrator PowerShell on Windows 10):
  set PYTHONIOENCODING=utf-8
  python agent\windows_agent.py --server http://192.168.1.38:5000 --fresh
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
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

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

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
# Windows writes "-" (and occasionally "N/A") into Security event user
# fields when no principal applies. These are null placeholders, not
# accounts, and must not become tracked users.
NULL_PLACEHOLDERS = {"-", "--", "n/a", "na", "null", "none", "unknown"}
SYSTEM_ACCOUNTS = {"system", "local service", "network service", "",
                   "anonymous logon", "dwm-1", "dwm-2", "dwm-3",
                   "umfd-0", "umfd-1", "umfd-2", "umfd-3",
                   "defaultaccount", "wdagutilityaccount"}
BOOKMARK_FILE = "agent_bookmark.pkl"

# Sysmon records event times in UTC. Set this to your local timezone
# offset so timestamps and off-hours detection use the correct hour.
# Saudi Arabia = UTC+3. Change if deploying in another timezone.
LOCAL_UTC_OFFSET_HOURS = 3

# Events older than the agent's start time are ignored by default.
# A monitoring agent should observe activity from the moment it is
# deployed, not replay historical log entries it was not present for.
# This also prevents the analyst's own pre-test log-clearing command
# from being ingested as a detection. Override with --backfill.
AGENT_START_UTC = None

# Security Event IDs to monitor
SECURITY_EVENT_IDS = {4624, 4625, 4634, 4648, 4688, 4689, 4698, 4720, 4732, 7045}
# Sysmon Event IDs to monitor
# Sysmon process-create only. Network (3) and file-create (11) events
# are not used by any feature and a browser can emit hundreds per minute,
# which starves the read window of the process events that carry attack
# evidence. Collecting less here makes detection more reliable, not less.
SYSMON_EVENT_IDS = {1}

# Suspicious process names (for logging/awareness — detection is server-side)
SUSPICIOUS = {
    "mimikatz.exe", "procdump.exe", "gsecdump.exe", "psexec.exe",
    "reg.exe", "powershell.exe", "cmd.exe", "rundll32.exe",
    "schtasks.exe", "net.exe", "whoami.exe", "systeminfo.exe",
}


def load_bookmark():
    if os.path.exists(BOOKMARK_FILE):
        with open(BOOKMARK_FILE, "rb") as f:
            return pickle.load(f)
    return {"security_rec": 0, "sysmon_rec": 0}


def save_bookmark(bookmark):
    with open(BOOKMARK_FILE, "wb") as f:
        pickle.dump(bookmark, f)


def clear_bookmark():
    if os.path.exists(BOOKMARK_FILE):
        os.remove(BOOKMARK_FILE)
        logger.info("Bookmark cleared — will re-read recent events.")


def _clean_username(raw):
    if not raw:
        return ""
    raw = raw.strip()
    if raw.startswith("S-1-"):
        return ""
    if "\\" in raw:
        raw = raw.split("\\")[-1]
    if raw.lower() in NULL_PLACEHOLDERS:
        return ""
    if raw.lower() in SYSTEM_ACCOUNTS:
        return ""
    if raw.endswith("$"):
        return ""
    return raw


def _parse_xml(xml_string):
    """Extract fields from event XML."""
    fields = {}
    try:
        root = ET.fromstring(xml_string)
        ed = root.find("e:EventData", NS)
        if ed is not None:
            for data in ed.findall("e:Data", NS):
                fields[data.get("Name")] = data.text or ""
        sys_el = root.find("e:System", NS)
        if sys_el is not None:
            eid = sys_el.find("e:EventID", NS)
            fields["_EventID"] = eid.text if eid is not None else ""
            tc = sys_el.find("e:TimeCreated", NS)
            if tc is not None:
                fields["_Time"] = tc.get("SystemTime", "")
            comp = sys_el.find("e:Computer", NS)
            fields["_Computer"] = comp.text if comp is not None else ""
    except Exception:
        pass
    return fields


def _read_log_xml(channel, event_ids, max_events=2000, since=None):
    """
    Read a Windows log channel using EvtQuery + EvtRender (XML).

    Filtering is done SERVER-SIDE via an XPath query rather than by
    scanning every event in Python. This matters on a busy endpoint:
    a browser alone can emit hundreds of Sysmon network (ID 3) and file
    (ID 11) events per minute, which would otherwise fill the read
    window and bury the process-create events that carry attack
    evidence. Letting Windows filter means we only pay for the events
    we actually care about.

    Reads newest-first and stops early once events predate `since`,
    so a quiet poll costs almost nothing.
    """
    import win32evtlog

    # XPath: match any of the event IDs we care about
    id_clause = " or ".join(f"EventID={i}" for i in sorted(event_ids))
    xpath = f"*[System[({id_clause})]]"

    events_out = []
    try:
        try:
            query = win32evtlog.EvtQuery(
                channel,
                win32evtlog.EvtQueryReverseDirection | win32evtlog.EvtQueryChannelPath,
                xpath,
            )
        except Exception:
            # Fall back to unfiltered read if the XPath form is rejected
            query = win32evtlog.EvtQuery(
                channel, win32evtlog.EvtQueryReverseDirection
            )

        fetched = 0
        stop = False
        while fetched < max_events and not stop:
            handles = win32evtlog.EvtNext(query, 50)
            if not handles:
                break
            for h in handles:
                xml_str = win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
                fields  = _parse_xml(xml_str)
                eid     = fields.get("_EventID", "")
                etime   = fields.get("_Time", "")

                # Reverse order: once we are older than the cutoff,
                # everything after this is older too — stop reading.
                if since and etime and etime < since:
                    stop = True
                    break

                if eid and int(eid) in event_ids:
                    events_out.append(fields)
                fetched += 1
                if fetched >= max_events:
                    break
    except Exception as e:
        logger.warning(f"{channel} read error: {e}")

    return events_out


def collect_events(bookmark):
    if sys.platform != "win32":
        logger.error("Agent must run on Windows.")
        return [], bookmark

    try:
        import win32evtlog  # noqa
    except ImportError:
        logger.error("pywin32 not installed. Run: pip install pywin32")
        return [], bookmark

    events = []
    new_bookmark = bookmark.copy()

    # ── Sysmon (process creation etc.) ───────────────────────
    # Cutoff = the later of (agent start, last bookmark) so the reader
    # stops as soon as it reaches events we have already processed.
    _sys_cut = max(filter(None, [AGENT_START_UTC, bookmark.get("sysmon_time", "")]), default=None)
    sysmon_events = _read_log_xml(
        "Microsoft-Windows-Sysmon/Operational", SYSMON_EVENT_IDS, since=_sys_cut
    )
    last_sysmon = bookmark.get("sysmon_time", "")
    newest_sysmon = last_sysmon

    for f in sysmon_events:
        etime = f.get("_Time", "")
        if AGENT_START_UTC and etime and etime < AGENT_START_UTC:
            continue          # predates agent start — not our observation window
        if last_sysmon and etime <= last_sysmon:
            continue
        if etime > newest_sysmon:
            newest_sysmon = etime

        eid = int(f.get("_EventID", "0"))
        if eid == 1:  # Process Create
            image    = f.get("Image", "")
            process  = image.split("\\")[-1] if "\\" in image else image
            cmdline  = f.get("CommandLine", "")
            parent   = f.get("ParentImage", "")
            parent   = parent.split("\\")[-1] if "\\" in parent else parent

            # Attribute to User; fall back to ParentUser when the process
            # runs as a service account but was launched by a real user
            # (e.g. elevated adversary tooling spawned from a user shell).
            username = _clean_username(f.get("User", ""))
            if not username:
                username = _clean_username(f.get("ParentUser", ""))

            if username:
                events.append(_make_event(
                    etime, 4688, username, f.get("_Computer", ""), process,
                    "Sysmon", cmdline=cmdline, parent=parent
                ))

    new_bookmark["sysmon_time"] = newest_sysmon

    # ── Security log ─────────────────────────────────────────
    _sec_cut = max(filter(None, [AGENT_START_UTC, bookmark.get("security_time", "")]), default=None)
    sec_events = _read_log_xml("Security", SECURITY_EVENT_IDS, since=_sec_cut)
    last_sec   = bookmark.get("security_time", "")
    newest_sec = last_sec

    for f in sec_events:
        etime = f.get("_Time", "")
        if AGENT_START_UTC and etime and etime < AGENT_START_UTC:
            continue          # predates agent start
        if last_sec and etime <= last_sec:
            continue
        if etime > newest_sec:
            newest_sec = etime

        eid = int(f.get("_EventID", "0"))
        # Attribute the event to the ACTOR, not the object acted upon.
        #
        # SubjectUserName is the account that performed the action;
        # TargetUserName is whatever the action was performed against.
        # For most events these coincide, but for account-management
        # events they do not, and preferring TargetUserName inverts the
        # attribution entirely. Executing T1136.001 (net user /add
        # T1136.001_CMD) writes event 4720 with SubjectUserName=Victim
        # and TargetUserName=T1136.001_CMD; reading the target first
        # attributed the account creation to the account that had just
        # been created rather than to the insider who created it, and
        # produced spurious one-event users such as "T1136.001_CMD" and
        # "Users" (a group name from net localgroup) in the dashboard.
        #
        # TargetUserName is retained as a fallback for logon events
        # (4624/4625), where the subject may be a system account and the
        # target is the account actually authenticating.
        username = ""
        for key in ("SubjectUserName", "TargetUserName"):
            username = _clean_username(f.get(key, ""))
            if username:
                break
        process = f.get("NewProcessName", "") or f.get("ProcessName", "")
        if "\\" in process:
            process = process.split("\\")[-1]

        if username:
            events.append(_make_event(
                etime, eid, username, f.get("_Computer", ""), process, "Security"
            ))

    new_bookmark["security_time"] = newest_sec

    return events, new_bookmark


def _make_event(time_str, event_id, username, computer, process, source,
                cmdline="", parent=""):
    # Sysmon records event times in UTC. Convert to local time so the
    # dashboard and off-hours detection use the correct wall-clock hour.
    # LOCAL_UTC_OFFSET_HOURS is set for the deployment timezone.
    ts = _utc_to_local(time_str)
    return {
        "timestamp": ts,
        "event_id":  event_id,
        "username":  username,
        "computer":  computer or "DESKTOP-6SSLK6R",
        "process":   process,
        "command_line": cmdline,
        "parent_process": parent,
        "source":    source,
        "message":   "",
    }


def _utc_to_local(time_str):
    """
    Convert a UTC ISO timestamp from Sysmon (e.g. 2026-07-17T19:00:00.000Z)
    to local time by applying LOCAL_UTC_OFFSET_HOURS. Windows event XML
    always stores SystemTime in UTC.
    """
    if not time_str:
        return datetime.now().isoformat()
    try:
        clean = time_str.replace("Z", "").split(".")[0]
        dt = datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S")
        dt = dt + timedelta(hours=LOCAL_UTC_OFFSET_HOURS)
        return dt.isoformat()
    except Exception:
        return time_str.replace("Z", "").split(".")[0]


def send_events(events, server_url):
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
                logger.info(f"Sent {len(events)} events to server")
                return True
            logger.warning(f"Server returned {resp.status}")
            return False
    except urllib.error.URLError as e:
        logger.warning(f"Server unreachable: {e.reason}")
        return False
    except Exception as e:
        logger.warning(f"Send failed: {e}")
        return False


def run(server_url, interval, fresh, backfill=False):
    global AGENT_START_UTC
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   ITDS Windows Endpoint Agent v2.3 (XML)    ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
    logger.info(f"Server:   {server_url}")
    logger.info(f"Interval: {interval}s")

    if backfill:
        AGENT_START_UTC = None
        logger.info("Mode:     BACKFILL — including historical log events")
    else:
        # Windows event XML stores SystemTime in UTC, so the cutoff must
        # also be UTC to compare correctly.
        AGENT_START_UTC = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        logger.info(f"Mode:     LIVE — ignoring events before {AGENT_START_UTC}Z")

    if fresh:
        clear_bookmark()

    bookmark = load_bookmark()
    logger.info("Press Ctrl+C to stop.\n")

    while True:
        try:
            events, bookmark = collect_events(bookmark)
            if events:
                logger.info(f"Collected {len(events)} new events")
                # Show a sample of what's being sent
                users = set(e["username"] for e in events)
                logger.info(f"  Users: {', '.join(sorted(users))}")
                if send_events(events, server_url):
                    save_bookmark(bookmark)
            else:
                logger.info("No new events.")
                save_bookmark(bookmark)
            time.sleep(interval)
        except KeyboardInterrupt:
            logger.info("Agent stopped.")
            break
        except Exception as e:
            logger.error(f"Error: {e}")
            import traceback
            traceback.print_exc()
            time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ITDS Windows Endpoint Agent v2.0")
    parser.add_argument("--server", default="http://192.168.1.38:5000")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--fresh", action="store_true",
                        help="Clear bookmark before starting")
    parser.add_argument("--backfill", action="store_true",
                        help="Also ingest events that occurred BEFORE the agent "
                             "started (default: live events only)")
    args = parser.parse_args()
    run(args.server, args.interval, args.fresh, args.backfill)
