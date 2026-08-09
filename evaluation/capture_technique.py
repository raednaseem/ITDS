r"""
evaluation/capture_technique.py
────────────────────────────────
Captures the Sysmon telemetry produced by a SINGLE Atomic Red Team
technique (or a benign control period) into a labelled JSON file.

WHY CAPTURE RATHER THAN READ THE LIVE DASHBOARD
───────────────────────────────────────────────
The deployed pipeline aggregates activity per user per DAY, so running
several techniques in one session merges them into a single feature
vector and a single alert. That is correct operational behaviour but
makes per-technique measurement impossible: technique 2's result would
be contaminated by technique 1's evidence.

Capturing each technique's events into its own file gives genuine
isolation, and replaying those files offline makes the evaluation
reproducible — metrics can be recomputed without re-running attacks.

USAGE (Administrator PowerShell, on the Windows endpoint)
─────────────────────────────────────────────────────────
  Attack sample:
    python evaluation\capture_technique.py --technique T1033 --test 1

  Benign control (needed for precision — see run_evaluation.py):
    python evaluation\capture_technique.py --benign --label browsing

The script records a start marker, waits for you to run the technique,
then captures every Sysmon process-creation event in that window.
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
import xml.etree.ElementTree as ET

try:
    import win32evtlog
except ImportError:
    print("pywin32 is required. Install with: pip install pywin32")
    sys.exit(1)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Must match the agent so captured events match what the agent would send.
LOCAL_UTC_OFFSET_HOURS = 3

NULL_PLACEHOLDERS = {"-", "--", "n/a", "na", "null", "none", "unknown"}
SYSTEM_ACCOUNTS = {"system", "local service", "network service", "",
                   "anonymous logon", "dwm-1", "dwm-2", "dwm-3",
                   "umfd-0", "umfd-1", "umfd-2", "umfd-3",
                   "defaultaccount", "wdagutilityaccount"}

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")


# ── Helpers (mirrored from the agent so captures are identical) ──────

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


def _utc_to_local(time_str):
    if not time_str:
        return datetime.now().isoformat()
    try:
        clean = time_str.replace("Z", "").split(".")[0]
        dt = datetime.strptime(clean, "%Y-%m-%dT%H:%M:%S")
        return (dt + timedelta(hours=LOCAL_UTC_OFFSET_HOURS)).isoformat()
    except Exception:
        return time_str.replace("Z", "").split(".")[0]


def _parse_xml(xml_string):
    fields = {}
    try:
        root = ET.fromstring(xml_string)
        ed = root.find("e:EventData", NS)
        if ed is not None:
            for d in ed.findall("e:Data", NS):
                fields[d.get("Name")] = d.text or ""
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


def read_events_since(since_utc, max_events=4000):
    """Read Sysmon process-creation events newer than `since_utc`."""
    out = []
    try:
        query = win32evtlog.EvtQuery(
            "Microsoft-Windows-Sysmon/Operational",
            win32evtlog.EvtQueryReverseDirection | win32evtlog.EvtQueryChannelPath,
            "*[System[(EventID=1)]]",
        )
        fetched, stop = 0, False
        while fetched < max_events and not stop:
            handles = win32evtlog.EvtNext(query, 50)
            if not handles:
                break
            for h in handles:
                f = _parse_xml(win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml))
                etime = f.get("_Time", "")
                if etime and etime < since_utc:
                    stop = True
                    break
                fetched += 1

                image = f.get("Image", "")
                process = image.split("\\")[-1] if "\\" in image else image
                username = _clean_username(f.get("User", "")) or \
                           _clean_username(f.get("ParentUser", ""))
                if not username:
                    continue

                parent = f.get("ParentImage", "")
                out.append({
                    "timestamp":      _utc_to_local(etime),
                    "event_id":       4688,
                    "username":       username,
                    "computer":       f.get("_Computer", ""),
                    "process":        process,
                    "command_line":   f.get("CommandLine", ""),
                    "parent_process": parent.split("\\")[-1] if "\\" in parent else parent,
                    "source":         "Sysmon",
                    "message":        "",
                })
    except Exception as e:
        print(f"  Error reading Sysmon log: {e}")
    return list(reversed(out))      # chronological order


# ── Main ─────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--technique", help="MITRE technique ID, e.g. T1033")
    ap.add_argument("--test", type=int, default=1, help="Atomic test number")
    ap.add_argument("--expect", nargs="*", default=None,
                    help="Technique IDs genuinely expected (defaults to --technique)")
    ap.add_argument("--benign", action="store_true",
                    help="Capture a benign control sample instead of an attack")
    ap.add_argument("--label", default="benign-activity",
                    help="Descriptive label for a benign capture")
    ap.add_argument("--settle", type=int, default=10,
                    help="Seconds to keep capturing after you press Enter")
    args = ap.parse_args()

    if not args.benign and not args.technique:
        ap.error("--technique is required unless --benign is set")

    os.makedirs(OUT_DIR, exist_ok=True)

    sample_id = (f"benign_{args.label}" if args.benign
                 else f"{args.technique}_test{args.test}")

    print()
    print("=" * 66)
    print(f"  CAPTURE: {sample_id}")
    print("=" * 66)

    # Marker must be UTC — Windows event SystemTime is stored in UTC.
    start_utc = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
    print(f"  Window opens at {start_utc}Z")
    print()
    if args.benign:
        print("  Now perform NORMAL activity (browse, open apps, edit files).")
        print("  Aim for 1-2 minutes so the sample is comparable to an attack run.")
    else:
        print("  Now run the technique in another Administrator window:")
        print(f"    Invoke-AtomicTest {args.technique} -TestNumbers {args.test}")
    print()
    input("  Press Enter when it has finished... ")

    print(f"  Settling for {args.settle}s to catch trailing events...")
    time.sleep(args.settle)

    events = read_events_since(start_utc)
    print(f"  Captured {len(events)} process-creation events.")

    if not events:
        print()
        print("  WARNING: no events captured. Check that this window is elevated")
        print("  and that Sysmon is running (Get-Service Sysmon64).")

    expected = args.expect if args.expect is not None else (
        [] if args.benign else [args.technique]
    )

    record = {
        "sample_id":           sample_id,
        "label":               "benign" if args.benign else "attack",
        "technique":           None if args.benign else args.technique,
        "test_number":         None if args.benign else args.test,
        "expected_techniques": expected,
        "captured_utc":        start_utc,
        "event_count":         len(events),
        "events":              events,
    }

    path = os.path.join(OUT_DIR, f"{sample_id}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)

    print(f"  Saved -> {path}")
    print()
    users = sorted({e["username"] for e in events})
    if users:
        print(f"  Users seen: {', '.join(users)}")
    procs = {}
    for e in events:
        procs[e["process"]] = procs.get(e["process"], 0) + 1
    for p, n in sorted(procs.items(), key=lambda x: -x[1])[:8]:
        print(f"    {n:>3}x  {p}")
    print("=" * 66)


if __name__ == "__main__":
    main()
