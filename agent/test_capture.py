"""
agent/test_capture.py
──────────────────────
Diagnostic using win32evtlog.EvtQuery + EvtRender to get event XML.
This is the reliable way to read Sysmon when StringInserts is empty.

Run as Administrator on Windows 10:
  python agent\test_capture.py
"""

import sys
import xml.etree.ElementTree as ET

try:
    import win32evtlog
except ImportError:
    print("pywin32 not installed. Run: pip install pywin32")
    sys.exit(1)

SYSTEM_ACCOUNTS = {"system", "local service", "network service", ""}
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def clean_username(raw):
    if not raw:
        return ""
    raw = raw.strip()
    if raw.startswith("S-1-"):
        return ""
    if "\\" in raw:
        raw = raw.split("\\")[-1]
    if raw.lower() in SYSTEM_ACCOUNTS:
        return ""
    if raw.endswith("$"):
        return ""
    return raw


def parse_xml(xml_string):
    """Extract Data fields from event XML by Name attribute."""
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
    except Exception as e:
        pass
    return fields


print()
print("=" * 60)
print("  ITDS Agent Capture Diagnostic (EvtQuery + XML)")
print("=" * 60)
print()

try:
    # Use the modern EvtQuery API
    query = win32evtlog.EvtQuery(
        "Microsoft-Windows-Sysmon/Operational",
        win32evtlog.EvtQueryReverseDirection
    )

    count = 0
    sent = 0
    filtered = 0

    print("SYSMON PROCESS EVENTS (Event ID 1):")
    print("-" * 60)

    while count < 30:
        events = win32evtlog.EvtNext(query, 10)
        if not events:
            break

        for event in events:
            xml_str = win32evtlog.EvtRender(
                event, win32evtlog.EvtRenderEventXml
            )
            fields = parse_xml(xml_str)

            if fields.get("_EventID") != "1":
                continue

            count += 1
            image    = fields.get("Image", "")
            raw_user = fields.get("User", "")

            process = image.split("\\")[-1] if "\\" in image else image
            clean   = clean_username(raw_user)

            if clean:
                sent += 1
                status = f"-> SENT as '{clean}'"
            else:
                filtered += 1
                status = f"-> FILTERED (raw: '{raw_user}')"

            print(f"  {process:28} {status}")

            if count >= 30:
                break

    print()
    print(f"  SUMMARY: {sent} would be sent, {filtered} filtered")
    print()
    if sent > 0:
        print("  SUCCESS — agent can capture user activity via XML parsing!")
    else:
        print("  All events were system processes (normal when idle).")
        print("  Open some apps as Victim and run again.")

except AttributeError:
    print("  EvtQuery not available in this pywin32 version.")
    print("  Trying alternative method ...")
    # Fallback handled in main agent
except Exception as e:
    print(f"  Error: {e}")
    import traceback
    traceback.print_exc()

print()
print("=" * 60)
