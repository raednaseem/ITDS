"""
agent/test_capture.py
──────────────────────
Diagnostic — shows ALL user-related fields in Sysmon Event 1 so we can
see which field holds the real user when Atomic Red Team runs an attack.

Run as Administrator on Windows 10:
  python agent\test_capture.py

Then in ANOTHER admin window run an Atomic test, e.g.:
  Invoke-AtomicTest T1003 -TestNumbers 1

Then run this script again and compare.
"""

import sys
import xml.etree.ElementTree as ET

try:
    import win32evtlog
except ImportError:
    print("pywin32 not installed. Run: pip install pywin32")
    sys.exit(1)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_xml(xml_string):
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
    except Exception:
        pass
    return fields


print()
print("=" * 70)
print("  SYSMON EVENT 1 — ALL USER FIELDS (last 20 process-create events)")
print("=" * 70)
print()

try:
    query = win32evtlog.EvtQuery(
        "Microsoft-Windows-Sysmon/Operational",
        win32evtlog.EvtQueryReverseDirection
    )

    count = 0
    while count < 20:
        handles = win32evtlog.EvtNext(query, 10)
        if not handles:
            break
        for h in handles:
            xml_str = win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
            f = parse_xml(xml_str)
            if f.get("_EventID") != "1":
                continue
            count += 1

            image  = f.get("Image", "")
            proc   = image.split("\\")[-1] if "\\" in image else image

            print(f"[{count}] {proc}")
            print(f"      Image:           {image}")
            print(f"      User:            {f.get('User','(none)')}")
            print(f"      ParentUser:      {f.get('ParentUser','(none)')}")
            print(f"      LogonId:         {f.get('LogonId','(none)')}")
            print(f"      ParentImage:     {f.get('ParentImage','(none)')}")
            print(f"      CommandLine:     {f.get('CommandLine','(none)')[:70]}")
            print()

            if count >= 20:
                break

except Exception as e:
    print(f"  Error: {e}")
    import traceback
    traceback.print_exc()

print("=" * 70)
print("  Look for which field shows 'Victim' when Atomic tools run.")
print("  Usually ParentUser or LogonId ties the attack back to Victim.")
print("=" * 70)
