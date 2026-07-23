"""
agent/test_capture.py
──────────────────────
Focused diagnostic — searches recent Sysmon events for RECON commands
(whoami, quser, wmic, qwinsta, systeminfo, net) and shows whether they
were logged, their timestamps, and their user attribution.

Run as Administrator AFTER running an Atomic recon test:
  python agent\test_capture.py
"""

import sys
import xml.etree.ElementTree as ET

try:
    import win32evtlog
except ImportError:
    print("pywin32 not installed. Run: pip install pywin32")
    sys.exit(1)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
RECON = ("whoami", "quser", "qwinsta", "wmic", "systeminfo",
         "net.exe", "net1.exe", "nltest", "tasklist", "ipconfig",
         "hostname", "arp")


def parse(xml_string):
    f = {}
    try:
        root = ET.fromstring(xml_string)
        ed = root.find("e:EventData", NS)
        if ed is not None:
            for d in ed.findall("e:Data", NS):
                f[d.get("Name")] = d.text or ""
        s = root.find("e:System", NS)
        if s is not None:
            e = s.find("e:EventID", NS)
            f["_EventID"] = e.text if e is not None else ""
            t = s.find("e:TimeCreated", NS)
            if t is not None:
                f["_Time"] = t.get("SystemTime", "")
    except Exception:
        pass
    return f


print()
print("=" * 68)
print("  RECON COMMAND SEARCH — last 400 Sysmon events")
print("=" * 68)
print()

found = 0
total_e1 = 0
try:
    q = win32evtlog.EvtQuery(
        "Microsoft-Windows-Sysmon/Operational",
        win32evtlog.EvtQueryReverseDirection
    )
    scanned = 0
    while scanned < 400:
        hs = win32evtlog.EvtNext(q, 20)
        if not hs:
            break
        for h in hs:
            f = parse(win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml))
            scanned += 1
            if f.get("_EventID") != "1":
                continue
            total_e1 += 1
            image = f.get("Image", "").lower()
            cmd   = f.get("CommandLine", "").lower()
            proc  = f.get("Image", "").split("\\")[-1]
            if any(r in image or r in cmd for r in RECON):
                found += 1
                print(f"[FOUND] {proc}")
                print(f"        Time (UTC):  {f.get('_Time','')}")
                print(f"        User:        {f.get('User','(none)')}")
                print(f"        ParentUser:  {f.get('ParentUser','(none)')}")
                print(f"        CommandLine: {f.get('CommandLine','')[:80]}")
                print()

    print("-" * 68)
    print(f"  Scanned {scanned} events, {total_e1} were process-create (Event 1).")
    print(f"  Found {found} recon-related processes.")
    if found == 0:
        print()
        print("  If 0 found but you ran a recon test, the events may have")
        print("  scrolled past the 400-event window (heavy Edge activity).")
        print("  Close Edge and re-run the test for a cleaner capture.")

except Exception as e:
    print(f"  Error: {e}")
    import traceback; traceback.print_exc()

print("=" * 68)
