"""
agent/attack_simulator.py
──────────────────────────
Sends insider-threat attack events DIRECTLY to the ITDS server,
bypassing Sysmon and the agent. This guarantees the dashboard
updates every time — reliable for live viva demos.

Events are attributed to the Victim user and timestamped NOW,
so they merge with the live baseline and trigger detection.

HOW TO USE (on Windows 10, normal PowerShell — no admin needed):
  Normal activity (Victim stays LOW risk):
    python agent\attack_simulator.py --type normal

  Attack (Victim jumps to HIGH risk):
    python agent\attack_simulator.py --type attack

  Custom server:
    python agent\attack_simulator.py --type attack --server http://192.168.1.38:5000
"""

import argparse
import json
import socket
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timedelta

USERNAME = "Victim"
COMPUTER = socket.gethostname() or "DESKTOP-6SSLK6R"


def banner(text):
    print()
    print("  +----------------------------------------------+")
    print(f"  |  {text:<44}|")
    print("  +----------------------------------------------+")
    print()


def send_events(events, server_url):
    payload = json.dumps({
        "events":     events,
        "agent_host": COMPUTER,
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
            data = json.loads(resp.read().decode("utf-8"))
            print(f"  -> Sent {data.get('received', 0)} events to server (total: {data})")
            return True
    except Exception as e:
        print(f"  -> Send failed: {e}")
        return False


def _ev(event_id, process="", hours_ago=0, minutes_ago=0):
    ts = datetime.now() - timedelta(hours=hours_ago, minutes=minutes_ago)
    return {
        "timestamp": ts.isoformat(),
        "event_id":  event_id,
        "username":  USERNAME,
        "computer":  COMPUTER,
        "process":   process,
        "source":    "Security" if event_id >= 4000 else "Sysmon",
        "message":   "",
    }


def normal_activity(server_url):
    """Generate normal events — Victim stays LOW risk."""
    banner("NORMAL ACTIVITY - Accessing files and folders")

    events = []
    # Normal 9am login
    events.append(_ev(4624, minutes_ago=30))
    # Standard office processes
    for proc in ["explorer.exe", "chrome.exe", "outlook.exe", "winword.exe",
                 "excel.exe", "teams.exe", "notepad.exe"]:
        events.append(_ev(4688, process=proc, minutes_ago=25))
    # Normal logoff would come later
    events.append(_ev(4634, minutes_ago=1))

    print(f"  Generating {len(events)} normal activity events ...")
    send_events(events, server_url)

    print()
    print("  Normal activity complete.")
    print("  -> Wait 15 seconds then refresh dashboard.")
    print("  -> Victim should remain LOW risk.")
    print()


def attack_activity(server_url):
    """Generate attack events — Victim jumps to HIGH risk."""
    banner("ATTACK SIMULATION - Insider Threat Behaviour")

    print("  Simulating insider threat attack chain:")
    print("  1. Off-hours login (2 AM)")
    print("  2. System reconnaissance")
    print("  3. Credential dumping tools")
    print("  4. Failed login attempts (brute force)")
    print("  5. Scheduled task persistence")
    print("  6. Lateral movement across machines")
    print()

    events = []

    # Off-hours login at 2 AM (set timestamp to 2 AM today)
    base = datetime.now().replace(hour=2, minute=0, second=0)
    def at(mins):
        return (base + timedelta(minutes=mins)).isoformat()

    def aev(event_id, process, mins, computer=COMPUTER):
        return {
            "timestamp": at(mins),
            "event_id":  event_id,
            "username":  USERNAME,
            "computer":  computer,
            "process":   process,
            "source":    "Security" if event_id >= 4000 else "Sysmon",
            "message":   "",
        }

    # 1. Off-hours login
    events.append(aev(4624, "", 0))

    # 2. Failed login attempts (brute force — 15 failures)
    print("  [1/6] Off-hours login + brute force attempts")
    for i in range(15):
        events.append(aev(4625, "", 1 + i))

    # 3. Reconnaissance tools
    print("  [2/6] System reconnaissance")
    for proc in ["systeminfo.exe", "net.exe", "whoami.exe", "ipconfig.exe",
                 "netstat.exe", "tasklist.exe", "nltest.exe", "arp.exe"]:
        events.append(aev(4688, proc, 20))

    # 4. Credential dumping tools (suspicious processes)
    print("  [3/6] Credential dumping tools")
    for proc in ["mimikatz.exe", "procdump.exe", "gsecdump.exe",
                 "lazagne.exe", "pwdump7.exe", "secretsdump.exe"]:
        events.append(aev(4688, proc, 25))

    # 5. Scheduled task persistence
    print("  [4/6] Scheduled task persistence")
    events.append(aev(4698, "schtasks.exe", 30))
    events.append(aev(4698, "schtasks.exe", 31))
    events.append(aev(4698, "schtasks.exe", 32))

    # 6. New service installed (persistence)
    print("  [5/6] Service installation")
    events.append(aev(7045, "evil_service.exe", 35))

    # 7. Lateral movement — access other computers
    print("  [6/6] Lateral movement across machines")
    for comp in ["SERVER-01", "WKSTN-ALICE", "WKSTN-BOB", "WKSTN-CHARLIE"]:
        events.append(aev(4648, "", 40, computer=comp))
        events.append(aev(4624, "", 41, computer=comp))

    print()
    print(f"  Generating {len(events)} attack events ...")
    send_events(events, server_url)

    print()
    print("  Attack simulation complete.")
    print("  -> Wait 15-30 seconds then refresh dashboard.")
    print("  -> Victim should now show HIGH risk alert with MITRE analysis.")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ITDS Attack Simulator")
    parser.add_argument("--type", choices=["normal", "attack"], default="attack")
    parser.add_argument("--server", default="http://192.168.1.38:5000")
    args = parser.parse_args()

    if args.type == "normal":
        normal_activity(args.server)
    else:
        attack_activity(args.server)
