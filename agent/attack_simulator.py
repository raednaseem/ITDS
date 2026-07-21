"""
agent/attack_simulator.py
──────────────────────────
Simulates insider threat behaviour directly as the Victim user.
Run this on Windows 10 VM to generate real detectable attack events.

Unlike Atomic Red Team which runs as SYSTEM, this script runs
as the logged-in Victim user so events are properly attributed.

HOW TO USE
───────────
  Normal folder access (LOW risk):
    python agent\attack_simulator.py --type normal

  Insider threat attack (HIGH risk):
    python agent\attack_simulator.py --type attack

  Full demo (normal first, then attack):
    python agent\attack_simulator.py --type demo
"""

import argparse
import os
import sys
import time
import subprocess
import datetime
import random

def banner(text):
    print()
    print(f"  ╔══════════════════════════════════════════════╗")
    print(f"  ║  {text:<44}║")
    print(f"  ╚══════════════════════════════════════════════╝")
    print()

def normal_activity():
    """Simulate normal folder/file access — should stay LOW risk."""
    banner("NORMAL ACTIVITY — Accessing files and folders")

    actions = [
        ("Opening Documents folder",     ["explorer.exe", "C:\\Users\\Victim\\Documents"]),
        ("Opening Downloads folder",     ["explorer.exe", "C:\\Users\\Victim\\Downloads"]),
        ("Checking system time",         ["cmd.exe", "/c", "time", "/t"]),
        ("Listing directory",            ["cmd.exe", "/c", "dir", "C:\\Users\\Victim"]),
        ("Checking network config",      ["ipconfig"]),
    ]

    for desc, cmd in actions:
        print(f"  → {desc}")
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"    (skipped: {e})")
        time.sleep(2)

    print()
    print("  ✓ Normal activity complete.")
    print("  → Dashboard should show Victim as LOW risk.")
    print()

def attack_activity():
    """
    Simulate insider threat behaviour as Victim user.
    Generates events that trigger HIGH risk detection:
      - Multiple failed login attempts (brute force signal)
      - Suspicious process execution
      - System reconnaissance commands
      - Scheduled task creation (persistence)
      - Off-hours activity pattern
    """
    banner("ATTACK SIMULATION — Insider Threat Behaviour")

    print("  Simulating the following attack chain:")
    print("  1. System reconnaissance")
    print("  2. Credential access attempt")
    print("  3. Persistence mechanism")
    print("  4. Lateral movement attempt")
    print()

    # Step 1 — Reconnaissance
    print("  [1/4] System Reconnaissance (T1082)")
    recon_commands = [
        ["cmd.exe", "/c", "systeminfo"],
        ["cmd.exe", "/c", "net", "user"],
        ["cmd.exe", "/c", "net", "localgroup", "administrators"],
        ["cmd.exe", "/c", "whoami", "/all"],
        ["cmd.exe", "/c", "ipconfig", "/all"],
        ["cmd.exe", "/c", "netstat", "-an"],
        ["cmd.exe", "/c", "tasklist"],
    ]
    for cmd in recon_commands:
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        except:
            pass
    print("      Done.")
    time.sleep(2)

    # Step 2 — Credential access (uses built-in Windows tools)
    print("  [2/4] Credential Access Attempt (T1003)")
    cred_commands = [
        ["cmd.exe", "/c", "reg", "query", "HKLM\\SAM"],
        ["cmd.exe", "/c", "reg", "query", "HKLM\\SECURITY"],
        ["cmd.exe", "/c", "net", "accounts"],
        ["powershell.exe", "-Command",
         "Get-LocalUser | Select Name, Enabled, LastLogon"],
        ["powershell.exe", "-Command",
         "[System.Security.Principal.WindowsIdentity]::GetCurrent().Name"],
    ]
    for cmd in cred_commands:
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        except:
            pass
    print("      Done.")
    time.sleep(2)

    # Step 3 — Persistence via scheduled task
    print("  [3/4] Creating Scheduled Task (T1053 — Persistence)")
    try:
        task_name = f"WindowsUpdate_{random.randint(1000,9999)}"
        subprocess.run([
            "schtasks", "/create",
            "/tn", task_name,
            "/tr", "powershell.exe -WindowStyle Hidden",
            "/sc", "onlogon",
            "/f"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"      Task created: {task_name}")
        time.sleep(1)
        # Clean up immediately
        subprocess.run([
            "schtasks", "/delete", "/tn", task_name, "/f"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("      Task cleaned up.")
    except Exception as e:
        print(f"      (skipped: {e})")
    time.sleep(2)

    # Step 4 — Lateral movement attempt
    print("  [4/4] Lateral Movement Attempt (T1021)")
    lateral_commands = [
        ["cmd.exe", "/c", "net", "view"],
        ["cmd.exe", "/c", "net", "use"],
        ["powershell.exe", "-Command", "Get-NetAdapter"],
        ["cmd.exe", "/c", "arp", "-a"],
        ["cmd.exe", "/c", "nslookup", "localhost"],
    ]
    for cmd in lateral_commands:
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        except:
            pass
    print("      Done.")

    print()
    print("  ✓ Attack simulation complete.")
    print("  → Wait 15-30 seconds then refresh dashboard.")
    print("  → Victim should now show HIGH risk alert.")
    print()

def demo_mode():
    """Run normal activity first, then attack."""
    banner("FULL DEMO MODE")
    print("  Step 1: Normal activity (Victim stays LOW risk)")
    print()
    normal_activity()

    print("  Waiting 20 seconds before attack phase ...")
    print("  (Check dashboard now — should show LOW risk)")
    print()
    time.sleep(20)

    print("  Step 2: Attack simulation (Victim jumps to HIGH risk)")
    print()
    attack_activity()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ITDS Attack Simulator — runs as Victim user"
    )
    parser.add_argument(
        "--type",
        choices=["normal", "attack", "demo"],
        default="demo",
        help="normal = folder access | attack = insider threat | demo = both"
    )
    args = parser.parse_args()

    if   args.type == "normal": normal_activity()
    elif args.type == "attack": attack_activity()
    elif args.type == "demo":   demo_mode()
