"""
simulator/live_simulator.py
────────────────────────────
Live Demo Simulator — feeds 30 days of simulated events
to the dashboard day by day so you can watch it update
in real time during your demonstration.

HOW IT WORKS
─────────────
1. Generates 30 days of synthetic logs
2. Groups events by day
3. Sends each day to the ITDS server every few seconds
4. Dashboard updates automatically — normal days first, then attack days

HOW TO USE
───────────
  python3 simulator/live_simulator.py

  Custom speed (seconds between days):
    python3 simulator/live_simulator.py --speed 3

  Custom server:
    python3 simulator/live_simulator.py --server http://192.168.1.38:5000

DEMO FLOW
──────────
  Days 1-27  → Normal activity   → Dashboard shows LOW risk
  Days 28-30 → Attack activity   → HIGH risk alerts appear on dashboard
"""

import argparse
import json
import logging
import sys
import time
import urllib.request
import urllib.error
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from collector.log_simulator import generate_logs

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)-8s]  %(message)s",
    datefmt="%H:%M:%S",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("live-simulator")


def send_events(events: list, server_url: str) -> bool:
    if not events:
        return True

    payload = json.dumps({
        "events":     events,
        "agent_host": "LIVE-SIMULATOR",
        "timestamp":  events[-1]["timestamp"] if events else "",
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{server_url}/api/ingest",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception as e:
        logger.warning(f"Send failed: {e}")
        return False


def run(server_url: str, speed: float) -> None:
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   ITDS Live Demo Simulator                  ║")
    print("  ║   Streaming 30 days to dashboard            ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()

    logger.info("Generating 30-day simulation dataset ...")
    logs = generate_logs(days=30, anomaly_users=["Victim"])
    logger.info(f"Generated {len(logs):,} events across {logs['username'].nunique()} users")

    # Group events by day
    logs["date"] = logs["timestamp"].dt.date
    days = sorted(logs["date"].unique())
    total_days = len(days)
    attack_days = set(days[-3:])

    logger.info(f"Streaming {total_days} days → {server_url}")
    logger.info(f"Speed: {speed}s per day  |  Attack phase: last 3 days")
    logger.info("")
    logger.info("Open the dashboard now → http://192.168.1.38:5000")
    logger.info("Click User Timeline tab → select Victim")
    logger.info("")
    time.sleep(3)

    for i, day in enumerate(days, 1):
        day_logs = logs[logs["date"] == day]

        events = [
            {
                "timestamp": row["timestamp"].isoformat(),
                "event_id":  int(row["event_id"]),
                "username":  str(row["username"]),
                "computer":  str(row["computer"]),
                "process":   str(row["process"]) if row["process"] else "",
                "source":    str(row["source"]),
                "message":   "",
            }
            for _, row in day_logs.iterrows()
        ]

        is_attack = day in attack_days
        tag = " ⚠  ATTACK DAY" if is_attack else ""

        logger.info(
            f"Day {i:2}/{total_days}  [{('ATTACK' if is_attack else 'NORMAL')}]"
            f"  {day}  →  {len(events)} events{tag}"
        )

        send_events(events, server_url)

        # Pause between attack days for effect
        if is_attack:
            time.sleep(speed * 2)
        elif i < total_days:
            time.sleep(speed)

        # Warning before attack phase
        if i == total_days - 3:
            logger.info("")
            logger.info("  ================================================")
            logger.info("  ⚠  ATTACK PHASE STARTING IN 5 SECONDS")
            logger.info("  ⚠  Watch dashboard for HIGH risk alerts!")
            logger.info("  ================================================")
            logger.info("")
            time.sleep(5)

    logger.info("")
    logger.info("Simulation complete.")
    logger.info("Dashboard should now show HIGH risk alerts for Victim.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ITDS Live Demo Simulator")
    parser.add_argument(
        "--server", default="http://192.168.1.38:5000",
        help="ITDS server URL (default: http://192.168.1.38:5000)"
    )
    parser.add_argument(
        "--speed", type=float, default=2.0,
        help="Seconds between each day (default: 2.0)"
    )
    args = parser.parse_args()
    run(args.server, args.speed)
