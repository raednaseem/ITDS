"""
main.py
────────
Entry point for the Insider Threat Detection System.

USAGE
─────
  Demo mode — for viva (loads baseline + receives live attacks):
      python3 main.py --mode demo

  Simulate mode — shows full 30 days including attacks:
      python3 main.py --mode simulate
"""

import argparse
import logging
import os
import sys
import time
import threading

import pandas as pd

import config
from collector.log_simulator     import generate_logs
from collector.windows_collector import load_logs_from_csv
from processor.feature_extractor import extract_features
from detector.anomaly_detector   import InsiderThreatDetector, generate_alerts
from detector.llm_enricher       import enrich_alerts
import dashboard.app as dashboard_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)-8s]  %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("itds.log", mode="w"),
    ],
)
logger = logging.getLogger("main")


# ── Pipeline ──────────────────────────────────────────────────

def run_pipeline(logs: pd.DataFrame, label: str = "") -> tuple:
    logger.info(f"Running pipeline on {len(logs):,} events {label}...")

    features = extract_features(logs, window_hours=config.FEATURE_WINDOW_HOURS)
    if features.empty:
        logger.warning("No features extracted.")
        return pd.DataFrame(), pd.DataFrame(), pd.DataFrame()

    detector = InsiderThreatDetector()
    detector.train(features)
    scored  = detector.score(features)
    alerts  = generate_alerts(scored)

    if not alerts.empty:
        logger.info(f"Enriching {len(alerts)} alert(s) with LLM ...")
        alerts = enrich_alerts(alerts)

    os.makedirs(config.DATA_DIR, exist_ok=True)
    scored.to_csv(config.SCORED_PATH, index=False)
    alerts.to_csv(config.ALERTS_PATH, index=False)
    detector.save(config.MODEL_PATH)

    _print_summary(scored, alerts)
    return features, scored, alerts


# ── Live processor ────────────────────────────────────────────

def _live_processor(baseline: pd.DataFrame, interval: int = 15) -> None:
    """
    Runs every `interval` seconds.
    Merges 30-day clean baseline with real live events from Windows agent.
    Re-runs full pipeline and updates dashboard.

    Normal folder access → Victim stays LOW risk
    Atomic Red Team attack → Victim jumps to HIGH risk
    """
    logger.info(f"Live processor started — updating every {interval}s")
    last_count = 0

    while True:
        time.sleep(interval)

        live_logs = dashboard_app._live_logs.copy()
        current_count = len(live_logs)

        if current_count == last_count:
            continue

        if live_logs.empty:
            continue

        # Merge clean baseline + real live events
        if not baseline.empty:
            combined = pd.concat(
                [baseline, live_logs], ignore_index=True
            ).drop_duplicates().sort_values("timestamp")
        else:
            combined = live_logs.copy()

        logger.info(
            f"[Live] {len(live_logs)} live events received "
            f"({current_count - last_count} new) — running pipeline ..."
        )

        try:
            features, scored, alerts = run_pipeline(
                combined, label="(baseline + live)"
            )
            if not scored.empty:
                dashboard_app.set_data(alerts, features, scored, raw_logs=combined)
                logger.info("[Live] Dashboard updated.")
            last_count = current_count
        except Exception as e:
            logger.error(f"[Live] Pipeline error: {e}")
            import traceback
            traceback.print_exc()


# ── Demo mode ─────────────────────────────────────────────────

def mode_demo(args) -> None:
    """
    VIVA DEMO MODE
    ──────────────
    1. Generates 30 days of clean normal Victim baseline (NO attacks)
    2. Runs initial pipeline — dashboard shows LOW risk for everyone
    3. Starts live processor (updates every 15 seconds)
    4. Windows agent sends real events from Windows 10 VM

    DEMO FLOW:
    - Show User Timeline → 30 days of normal Victim activity
    - Open a folder on Windows 10 → wait 15s → Victim stays LOW risk
    - Run Atomic Red Team → wait 15s → Victim jumps to HIGH risk
    """
    logger.info("MODE: demo  (30-day clean baseline + live agent updates)")

    # Generate 30 days of clean baseline — NO attacks at all
    logger.info("Generating 30-day clean baseline ...")
    baseline = generate_logs(days=30, anomaly_users=[])
    os.makedirs(config.DATA_DIR, exist_ok=True)
    baseline.to_csv(config.LOGS_PATH, index=False)
    logger.info(
        f"Baseline: {len(baseline):,} events | "
        f"{baseline['username'].nunique()} users | "
        f"Victim pattern is consistent and predictable"
    )

    # Run initial pipeline on clean baseline
    features, scored, alerts = run_pipeline(baseline, label="(clean baseline)")

    # Start live processor — updates every 15 seconds
    processor = threading.Thread(
        target=_live_processor,
        args=(baseline, 15),
        daemon=True,
    )
    processor.start()

    # Launch dashboard
    dashboard_app.set_data(
        alerts if not alerts.empty else pd.DataFrame(),
        features,
        scored,
        raw_logs=baseline,
    )

    print()
    print("  ╔══════════════════════════════════════════════════════════╗")
    print("  ║  ITDS DEMO MODE — READY FOR VIVA                        ║")
    print("  ╠══════════════════════════════════════════════════════════╣")
    print(f"  ║  Dashboard   →  http://192.168.1.38:{args.port}               ║")
    print("  ║  Baseline    →  30 days clean Victim activity loaded    ║")
    print("  ║  Live update →  every 15 seconds                        ║")
    print("  ╠══════════════════════════════════════════════════════════╣")
    print("  ║  DEMO STEPS:                                             ║")
    print("  ║  1. Show User Timeline → 30 days normal activity        ║")
    print("  ║  2. Start Windows agent (Administrator PowerShell)      ║")
    print("  ║     python agent\\windows_agent.py                       ║")
    print("  ║  3. Open a folder on Windows 10                         ║")
    print("  ║     → Wait 15s → Victim stays LOW risk                  ║")
    print("  ║  4. Run Atomic Red Team attack                          ║")
    print("  ║     Invoke-AtomicTest T1003 -TestNumbers 1              ║")
    print("  ║     → Wait 15s → Victim jumps to HIGH risk              ║")
    print("  ╚══════════════════════════════════════════════════════════╝")
    print()
    print("  Press Ctrl+C to stop.\n")

    dashboard_app.run(port=args.port)


# ── Simulate mode ─────────────────────────────────────────────

def mode_simulate(args) -> None:
    """
    SIMULATE MODE
    ─────────────
    Generates full 30-day story with Victim as insider threat.
    Days 1-27: Normal activity
    Days 28-30: Attack behaviour (off-hours, suspicious tools, failed logins)
    Use this to show the complete detection story without needing live attacks.
    """
    logger.info("MODE: simulate  (full 30-day story with Victim as threat)")

    logs = generate_logs(days=30, anomaly_users=["Victim"])
    os.makedirs(config.DATA_DIR, exist_ok=True)
    logs.to_csv(config.LOGS_PATH, index=False)

    features, scored, alerts = run_pipeline(logs)
    if scored.empty:
        logger.error("Pipeline produced no results.")
        sys.exit(1)

    print(f"\n  Dashboard → http://0.0.0.0:{args.port}")
    print("  Press Ctrl+C to stop.\n")
    dashboard_app.set_data(alerts, features, scored, raw_logs=logs)
    dashboard_app.run(port=args.port)


# ── CSV mode ──────────────────────────────────────────────────

def mode_csv(args) -> None:
    if not args.csv:
        logger.error("--csv PATH is required")
        sys.exit(1)
    logs = load_logs_from_csv(args.csv)
    features, scored, alerts = run_pipeline(logs)
    dashboard_app.set_data(alerts, features, scored)
    print(f"\n  Dashboard → http://0.0.0.0:{args.port}\n")
    dashboard_app.run(port=args.port)


# ── Entry point ───────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Insider Threat Detection System — MSc Cyber Security"
    )
    parser.add_argument(
        "--mode",
        choices=["demo", "simulate", "csv"],
        default="demo",
        help=(
            "demo     = 30-day baseline + live agent (use for viva)\n"
            "simulate = full 30-day story with attacks already included\n"
            "csv      = analyse exported log file"
        ),
    )
    parser.add_argument("--csv", type=str, metavar="PATH")
    parser.add_argument(
        "--port", type=int, default=config.DASHBOARD_PORT,
        help=f"Dashboard port (default: {config.DASHBOARD_PORT})",
    )
    args = parser.parse_args()

    _banner()

    if   args.mode == "demo":     mode_demo(args)
    elif args.mode == "simulate": mode_simulate(args)
    elif args.mode == "csv":      mode_csv(args)


def _banner() -> None:
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   INSIDER THREAT DETECTION SYSTEM  v1.0     ║")
    print("  ║   MSc Cyber Security — Final Project        ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()


def _print_summary(scored: pd.DataFrame, alerts: pd.DataFrame) -> None:
    if scored.empty:
        return
    high   = alerts[alerts["risk_level"] == "HIGH"]   if not alerts.empty else pd.DataFrame()
    medium = alerts[alerts["risk_level"] == "MEDIUM"] if not alerts.empty else pd.DataFrame()
    print()
    print("  ┌─────────────────────────────────┐")
    print("  │  DETECTION SUMMARY              │")
    print("  ├─────────────────────────────────┤")
    print(f"  │  Users analysed   : {scored['username'].nunique():<14} │")
    print(f"  │  Records scored   : {len(scored):<14,} │")
    print(f"  │  HIGH risk alerts : {len(high):<14} │")
    print(f"  │  MEDIUM alerts    : {len(medium):<14} │")
    print("  └─────────────────────────────────┘")
    if not alerts.empty:
        print()
        print("  Top alerts:")
        for _, row in alerts.head(5).iterrows():
            flag = "🔴" if row["risk_level"] == "HIGH" else "🟡"
            print(
                f"  {flag} [{row['risk_level']:6}] {row['username']:12} "
                f"{row['window']}  →  {row['reason'][:70]}"
            )
    print()


if __name__ == "__main__":
    main()
