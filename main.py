"""
main.py
────────
Entry point for the Insider Threat Detection System.

USAGE
─────
  Demo mode (simulated data):
      python main.py --mode demo

  Server mode (receives live events from Windows agent):
      python main.py --mode server

  CSV mode (analyse exported logs):
      python main.py --mode csv --csv path/to/logs.csv

  Custom port:
      python main.py --port 8080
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

# ── Logging setup ────────────────────────────────────────────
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


# ── Analysis pipeline ────────────────────────────────────────

def run_pipeline(logs: pd.DataFrame) -> tuple:
    """Run full detection pipeline on a set of logs."""
    logger.info(f"Running pipeline on {len(logs):,} events ...")

    features = extract_features(logs, window_hours=config.FEATURE_WINDOW_HOURS)
    if features.empty:
        logger.warning("No features extracted.")
        return pd.DataFrame(), pd.DataFrame(), pd.DataFrame()

    detector = InsiderThreatDetector()
    detector.train(features)
    scored  = detector.score(features)
    alerts  = generate_alerts(scored)

    if not alerts.empty:
        logger.info("Enriching alerts with Gemini ...")
        alerts = enrich_alerts(alerts)

    os.makedirs(config.DATA_DIR, exist_ok=True)
    scored.to_csv(config.SCORED_PATH, index=False)
    alerts.to_csv(config.ALERTS_PATH, index=False)
    detector.save(config.MODEL_PATH)

    _print_summary(scored, alerts)
    return features, scored, alerts


# ── Server mode background processor ─────────────────────────

def _live_processor(interval_seconds: int = 120) -> None:
    """
    Background thread that periodically processes live events
    received from the Windows agent via /api/ingest.

    Runs every `interval_seconds` (default 2 minutes).
    Skips if fewer than 10 new events have arrived since last run.
    """
    logger.info(
        f"Live processor started — re-analysing every {interval_seconds}s"
    )
    last_count = 0

    while True:
        time.sleep(interval_seconds)

        live_logs = dashboard_app._live_logs

        if live_logs.empty:
            logger.info("[Live Processor] No events received yet — waiting ...")
            continue

        current_count = len(live_logs)
        new_events    = current_count - last_count

        if new_events < 10:
            logger.info(
                f"[Live Processor] Only {new_events} new events — "
                f"waiting for more data ..."
            )
            continue

        logger.info(
            f"[Live Processor] Processing {current_count} total events "
            f"({new_events} new) ..."
        )

        try:
            features, scored, alerts = run_pipeline(live_logs.copy())
            if not scored.empty:
                dashboard_app.set_data(alerts, features, scored)
                logger.info("[Live Processor] Dashboard updated.")
            last_count = current_count
        except Exception as e:
            logger.error(f"[Live Processor] Pipeline error: {e}")


# ── Modes ─────────────────────────────────────────────────────

def mode_demo(args) -> None:
    """Run with 30 days of simulated data."""
    logger.info("MODE: demo  (simulated Windows Event Log data)")
    logs = generate_logs(days=30, anomaly_users=["eve"])
    os.makedirs(config.DATA_DIR, exist_ok=True)
    logs.to_csv(config.LOGS_PATH, index=False)
    logger.info(f"Simulated logs saved → {config.LOGS_PATH}")

    features, scored, alerts = run_pipeline(logs)
    if scored.empty:
        logger.error("Pipeline produced no results.")
        sys.exit(1)

    _launch_dashboard(alerts, features, scored, args.port)


def mode_server(args) -> None:
    """
    Server mode — designed to run on Ubuntu.
    1. Starts the Flask dashboard immediately (no data yet)
    2. Receives live events from the Windows agent via /api/ingest
    3. Background thread re-runs the detection pipeline every 2 minutes
    4. Dashboard updates automatically with new results
    """
    logger.info("MODE: server  (receiving live events from Windows agent)")
    logger.info(f"Listening for agent events on port {args.port}")
    logger.info(
        "Windows agent should point to: "
        f"http://<this-machine-ip>:{args.port}"
    )

    # Start background processor thread
    processor = threading.Thread(
        target=_live_processor,
        args=(120,),   # re-analyse every 2 minutes
        daemon=True,
    )
    processor.start()

    # Launch dashboard (empty at first — fills as events arrive)
    dashboard_app.set_data(
        pd.DataFrame(), pd.DataFrame(), pd.DataFrame()
    )

    print(f"\n  Dashboard → http://{config.DASHBOARD_HOST}:{args.port}")
    print("  Waiting for events from Windows agent ...")
    print("  Press Ctrl+C to stop.\n")

    dashboard_app.run(port=args.port)


def mode_csv(args) -> None:
    """Analyse previously exported CSV logs."""
    if not args.csv:
        logger.error("--csv PATH is required with --mode csv")
        sys.exit(1)
    logger.info(f"MODE: csv  ({args.csv})")
    logs = load_logs_from_csv(args.csv)

    features, scored, alerts = run_pipeline(logs)
    if scored.empty:
        logger.error("Pipeline produced no results.")
        sys.exit(1)

    _launch_dashboard(alerts, features, scored, args.port)


def _launch_dashboard(alerts, features, scored, port) -> None:
    if not alerts.empty or not scored.empty:
        print(f"\n  Dashboard → http://{config.DASHBOARD_HOST}:{port}")
        print("  Press Ctrl+C to stop.\n")
        dashboard_app.set_data(alerts, features, scored)
        dashboard_app.run(port=port)


# ── Entry point ───────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Insider Threat Detection System — MSc Cyber Security Project",
    )
    parser.add_argument(
        "--mode",
        choices=["demo", "server", "csv"],
        default="demo",
        help="demo = simulated data | server = receive from agent | csv = exported logs",
    )
    parser.add_argument(
        "--csv", type=str, metavar="PATH",
        help="CSV log file path (required for --mode csv)",
    )
    parser.add_argument(
        "--port", type=int, default=config.DASHBOARD_PORT,
        help=f"Dashboard port (default: {config.DASHBOARD_PORT})",
    )
    args = parser.parse_args()

    _banner()

    if args.mode == "demo":
        mode_demo(args)
    elif args.mode == "server":
        mode_server(args)
    elif args.mode == "csv":
        mode_csv(args)


# ── Helpers ───────────────────────────────────────────────────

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
            print(f"  {flag} [{row['risk_level']:6}] {row['username']:12} "
                  f"{row['window']}  →  {row['reason'][:70]}")
    print()


if __name__ == "__main__":
    main()
