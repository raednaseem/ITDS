"""
main.py
────────
Entry point for the Insider Threat Detection System.

USAGE
─────
  Demo mode (simulated data only):
      python main.py --mode demo

  Server mode (live agent events only):
      python main.py --mode server

  Hybrid mode (simulated baseline + live agent events) ← RECOMMENDED:
      python main.py --mode hybrid

  CSV mode:
      python main.py --mode csv --csv path/to/logs.csv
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
    """Run full detection pipeline on a set of logs."""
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
        logger.info(f"Enriching {len(alerts)} alert(s) with Gemini ...")
        alerts = enrich_alerts(alerts)

    os.makedirs(config.DATA_DIR, exist_ok=True)
    scored.to_csv(config.SCORED_PATH,  index=False)
    alerts.to_csv(config.ALERTS_PATH,  index=False)
    detector.save(config.MODEL_PATH)

    _print_summary(scored, alerts)
    return features, scored, alerts


# ── Live processor ────────────────────────────────────────────

def _live_processor(baseline_logs: pd.DataFrame, interval: int = 60) -> None:
    """
    Background thread.
    Every `interval` seconds:
      1. Takes the baseline logs (30 days simulated normal behaviour)
      2. Appends real live events from the Windows agent
      3. Re-runs the full pipeline
      4. Updates the dashboard

    The baseline ensures the Isolation Forest always has enough
    normal behaviour to contrast against — making attack activity
    stand out clearly.
    """
    logger.info(f"Live processor started — analysing every {interval}s")
    last_count = 0

    while True:
        time.sleep(interval)

        live_logs = dashboard_app._live_logs.copy()
        current_count = len(live_logs)

        if current_count == last_count and current_count > 0:
            logger.info("[Live Processor] No new events — skipping.")
            continue

        if live_logs.empty:
            logger.info("[Live Processor] No live events yet — waiting ...")
            continue

        # Merge baseline + live events
        combined = pd.concat(
            [baseline_logs, live_logs], ignore_index=True
        )
        combined = combined.drop_duplicates().sort_values("timestamp")

        logger.info(
            f"[Live Processor] Baseline: {len(baseline_logs):,} events | "
            f"Live: {len(live_logs):,} events | "
            f"Total: {len(combined):,} events"
        )

        try:
            features, scored, alerts = run_pipeline(
                combined, label="(baseline + live)"
            )
            if not scored.empty:
                dashboard_app.set_data(alerts, features, scored)
                logger.info("[Live Processor] Dashboard updated.")
            last_count = current_count
        except Exception as e:
            logger.error(f"[Live Processor] Error: {e}")
            import traceback
            traceback.print_exc()


# ── Modes ─────────────────────────────────────────────────────

def mode_demo(args) -> None:
    """Run with simulated data only."""
    logger.info("MODE: demo")
    logs = generate_logs(days=30, anomaly_users=["eve"])
    os.makedirs(config.DATA_DIR, exist_ok=True)
    logs.to_csv(config.LOGS_PATH, index=False)
    features, scored, alerts = run_pipeline(logs)
    if scored.empty:
        sys.exit(1)
    _launch_dashboard(alerts, features, scored, args.port)


def mode_hybrid(args) -> None:
    """
    Hybrid mode — RECOMMENDED for the lab setup.

    Generates a 30-day simulated baseline of normal user behaviour
    (no attacks), then starts the live server. As the Windows agent
    sends real events, they are merged with the baseline and re-analysed.

    Because the baseline contains 30 days of clean behaviour, any
    attack activity from Atomic Red Team will stand out immediately
    as a statistical anomaly and trigger HIGH risk alerts.
    """
    logger.info("MODE: hybrid  (simulated baseline + live agent events)")

    # Step 1 — Generate clean 30-day baseline (NO anomaly users)
    logger.info("Generating 30-day clean baseline ...")
    baseline = generate_logs(days=30, anomaly_users=[])
    os.makedirs(config.DATA_DIR, exist_ok=True)
    baseline.to_csv(config.LOGS_PATH, index=False)
    logger.info(f"Baseline ready — {len(baseline):,} events, "
                f"{baseline['username'].nunique()} users")

    # Step 2 — Run initial pipeline on baseline only
    logger.info("Running initial pipeline on baseline ...")
    features, scored, alerts = run_pipeline(baseline, label="(baseline only)")

    # Step 3 — Start live processor with baseline
    processor = threading.Thread(
        target=_live_processor,
        args=(baseline, 60),
        daemon=True,
    )
    processor.start()

    # Step 4 — Launch dashboard
    if not scored.empty:
        dashboard_app.set_data(alerts, features, scored)

    print(f"\n  Dashboard     → http://{config.DASHBOARD_HOST}:{args.port}")
    print("  Mode          → Hybrid (baseline + live)")
    print("  Baseline      → 30 days clean behaviour loaded")
    print("  Live updates  → every 60 seconds as agent sends events")
    print("\n  NOW run your attacks on Windows 10 — alerts will appear")
    print("  within 60 seconds of each attack.\n")
    print("  Press Ctrl+C to stop.\n")

    dashboard_app.run(port=args.port)


def mode_server(args) -> None:
    """Live only mode — no baseline."""
    logger.info("MODE: server  (live events only — no baseline)")

    processor = threading.Thread(
        target=_live_processor,
        args=(pd.DataFrame(), 60),
        daemon=True,
    )
    processor.start()

    dashboard_app.set_data(pd.DataFrame(), pd.DataFrame(), pd.DataFrame())

    print(f"\n  Dashboard → http://{config.DASHBOARD_HOST}:{args.port}")
    print("  Waiting for live events from Windows agent ...")
    print("  Note: Use --mode hybrid for better detection accuracy.\n")

    dashboard_app.run(port=args.port)


def mode_csv(args) -> None:
    if not args.csv:
        logger.error("--csv PATH is required")
        sys.exit(1)
    logs = load_logs_from_csv(args.csv)
    features, scored, alerts = run_pipeline(logs)
    _launch_dashboard(alerts, features, scored, args.port)


def _launch_dashboard(alerts, features, scored, port) -> None:
    print(f"\n  Dashboard → http://{config.DASHBOARD_HOST}:{port}")
    print("  Press Ctrl+C to stop.\n")
    dashboard_app.set_data(alerts, features, scored)
    dashboard_app.run(port=port)


# ── Entry point ───────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Insider Threat Detection System — MSc Cyber Security"
    )
    parser.add_argument(
        "--mode",
        choices=["demo", "server", "hybrid", "csv"],
        default="hybrid",
        help="hybrid = baseline+live (recommended) | demo = simulated | "
             "server = live only | csv = file",
    )
    parser.add_argument("--csv", type=str, metavar="PATH")
    parser.add_argument(
        "--port", type=int, default=config.DASHBOARD_PORT,
        help=f"Dashboard port (default: {config.DASHBOARD_PORT})",
    )
    args = parser.parse_args()

    _banner()

    if   args.mode == "demo":   mode_demo(args)
    elif args.mode == "hybrid": mode_hybrid(args)
    elif args.mode == "server": mode_server(args)
    elif args.mode == "csv":    mode_csv(args)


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
