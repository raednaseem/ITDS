"""
main.py
────────
Entry point for the Insider Threat Detection System.

USAGE
─────
  Demo mode (simulated data — works anywhere, no Windows required):
      python main.py --mode demo

  Live mode (reads real Windows Event Logs — requires Windows + Admin):
      python main.py --mode live

  CSV mode (analyse previously exported logs):
      python main.py --mode csv --csv path/to/logs.csv

  Skip the browser dashboard (just print results to terminal):
      python main.py --mode demo --no-dashboard

  Custom port:
      python main.py --port 8080

PIPELINE
────────
  1. Collect / load raw Windows Event Log events
  2. Extract 13 behavioural features per (user, day)
  3. Train Isolation Forest on the historical baseline
  4. Score all records → anomaly_score + risk_level
  5. Generate structured alerts (HIGH / MEDIUM only)
  6. Save results to data/  and launch the web dashboard
"""

import argparse
import logging
import os
import sys

import pandas as pd

import config
from collector.log_simulator     import generate_logs
from collector.windows_collector import collect_windows_logs, load_logs_from_csv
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


# ── Data acquisition ─────────────────────────────────────────

def acquire_logs(args) -> pd.DataFrame:
    if args.mode == "demo":
        logger.info("MODE: demo  (simulated Windows Event Log data)")
        logs = generate_logs(days=30, anomaly_users=["eve"])
        os.makedirs(config.DATA_DIR, exist_ok=True)
        logs.to_csv(config.LOGS_PATH, index=False)
        logger.info(f"Simulated logs saved → {config.LOGS_PATH}")
        return logs

    if args.mode == "live":
        logger.info("MODE: live  (real Windows Event Log)")
        if sys.platform != "win32":
            logger.error(
                "Live mode requires Windows.  "
                "Use --mode demo or --mode csv on other platforms."
            )
            sys.exit(1)
        logs = collect_windows_logs(
            event_ids=list(config.MONITORED_EVENT_IDS.keys()),
            hours_back=24,
        )
        if logs.empty:
            logger.error(
                "No events collected.  "
                "Ensure you are running as Administrator and Windows "
                "Security Auditing is enabled."
            )
            sys.exit(1)
        return logs

    if args.mode == "csv":
        if not args.csv:
            logger.error("--csv PATH is required with --mode csv")
            sys.exit(1)
        logger.info(f"MODE: csv  ({args.csv})")
        return load_logs_from_csv(args.csv)

    raise ValueError(f"Unknown mode: {args.mode}")


# ── Main pipeline ────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Insider Threat Detection System — MSc Cyber Security Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--mode", choices=["demo", "live", "csv"], default="demo",
        help="Data source  (default: demo)",
    )
    parser.add_argument(
        "--csv", type=str, metavar="PATH",
        help="CSV log file path  (required for --mode csv)",
    )
    parser.add_argument(
        "--no-dashboard", action="store_true",
        help="Print results only; do not start the web dashboard",
    )
    parser.add_argument(
        "--port", type=int, default=config.DASHBOARD_PORT,
        help=f"Dashboard port  (default: {config.DASHBOARD_PORT})",
    )
    args = parser.parse_args()

    _banner()

    # ── Step 1: Collect logs ─────────────────────────────────
    logs = acquire_logs(args)
    logger.info(f"Events loaded: {len(logs):,}")

    # ── Step 2: Extract features ─────────────────────────────
    logger.info("Extracting user behaviour features …")
    features = extract_features(logs, window_hours=config.FEATURE_WINDOW_HOURS)
    if features.empty:
        logger.error("No features extracted — check your log data.")
        sys.exit(1)

    # ── Step 3: Train Isolation Forest ───────────────────────
    logger.info("Training anomaly detection model …")
    detector = InsiderThreatDetector()
    detector.train(features)

    # ── Step 4: Score behaviour ──────────────────────────────
    logger.info("Scoring user behaviour …")
    scored = detector.score(features)

    # ── Step 5: Generate alerts ──────────────────────────────
    alerts = generate_alerts(scored)

    # ── Step 5b: LLM enrichment ──────────────────────────────
    if not alerts.empty:
        logger.info("Enriching alerts with LLM analysis (Claude API) …")
        alerts = enrich_alerts(alerts)
        logger.info("LLM enrichment complete.")

    # ── Step 6: Persist results ──────────────────────────────
    os.makedirs(config.DATA_DIR, exist_ok=True)
    scored.to_csv(config.SCORED_PATH,  index=False)
    alerts.to_csv(config.ALERTS_PATH,  index=False)
    detector.save(config.MODEL_PATH)

    # ── Print summary ────────────────────────────────────────
    _print_summary(scored, alerts)

    # ── Step 7: Launch dashboard ─────────────────────────────
    if not args.no_dashboard:
        print(f"\n  Dashboard → http://{config.DASHBOARD_HOST}:{args.port}")
        print("  Press Ctrl+C to stop.\n")
        dashboard_app.set_data(alerts, features, scored)
        dashboard_app.run(port=args.port)


# ── Helpers ──────────────────────────────────────────────────

def _banner() -> None:
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║   INSIDER THREAT DETECTION SYSTEM  v1.0     ║")
    print("  ║   MSc Cyber Security — Final Project        ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()


def _print_summary(scored: pd.DataFrame, alerts: pd.DataFrame) -> None:
    high   = alerts[alerts["risk_level"] == "HIGH"]
    medium = alerts[alerts["risk_level"] == "MEDIUM"]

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
