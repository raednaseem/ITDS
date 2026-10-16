# ============================================================
#  Insider Threat Detection System — Configuration
# ============================================================

# ── Behaviour Analysis ───────────────────────────────────────
FEATURE_WINDOW_HOURS = None   # None = daily windows; set int for hourly

# Isolation Forest contamination rate (expected fraction of anomalies)
# Typical enterprise range: 0.01 – 0.10
CONTAMINATION_RATE = 0.05

# Normal working hours (24-hour clock)
WORK_START_HOUR = 8    # 08:00
WORK_END_HOUR   = 18   # 18:00

# ── Risk Thresholds (Isolation Forest decision score) ────────
# More negative  →  more anomalous
RISK_HIGH_THRESHOLD   = -0.08
RISK_MEDIUM_THRESHOLD = -0.03

# Threat-indicator layer. True = indicators decide alerts (CAP/FLOOR);
# False = the anomaly score alone decides risk, i.e. the RQ3 ablation
# configuration applied to the live system.
USE_THREAT_INDICATORS = True

# ── Dashboard ────────────────────────────────────────────────
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
DEBUG_MODE     = False

# ── Storage Paths ────────────────────────────────────────────
DATA_DIR      = "data"
LOGS_PATH     = "data/logs.csv"
ALERTS_PATH   = "data/alerts.csv"
SCORED_PATH   = "data/scored_features.csv"

# ── Evaluation Baseline ──────────────────────────────────────
# The synthetic baseline covers the 30 days before a reference date, skipping
# weekends. If that date is "today", the number of weekdays in the window
# (20, 21 or 22) changes with the calendar, so the same seed produces a
# different baseline — and different anomaly scores — on different days.
# Evaluation therefore pins the reference date. 2026-08-11 is the day the
# evaluation captures were taken, so the baseline ends the day before them.
# The live system is unaffected and always uses the current date.
EVALUATION_BASELINE_DATE = "2026-08-11"
