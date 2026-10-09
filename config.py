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

# ── Dashboard ────────────────────────────────────────────────
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
DEBUG_MODE     = False

# ── Storage Paths ────────────────────────────────────────────
DATA_DIR      = "data"
LOGS_PATH     = "data/logs.csv"
ALERTS_PATH   = "data/alerts.csv"
SCORED_PATH   = "data/scored_features.csv"
