# ============================================================
#  Insider Threat Detection System — Configuration
# ============================================================

# ── Windows Event Log Settings ───────────────────────────────
EVENT_LOG_NAME   = "Security"
SYSMON_LOG_NAME  = "Microsoft-Windows-Sysmon/Operational"

# Event IDs the collector monitors
MONITORED_EVENT_IDS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4634: "Logoff",
    4648: "Logon with Explicit Credentials",
    4688: "Process Created",
    4689: "Process Terminated",
    4698: "Scheduled Task Created",
    4720: "User Account Created",
    4732: "User Added to Security Group",
    4756: "User Added to Universal Security Group",
    7045: "New Service Installed",
}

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
RISK_HIGH_THRESHOLD   = -0.15
RISK_MEDIUM_THRESHOLD = -0.05

# ── Dashboard ────────────────────────────────────────────────
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000
DEBUG_MODE     = False

# ── Storage Paths ────────────────────────────────────────────
DATA_DIR      = "data"
MODEL_PATH    = "data/model.pkl"
LOGS_PATH     = "data/logs.csv"
ALERTS_PATH   = "data/alerts.csv"
SCORED_PATH   = "data/scored_features.csv"
