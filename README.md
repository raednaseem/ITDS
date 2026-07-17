# Insider Threat Detection System (ITDS)
**MSc Cyber Security (Specialist Route) — Final Project**

---

## Overview

ITDS monitors Windows user behaviour and flags potential insider threats
using unsupervised machine learning (Isolation Forest).

It works by:
1. **Collecting** Windows Event Log data (or simulating it)
2. **Extracting** 13 behavioural features per user per day
3. **Training** an Isolation Forest on the historical baseline
4. **Scoring** deviations from normal behaviour
5. **Displaying** results in a web dashboard with charts and alert table

---

## Project Structure

```
insider_threat_detector/
├── main.py                        ← Entry point — run this
├── config.py                      ← All tunable settings
├── requirements.txt
│
├── collector/
│   ├── windows_collector.py       ← Reads live Windows Event Logs
│   └── log_simulator.py           ← Generates synthetic data for demo
│
├── processor/
│   └── feature_extractor.py       ← Turns raw events → ML features
│
├── detector/
│   └── anomaly_detector.py        ← Isolation Forest model + alerts
│
└── dashboard/
    ├── app.py                     ← Flask REST API
    └── templates/index.html       ← Single-page dashboard UI
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

On Windows, also run:
```bash
python Scripts/pywin32_postinstall.py -install
```

### 2. Run in demo mode (works on any OS)

```bash
python main.py --mode demo
```

Then open **http://127.0.0.1:5000** in your browser.

The demo simulates 5 users over 30 days.  User **"eve"** exhibits
insider-threat behaviour in the final 3 days (off-hours logins,
credential stuffing, malicious tools, persistence mechanisms).

---

## Running Modes

| Mode | Command | Description |
|------|---------|-------------|
| Demo | `python main.py --mode demo` | Simulated data, works anywhere |
| Live | `python main.py --mode live` | Real Windows Event Logs (Admin required) |
| CSV  | `python main.py --mode csv --csv logs.csv` | Analyse exported logs |

### Live Mode (Windows Only)

1. Run **as Administrator**
2. Enable Security Auditing via Group Policy:
   - `secpol.msc` → Local Policies → Audit Policy
   - Enable: Logon Events, Process Tracking, Account Management
3. Install Sysmon for richer process data:
   ```
   sysmon64.exe -accepteula -i sysmonconfig.xml
   ```
4. Run: `python main.py --mode live`

---

## Configuration (`config.py`)

| Setting | Default | Description |
|---------|---------|-------------|
| `CONTAMINATION_RATE` | `0.05` | Expected fraction of anomalies (5%) |
| `WORK_START_HOUR` | `8` | Start of normal working hours |
| `WORK_END_HOUR` | `18` | End of normal working hours |
| `RISK_HIGH_THRESHOLD` | `-0.15` | Score below this = HIGH risk |
| `RISK_MEDIUM_THRESHOLD` | `-0.05` | Score below this = MEDIUM risk |
| `DASHBOARD_PORT` | `5000` | Web dashboard port |

---

## Features Extracted

| Feature | What it captures |
|---------|-----------------|
| `login_count` | Successful logons |
| `failed_login_count` | Failed logon attempts |
| `failed_login_ratio` | Brute-force indicator |
| `unique_computers` | Lateral movement indicator |
| `process_count` | Total processes launched |
| `unique_processes` | Process diversity |
| `suspicious_process_count` | Known threat tools (mimikatz, psexec…) |
| `off_hours_events` | Events outside 08:00–18:00 |
| `off_hours_ratio` | Proportion of off-hours activity |
| `scheduled_tasks_created` | Persistence (MITRE ATT&CK T1053) |
| `services_installed` | Persistence / privilege escalation |
| `session_duration_avg` | Average login→logoff duration |
| `activity_spread` | Hours of the day with activity |

---

## Output Files (`data/`)

| File | Contents |
|------|----------|
| `logs.csv` | Raw events (demo/live mode) |
| `scored_features.csv` | All features with anomaly scores |
| `alerts.csv` | HIGH and MEDIUM risk alerts only |
| `model.pkl` | Serialised trained model |

---

## Key Technologies

- **Python 3.11+**
- **scikit-learn** — Isolation Forest anomaly detection
- **pandas / numpy** — Data processing and feature engineering
- **Flask** — REST API for the dashboard
- **Chart.js** — Interactive charts
- **pywin32** — Windows Event Log access (live mode only)

---

## References

- Scarfone, K. & Mell, P. (2010). *Guide to Intrusion Detection and
  Prevention Systems*. NIST Special Publication 800-94.
- Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation Forest.
  *IEEE ICDM*, pp. 413–422.
- MITRE ATT&CK Framework — https://attack.mitre.org
- Buczak, A. L. & Guven, E. (2016). A Survey of Data Mining and
  Machine Learning Methods for Cybersecurity Intrusion Detection.
  *IEEE Communications Surveys & Tutorials*, 18(2), 1153–1176.
