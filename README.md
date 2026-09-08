# Insider Threat Detection System (ITDS)
**MSc Cyber Security — Final Project**

---

## Overview

ITDS monitors Windows user behaviour and flags potential insider threats
using unsupervised machine learning (Isolation Forest).

It works by:
1. **Collecting** Windows Event Log data (or simulating it)
2. **Extracting** 13 behavioural features plus 5 behaviour-pattern
   indicators per user per day (18 columns in total)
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
│   ├── anomaly_detector.py        ← Isolation Forest model + alerts
│   ├── mitre_catalogue.py         ← Verified ATT&CK technique data
│   └── llm_enricher.py            ← Grounded LLM alert enrichment
│
├── agent/
│   └── windows_agent.py           ← Endpoint agent (Sysmon + Security logs)
│
├── evaluation/
│   ├── capture_technique.py       ← Captures one technique to labelled JSON
│   └── run_evaluation.py          ← Precision / recall / F1 + ablation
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

Then open **http://127.0.0.1:5000** in your browser, or
**http://<server-ip>:5000** from another machine — the dashboard
binds to `0.0.0.0` so the monitored endpoint can reach it.

Demo mode generates a **clean** 30-day synthetic baseline for five users
(Victim, alice, bob, charlie, dave) containing no threat behaviour, then
starts a live processor that ingests real telemetry from the Windows
endpoint agent every 15 seconds. All attack activity therefore comes from
techniques genuinely executed on the instrumented endpoint, not from
simulation.

To generate simulated threat behaviour instead — injected into the final
three days for the Victim account — use `--mode simulate`.

---

## Running Modes

| Mode | Command | Description |
|------|---------|-------------|
| Demo | `python main.py --mode demo` | Clean baseline + live agent ingestion |
| Simulate | `python main.py --mode simulate` | Synthetic threat behaviour, no endpoint needed |
| CSV | `python main.py --mode csv --csv logs.csv` | Analyse exported logs |

### Live telemetry (Windows endpoint)

Live data is supplied by a separate agent running on the monitored
endpoint, which forwards events to the analysis server over HTTP.

1. On the analysis server: `python main.py --mode demo`
2. On the Windows endpoint, in an **Administrator** PowerShell:
   ```
   python agent\windows_agent.py --server http://<server-ip>:5000 --fresh
   ```

Administrator rights are required because the Sysmon and Security event
logs are access-restricted by design.

Install Sysmon on the endpoint for process command-line data:
```
sysmon64.exe -accepteula -i sysmonconfig.xml
```

Some techniques additionally depend on the **Audit Other Object Access
Events** subcategory, which is disabled by default on Windows 10. Where
it is unavailable, detection falls back to command-line matching.

---

## Configuration (`config.py`)

| Setting | Default | Description |
|---------|---------|-------------|
| `CONTAMINATION_RATE` | `0.05` | Expected fraction of anomalies (5%) |
| `WORK_START_HOUR` | `8` | Start of normal working hours |
| `WORK_END_HOUR` | `18` | End of normal working hours |
| `RISK_HIGH_THRESHOLD` | `-0.08` | Score at or below this = HIGH risk |
| `RISK_MEDIUM_THRESHOLD` | `-0.03` | Score at or below this = MEDIUM risk |
| `RECON_BURST_THRESHOLD` | `3` | Distinct discovery techniques before a burst is flagged |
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

Five further behaviour-pattern indicators are derived from command
lines and supplied to the model alongside the above:

| Indicator | What it captures |
|-----------|-----------------|
| `recon_distinct` | Count of distinct discovery techniques observed |
| `log_clearing` | Event log clearing (T1070) |
| `account_creation` | Local account creation (T1136) |
| `encoded_command` | Encoded or in-memory execution (T1059) |
| `ingress_transfer` | Remote file download (T1105) |

---

## Output Files (`data/`)

| File | Contents |
|------|----------|
| `logs.csv` | Raw events (synthetic baseline; live agent events are held in memory) |
| `scored_features.csv` | All features with anomaly scores |
| `alerts.csv` | HIGH and MEDIUM risk alerts only |
| `model.pkl` | Serialised trained model |

---

## Key Technologies

- **Python 3.9+**
- **scikit-learn** — Isolation Forest anomaly detection
- **pandas / numpy** — Data processing and feature engineering
- **Flask** — REST API for the dashboard
- **Chart.js** — Interactive charts
- **pywin32** — Windows Event Log access (endpoint agent only)
- **Groq API** — LLM alert enrichment (optional; detection works without it)

---

## LLM Enrichment

Alerts are optionally enriched with a plain-language narrative and MITRE
ATT&CK attribution. To enable it, set an API key before starting:

```bash
export GROQ_API_KEY="your-key"
```

Technique attribution is **grounded**: the model is supplied with a
verified candidate set derived from the indicators that actually fired,
and any technique it returns outside that set is discarded. All technique
metadata in the output is taken from the local catalogue rather than from
the model. If the API is unavailable, detection continues and only the
narrative degrades.

---

## Evaluation

Detection performance is measured offline by replaying captured
telemetry, so results are reproducible without a running lab.

```bash
# On the Windows endpoint — capture one technique per file
python evaluation\capture_technique.py --technique T1003 --test 1
python evaluation\capture_technique.py --benign --label browsing

# On the analysis server — score the captures
python3 evaluation/run_evaluation.py --ablation --csv results.csv
```

Benign control captures are required: without them, precision is 1.0 by
construction.
