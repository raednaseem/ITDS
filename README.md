# Insider Threat Detection System (ITDS)

ITDS monitors Windows user behaviour and flags potential insider threats. It is a
**hybrid** detector: rule-based threat indicators decide whether a day raises an
alert, an unsupervised **Isolation Forest** scores how unusual the day is, and a
**large language model** explains each alert using a verified MITRE ATT&CK catalogue.

## How it works

1. A **Windows endpoint agent** reads Sysmon and Security event logs and forwards
   events to the analysis server over HTTP.
2. A **synthetic baseline** of normal activity (30-day window, five users) is merged
   with the live events.
3. **Feature extraction** turns each user's day into 18 features.
4. Two layers assess each user-day:
   - **Threat indicators** — 11 rules checking for concrete attack behaviour
     (attack tools, log clearing, account creation, a reconnaissance burst, and so on).
   - **Isolation Forest** — scores how unusual the day is, retrained at start-up and
     whenever new events arrive.
5. **Risk decision** — if no indicator fires, risk is LOW however unusual the score.
   If an indicator fires, risk is at least MEDIUM, and the score decides whether it
   rises to HIGH.
6. **LLM enrichment** — MEDIUM and HIGH alerts are explained in plain language,
   grounded in a local catalogue of verified ATT&CK techniques.
7. The **dashboard** shows every user's risk, the underlying evidence and the
   explanations.

## Project structure

```
insider_threat_detector/
├── main.py                        ← Entry point — run this
├── config.py                      ← Tunable settings
├── requirements.txt
│
├── agent/
│   └── windows_agent.py           ← Endpoint agent (Sysmon + Security logs)
│
├── collector/
│   └── log_simulator.py           ← Synthetic baseline of normal activity
│
├── processor/
│   └── feature_extractor.py       ← Raw events → 18 features; detection patterns
│
├── detector/
│   ├── anomaly_detector.py        ← Isolation Forest, threat indicators, risk decision
│   ├── mitre_catalogue.py         ← Verified ATT&CK technique data
│   └── llm_enricher.py            ← Grounded LLM alert enrichment
│
├── evaluation/
│   ├── captures/                  ← THE DATASET: 27 labelled JSON capture files
│   ├── capture_technique.py       ← Captures one technique or benign activity to JSON
│   ├── run_evaluation.py          ← Precision / recall / F1, with ablation
│   ├── compare_models.py          ← Compares four unsupervised models
│   └── evaluate_llm.py            ← Reliability and actionability of LLM explanations
│
└── dashboard/
    ├── app.py                     ← Flask app: ingest endpoint, API and login
    └── templates/
        ├── index.html             ← Dashboard UI
        └── login.html             ← Login page
```

## Datasets

| Dataset | Used for | Source |
|---|---|---|
| Synthetic baseline | Training | Generated at run time by `collector/log_simulator.py`: five users over a 30-day window, weekends skipped (105 user-days). The seed and baseline date are fixed, so it is identical on every run. No file is stored. |
| Live captures | Testing | `evaluation/captures/`: 27 JSON files. 13 Atomic Red Team techniques (`T*.json`) and 14 normal-activity captures (`benign_*.json`). |

Each capture holds the Sysmon process-creation events (Event ID 1) recorded on the
Windows 10 endpoint while one technique or one normal activity ran, with its label
and expected ATT&CK techniques. The captures were recorded in the researcher's own
controlled lab environment and contain only the lab account and host names; they
contain no personal data.

## Quick start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

`pywin32` is installed on Windows only and is needed by the endpoint agent.

### 2. Start the analysis server

```bash
python3 main.py --mode demo
```

Open `http://127.0.0.1:5000` on the server, or `http://<server-ip>:5000` from another
machine. The dashboard binds to `0.0.0.0` so the endpoint can reach it.

The dashboard requires a login. **The default credentials are defined in
`dashboard/app.py` and must be changed before any real use.**

Demo mode generates a synthetic baseline for five users (Victim, alice, bob, charlie,
dave) containing no threat behaviour, then starts a processor that checks for new
endpoint events every 15 seconds. All attack activity comes from techniques genuinely
executed on the instrumented endpoint.

### 3. Start the endpoint agent (Windows)

In an Administrator PowerShell:

```powershell
python agent\windows_agent.py --server http://<server-ip>:5000 --fresh
```

Administrator rights are required because the Sysmon and Security event logs are
access-restricted by design. Install Sysmon first for process command-line data:

```powershell
sysmon64.exe -accepteula -i <your-sysmon-config>.xml
```

A Sysmon configuration file is not included in this repository. Any configuration
that records process creation (Event ID 1) is sufficient.

Some techniques also depend on the *Audit Other Object Access Events* subcategory,
which is disabled by default on Windows 10. Where it is unavailable, detection falls
back to command-line matching.

## Configuration

Settings in `config.py`:

| Setting | Default | Description |
|---|---|---|
| `CONTAMINATION_RATE` | 0.05 | Expected fraction of anomalies (5%) |
| `WORK_START_HOUR` | 8 | Start of normal working hours |
| `WORK_END_HOUR` | 18 | End of normal working hours |
| `RISK_HIGH_THRESHOLD` | -0.08 | Score at or below this = HIGH |
| `RISK_MEDIUM_THRESHOLD` | -0.03 | Score at or below this = MEDIUM |
| `USE_THREAT_INDICATORS` | True | False = anomaly score alone decides risk (ablation) |
| `EVALUATION_BASELINE_DATE` | 2026-08-11 | Fixed baseline date for reproducible evaluation |
| `DASHBOARD_PORT` | 5000 | Dashboard port |

Set in `processor/feature_extractor.py`:

| Setting | Default | Description |
|---|---|---|
| `RECON_BURST_THRESHOLD` | 3 | Distinct discovery techniques in one day before a reconnaissance burst is flagged |

## Features

Thirteen behavioural features:

| Feature | What it captures |
|---|---|
| `login_count` | Successful logons |
| `failed_login_count` | Failed logon attempts |
| `failed_login_ratio` | Failed logons as a share of all attempts |
| `unique_computers` | Distinct computers used (lateral movement) |
| `process_count` | Processes started (capped at 30) |
| `unique_processes` | Distinct programs started (capped at 20) |
| `suspicious_process_count` | Known attack tools (mimikatz, psexec, ...) |
| `off_hours_events` | Events outside 08:00–18:00 |
| `off_hours_ratio` | Share of activity outside working hours |
| `scheduled_tasks_created` | Scheduled-task creation (T1053.005) |
| `services_installed` | Service creation (T1543.003) |
| `session_duration_avg` | Average logon-to-logoff duration |
| `activity_spread` | Hours of the day with activity |

Five command-line features:

| Feature | What it captures |
|---|---|
| `recon_distinct` | Distinct discovery programs run |
| `log_clearing` | Event-log clearing (T1070) |
| `account_creation` | Local account creation (T1136) |
| `encoded_command` | Encoded or in-memory PowerShell (T1059) |
| `ingress_transfer` | Remote file download (T1105) |

Feature extraction also derives a reconnaissance-burst flag, used only by the threat
indicators, which fires when three or more distinct discovery techniques appear in
one day.

## LLM enrichment

To enable explanations, set an API key before starting the server:

```bash
export GROQ_API_KEY="your-key"
```

Technique attribution is grounded: the model receives a verified shortlist derived
from the indicators that fired, any technique it names outside that list is
discarded, and all technique details are taken from the local catalogue rather than
the model. Detection does not depend on the LLM; without a key, alerts are raised
without an explanation.

## Evaluation

Detection is measured offline by replaying captured telemetry, so results can be
reproduced without a running lab.

### Recording captures (Windows endpoint, optional)

Requires the Atomic Red Team PowerShell module (`Invoke-AtomicRedTeam`). The script
records a start marker, waits while you run the technique or activity, then saves
every Sysmon process-creation event in that window to one JSON file.

```powershell
python evaluation\capture_technique.py --technique T1003 --test 1
python evaluation\capture_technique.py --benign --label browsing
```

Benign captures are required: without them, precision is 1.0 by construction.

### Reproducing the results

The 27 captures used in the report are already in `evaluation/captures/`. Run all
commands on the analysis server from the `insider_threat_detector` folder.

| Step | Command | Report |
|---|---|---|
| 1. Detection and indicator ablation | `python3 evaluation/run_evaluation.py --ablation` | Tables 8 and 10 |
| 2. Repetition across seeds | `python3 evaluation/run_evaluation.py --seed 1 --ablation` (repeat with `--seed 7`, `13`, `99`) | Table 11 |
| 3. Reconnaissance threshold | see below | Table 12 |
| 4. Model comparison | `python3 evaluation/compare_models.py --seed 42` (repeat with `1`, `7`, `13`, `99`) | Table 13 |
| 5. LLM explanations | `export GROQ_API_KEY="your-key"` then `python3 evaluation/evaluate_llm.py` | Table 14 |

**Step 3.** Change the threshold to 2, then 4, restoring the file after each run:

```bash
cp processor/feature_extractor.py /tmp/fe.bak
sed -i 's/THRESHOLD = 3/THRESHOLD = 2/' processor/feature_extractor.py
python3 evaluation/run_evaluation.py
cp /tmp/fe.bak processor/feature_extractor.py
sed -i 's/THRESHOLD = 3/THRESHOLD = 4/' processor/feature_extractor.py
python3 evaluation/run_evaluation.py
cp /tmp/fe.bak processor/feature_extractor.py
```

**Expected results (seed 42, step 1):**

| | Precision | Recall | F1 | TP | FN | FP | TN |
|---|---|---|---|---|---|---|---|
| Indicators on (the system) | 0.889 | 0.615 | 0.727 | 8 | 5 | 1 | 13 |
| Indicators off (anomaly score alone) | 0.500 | 0.923 | 0.649 | 12 | 1 | 12 | 2 |

Threshold 2 gives precision 0.812 and recall 1.000; threshold 4 gives precision
0.875 and recall 0.538.

Steps 1–4 are deterministic and reproduce the report exactly. Step 5 calls a hosted
LLM, so the wording of the explanations varies between runs; the measures
(unsupported attributions and actionability) are what is reproduced.

## Output files (`data/`)

| File | Contents |
|---|---|
| `logs.csv` | Synthetic baseline events (live events are held in memory) |
| `scored_features.csv` | Every user-day with its features and anomaly score |
| `alerts.csv` | MEDIUM and HIGH alerts only |

## Technologies

All code in this repository is the author's own. The following third-party
components are used through their public interfaces:

- Python 3.9+ (tested with Python 3.14 on Ubuntu 26.04 LTS)
- scikit-learn — Isolation Forest and comparison models
- pandas / numpy — data processing and feature engineering
- Flask — ingest endpoint, API and dashboard
- Chart.js 4.4.0 and Google Fonts — dashboard charts and fonts (loaded from public CDNs)
- pywin32 — Windows event log access (endpoint agent only)
- Groq API (`openai/gpt-oss-120b`) — LLM enrichment (optional)
- Sysmon and Atomic Red Team — endpoint telemetry and attack emulation in the lab
- MITRE ATT&CK — technique catalogue
