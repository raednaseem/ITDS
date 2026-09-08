"""
dashboard/app.py
─────────────────
Flask web server powering the ITDS dashboard.

ROUTES
──────
GET  /                → Login page
POST /auth            → Authenticate user
GET  /dashboard       → Main dashboard (protected)
GET  /logout          → Logout
GET  /api/*           → REST API endpoints
POST /api/ingest      → Receive events from Windows agent
"""

import os
import sys
import logging

import pandas as pd
from flask import (
    Flask, jsonify, render_template,
    request, redirect, url_for, session
)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates")
app.secret_key = "itds-msc-cyber-2024-secret"

# ── Credentials ───────────────────────────────────────────────
USERS = {
    "admin":   "itds2024",
    "analyst": "cyber123",
}

# ── In-memory data store ──────────────────────────────────────
_alerts:    pd.DataFrame = pd.DataFrame()
_features:  pd.DataFrame = pd.DataFrame()
_scored:    pd.DataFrame = pd.DataFrame()
_live_logs: pd.DataFrame = pd.DataFrame()
_raw_logs:  pd.DataFrame = pd.DataFrame()


def set_data(alerts, features, scored, raw_logs=None):
    global _alerts, _features, _scored, _raw_logs
    _alerts   = alerts
    _features = features
    _scored   = scored
    if raw_logs is not None:
        _raw_logs = raw_logs


def run(host=None, port=None):
    app.run(
        host=host  or config.DASHBOARD_HOST,
        port=port  or config.DASHBOARD_PORT,
        debug=config.DEBUG_MODE,
    )


# ── Auth routes ───────────────────────────────────────────────

@app.route("/")
def index():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))
    return render_template("login.html", error=False)


@app.route("/auth", methods=["POST"])
def auth():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()
    if USERS.get(username) == password:
        session["logged_in"] = True
        session["username"]  = username
        return redirect(url_for("dashboard"))
    return render_template("login.html", error=True)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("index"))
    return render_template("index.html")


# ── Agent ingest ──────────────────────────────────────────────

@app.route("/api/ingest", methods=["POST"])
def ingest():
    global _live_logs
    try:
        data   = request.get_json(force=True)
        events = data.get("events", [])
        host   = data.get("agent_host", "unknown")
        if events:
            new_df = pd.DataFrame(events)
            new_df["timestamp"] = pd.to_datetime(new_df["timestamp"])
            _live_logs = pd.concat([_live_logs, new_df], ignore_index=True)
            logger.info(
                f"Agent [{host}] — received {len(events)} events "
                f"(total: {len(_live_logs)})"
            )
        return jsonify({"status": "ok", "received": len(events)}), 200
    except Exception as e:
        logger.error(f"Ingest error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/live_status")
def live_status():
    return jsonify({
        "live_events": len(_live_logs),
        "live_users":  int(_live_logs["username"].nunique()) if not _live_logs.empty else 0,
    })


# ── Dashboard API ─────────────────────────────────────────────

@app.route("/api/summary")
def summary():
    total_users  = int(_scored["username"].nunique())  if not _scored.empty  else 0
    high_count   = int((_alerts["risk_level"] == "HIGH").sum())   if not _alerts.empty else 0
    medium_count = int((_alerts["risk_level"] == "MEDIUM").sum()) if not _alerts.empty else 0
    records      = int(len(_scored))
    return jsonify({
        "total_users":        total_users,
        "high_risk_alerts":   high_count,
        "medium_risk_alerts": medium_count,
        "records_analysed":   records,
    })


@app.route("/api/alerts")
def alerts():
    if _alerts.empty:
        return jsonify([])
    return jsonify(_safe_records(_alerts))


@app.route("/api/risk_dist")
def risk_dist():
    if _scored.empty:
        return jsonify({"labels": [], "values": []})
    counts = _scored["risk_level"].value_counts()
    order  = [l for l in ["HIGH", "MEDIUM", "LOW"] if l in counts.index]
    return jsonify({
        "labels": order,
        "values": [int(counts[l]) for l in order],
    })


@app.route("/api/user_scores")
def user_scores():
    if _scored.empty:
        return jsonify({"labels": [], "values": []})

    # Report each user's WORST day, not their average.
    #
    # Averaging hides incidents: a user with twenty-one clean baseline
    # days and one severe attack day averaged to +0.118 and rendered as
    # the most normal user on the dashboard, despite that single day
    # scoring -0.345 and raising a HIGH alert. For an analyst-facing
    # view the relevant question is the most anomalous behaviour a user
    # exhibited, not their typical behaviour, so the minimum (most
    # negative) score is used.
    # Take each user's single most anomalous day, and report the risk
    # level the system actually assigned to that day — not a level
    # re-derived from the score. The two differ whenever the
    # threat-indicator layer caps a statistically unusual day at LOW,
    # which is the normal case for baseline users. Colouring the chart
    # from the raw score alone made the dashboard contradict itself:
    # a user could appear red while the alert counters correctly
    # showed zero alerts.
    idx = _scored.groupby("username")["anomaly_score"].idxmin()
    worst = _scored.loc[idx].sort_values("anomaly_score")
    return jsonify({
        "labels": worst["username"].tolist(),
        "values": worst["anomaly_score"].round(4).tolist(),
        "risk":   worst["risk_level"].astype(str).tolist(),
    })


@app.route("/api/timeline")
def timeline():
    if _alerts.empty:
        return jsonify({"labels": [], "high": [], "medium": []})
    df = _alerts.copy()
    df["date"] = pd.to_datetime(df["window"], errors="coerce").dt.date
    df = df.dropna(subset=["date"])
    pivot = (
        df.groupby(["date", "risk_level"])
          .size()
          .unstack(fill_value=0)
          .reindex(columns=["HIGH", "MEDIUM"], fill_value=0)
    )
    return jsonify({
        "labels": [str(d) for d in pivot.index],
        "high":   pivot["HIGH"].tolist(),
        "medium": pivot["MEDIUM"].tolist(),
    })


@app.route("/api/timeline_user/<username>")
def user_timeline(username: str):
    if _features.empty:
        return jsonify([])
    user_data = _features[_features["username"] == username].copy()
    if user_data.empty:
        return jsonify([])
    if not _scored.empty:
        scored_user = _scored[_scored["username"] == username][
            ["window", "risk_level", "anomaly_score"]
        ]
        user_data = user_data.merge(scored_user, on="window", how="left")
    user_data = user_data.sort_values("window")
    return jsonify(_safe_records(user_data))


@app.route("/api/user_activity/<username>/<date>")
def user_activity(username: str, date: str):
    """
    Return the actual raw events (processes, logins) for a specific
    user on a specific day. Lets the dashboard show exactly what
    the user did — useful for investigating an alert.
    """
    if _raw_logs.empty:
        return jsonify({"processes": [], "logins": 0, "failed": 0, "events": []})

    df = _raw_logs.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["date"] = df["timestamp"].dt.date.astype(str)

    day_data = df[(df["username"] == username) & (df["date"] == date)]
    if day_data.empty:
        return jsonify({"processes": [], "logins": 0, "failed": 0, "events": []})

    # Count process occurrences
    procs = day_data[day_data["process"] != ""]["process"].value_counts()
    process_list = [
        {"name": name, "count": int(count)}
        for name, count in procs.items()
    ]

    # Build timeline of events
    events = []
    for _, row in day_data.sort_values("timestamp").iterrows():
        ev_type = {
            4624: "Login", 4625: "Failed Login", 4634: "Logoff",
            4688: "Process", 4698: "Scheduled Task", 7045: "Service Installed",
            4648: "Remote Login",
        }.get(row["event_id"], f"Event {row['event_id']}")
        cmdline = (row.get("command_line", "") or "")
        events.append({
            "time":    row["timestamp"].strftime("%H:%M:%S"),
            "type":    ev_type,
            "process": row["process"] or "—",
            "computer": row.get("computer", ""),
            # Command line is the evidence: adversary tools often appear
            # here (cmd.exe /c gsecdump.exe) while the Image looks benign.
            "command_line": cmdline[:300],
            # Why this event is notable, derived from the SAME patterns the
            # detector uses. Computed server-side so the UI cannot drift
            # out of sync with detection logic.
            "flag": _flag_event(row["process"] or "", cmdline),
        })

    # Attach the LLM analysis for this day, if an alert exists
    alert_info = None
    if not _alerts.empty:
        match = _alerts[
            (_alerts["username"] == username) &
            (_alerts["window"].astype(str) == date)
        ]
        if not match.empty:
            a = match.iloc[0]
            alert_info = {
                "risk_level":     a.get("risk_level", ""),
                "anomaly_score":  float(a.get("anomaly_score", 0)),
                "narrative":      a.get("llm_narrative", ""),
                "mitre":          a.get("llm_mitre_techniques", "[]"),
                "attack_chain":   a.get("llm_attack_chain", ""),
                "ioc":            a.get("llm_ioc_indicators", ""),
                "action":         a.get("llm_recommended_action", ""),
                "category":       a.get("llm_threat_category", ""),
                "confidence":     a.get("llm_confidence", ""),
                "reason":         a.get("reason", ""),
            }

    return jsonify({
        "processes": process_list,
        "logins":    int((day_data["event_id"] == 4624).sum()),
        "failed":    int((day_data["event_id"] == 4625).sum()),
        "total_events": len(day_data),
        "events":    events[:100],  # cap at 100 for display
        "alert":     alert_info,
    })


@app.route("/api/user/<username>")
def user_detail(username: str):
    if _scored.empty:
        return jsonify([])
    ud = _scored[_scored["username"] == username]
    if ud.empty:
        return jsonify({"error": "User not found"}), 404
    return jsonify(_safe_records(ud))


@app.route("/api/threat_categories")
def threat_categories():
    if _alerts.empty or "llm_threat_category" not in _alerts.columns:
        return jsonify({"labels": [], "values": []})
    counts = _alerts["llm_threat_category"].value_counts()
    return jsonify({
        "labels": counts.index.tolist(),
        "values": counts.tolist(),
    })


# ── Helper ────────────────────────────────────────────────────

def _flag_event(process: str, cmdline: str):
    """
    Classify an event against the detector's own pattern sets.

    Returns a short label describing why the event is notable, or None.
    Importing the patterns from the feature extractor rather than
    re-declaring them here guarantees the highlighting shown to the
    analyst always reflects what the detector actually matched.
    """
    try:
        from processor import feature_extractor as fx
    except Exception:
        return None

    p = (process or "").lower()
    c = (cmdline or "").lower()
    if not p and not c:
        return None

    checks = [
        ("Attack tool",        lambda: p in fx.SUSPICIOUS_PROCESSES
                                or any(t in c for t in fx.SUSPICIOUS_PROCESSES)),
        ("Log clearing",       lambda: any(x in c for x in fx.LOG_CLEARING_PATTERNS)),
        ("Account creation",   lambda: any(x in c for x in fx.ACCOUNT_CREATION_PATTERNS)),
        ("Encoded command",    lambda: any(x in c for x in fx.ENCODED_COMMAND_PATTERNS)),
        ("Tool transfer",      lambda: any(x in c for x in fx.INGRESS_TRANSFER_PATTERNS)),
        ("Scheduled task",     lambda: any(x in c for x in fx.SCHEDULED_TASK_PATTERNS)),
        ("Service creation",   lambda: any(x in c for x in fx.SERVICE_CREATE_PATTERNS)),
    ]
    for label, test in checks:
        try:
            if test():
                return label
        except Exception:
            continue

    # Discovery commands are individually benign — marked, not alarmed.
    try:
        for tid, spec in fx.RECON_BY_TECHNIQUE.items():
            if p in spec["processes"] or any(x in c for x in spec["cmdline"]):
                return "Discovery"
    except Exception:
        pass
    return None


def _safe_records(df: pd.DataFrame) -> list:
    records = df.to_dict(orient="records")
    for r in records:
        for k, v in list(r.items()):
            try:
                if pd.isna(v):
                    r[k] = None
            except (TypeError, ValueError):
                pass
    return records
