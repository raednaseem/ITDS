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


def set_data(alerts, features, scored):
    global _alerts, _features, _scored
    _alerts   = alerts
    _features = features
    _scored   = scored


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
    avg = (
        _scored.groupby("username")["anomaly_score"]
               .mean()
               .sort_values()
    )
    return jsonify({
        "labels": avg.index.tolist(),
        "values": avg.round(4).tolist(),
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
