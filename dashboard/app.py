"""
dashboard/app.py
─────────────────
Flask web server that powers the ITDS dashboard.

ROUTES
──────
GET /                    → Serves the HTML dashboard (index.html)
GET /api/summary         → High-level KPI counts (JSON)
GET /api/alerts          → All HIGH + MEDIUM alerts (JSON)
GET /api/risk_dist       → Risk level distribution for doughnut chart
GET /api/user_scores     → Per-user average anomaly score for bar chart
GET /api/timeline        → Alert counts per day for line chart
GET /api/user/<name>     → All scored records for a single user

LEARNING NOTE:
  The dashboard is a single-page application.  The HTML file (index.html)
  loads once; JavaScript then calls these /api/* endpoints to populate
  the charts and tables — no page reloads needed.  This pattern is called
  a REST API + SPA architecture.
"""

import os
import sys
import logging

import pandas as pd
from flask import Flask, jsonify, render_template, request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates")

# ── In-memory data store ─────────────────────────────────────
# Populated by main.py via set_data() before the server starts.
_alerts:  pd.DataFrame = pd.DataFrame()
_features: pd.DataFrame = pd.DataFrame()
_scored:  pd.DataFrame = pd.DataFrame()
_live_logs: pd.DataFrame = pd.DataFrame()  # populated by agent via /api/ingest


def set_data(
    alerts:   pd.DataFrame,
    features: pd.DataFrame,
    scored:   pd.DataFrame,
) -> None:
    """Called by main.py to inject analysis results into the server."""
    global _alerts, _features, _scored
    _alerts   = alerts
    _features = features
    _scored   = scored


def run(host: str | None = None, port: int | None = None) -> None:
    app.run(
        host=host  or config.DASHBOARD_HOST,
        port=port  or config.DASHBOARD_PORT,
        debug=config.DEBUG_MODE,
    )


# ── Routes ───────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/summary")
def summary():
    total_users  = int(_scored["username"].nunique())  if not _scored.empty  else 0
    high_count   = int((_alerts["risk_level"] == "HIGH").sum())   if not _alerts.empty else 0
    medium_count = int((_alerts["risk_level"] == "MEDIUM").sum()) if not _alerts.empty else 0
    records      = int(len(_scored))

    return jsonify({
        "total_users":          total_users,
        "high_risk_alerts":     high_count,
        "medium_risk_alerts":   medium_count,
        "records_analysed":     records,
    })


@app.route("/api/alerts")
def alerts():
    if _alerts.empty:
        return jsonify([])
    return jsonify(_safe_records(_alerts))


@app.route("/api/threat_categories")
def threat_categories():
    if _alerts.empty or "llm_threat_category" not in _alerts.columns:
        return jsonify({"labels": [], "values": []})
    counts = _alerts["llm_threat_category"].value_counts()
    return jsonify({
        "labels": counts.index.tolist(),
        "values": counts.tolist(),
    })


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


@app.route("/api/ingest", methods=["POST"])
def ingest():
    """Receive live events from the Windows endpoint agent."""
    global _live_logs
    try:
        data   = request.get_json(force=True)
        events = data.get("events", [])
        host   = data.get("agent_host", "unknown")
        if events:
            new_df = pd.DataFrame(events)
            new_df["timestamp"] = pd.to_datetime(new_df["timestamp"])
            _live_logs = pd.concat([_live_logs, new_df], ignore_index=True)
            logger.info(f"Agent [{host}] — received {len(events)} events "
                        f"(total: {len(_live_logs)})")
        return jsonify({"status": "ok", "received": len(events)}), 200
    except Exception as e:
        logger.error(f"Ingest error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/live_status")
def live_status():
    """Return live agent event count for dashboard status indicator."""
    return jsonify({
        "live_events": len(_live_logs),
        "live_users":  int(_live_logs["username"].nunique()) if not _live_logs.empty else 0,
    })


@app.route("/api/user/<username>")
def user_detail(username: str):
    if _scored.empty:
        return jsonify([])
    ud = _scored[_scored["username"] == username]
    if ud.empty:
        return jsonify({"error": "User not found"}), 404
    return jsonify(_safe_records(ud))


# ── Helpers ──────────────────────────────────────────────────

def _safe_records(df: pd.DataFrame) -> list:
    """Convert DataFrame to JSON-safe list of dicts."""
    records = df.to_dict(orient="records")
    for r in records:
        for k, v in list(r.items()):
            try:
                if pd.isna(v):
                    r[k] = None
            except (TypeError, ValueError):
                pass
    return records
