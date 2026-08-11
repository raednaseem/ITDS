"""
detector/anomaly_detector.py
─────────────────────────────
Unsupervised anomaly detection using Isolation Forest.

WHY ISOLATION FOREST?
─────────────────────
Insider threat detection is fundamentally an anomaly detection problem:
  • We usually have NO labelled data ("this user was a threat").
  • The anomalies are rare — contamination_rate ≈ 1–10 %.
  • The feature space is moderately high-dimensional (13 features).

Isolation Forest isolates anomalies by randomly partitioning the data.
Anomalous points (rare, distinctive behaviour) require fewer partitions
to isolate — hence a lower decision_function score.

Score interpretation
────────────────────
  score > −0.05   →  LOW    (normal behaviour)
  score ≤ −0.05   →  MEDIUM (warrants monitoring)
  score ≤ −0.15   →  HIGH   (strong anomaly — investigate now)

PIPELINE
────────
  StandardScaler → IsolationForest
  StandardScaler z-scores each feature so that login_count (0–30)
  and off_hours_ratio (0–1) are on the same scale before the
  Isolation Forest sees them.
"""

import logging
import os
import pickle
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

logger = logging.getLogger(__name__)

# Columns fed into the ML model (must match feature_extractor output)
FEATURE_COLUMNS = [
    "login_count",
    "failed_login_count",
    "failed_login_ratio",
    "unique_computers",
    "process_count",
    "unique_processes",
    "suspicious_process_count",
    "off_hours_events",
    "off_hours_ratio",
    "scheduled_tasks_created",
    "services_installed",
    "session_duration_avg",
    "activity_spread",
    "recon_distinct",
    "log_clearing",
    "account_creation",
    "encoded_command",
    "ingress_transfer",
]


class InsiderThreatDetector:
    """
    Wraps a scikit-learn Pipeline (StandardScaler + IsolationForest).

    Usage
    -----
    detector = InsiderThreatDetector()
    detector.train(features_df)          # learn "normal" behaviour
    scored   = detector.score(new_df)    # flag anomalies
    alerts   = generate_alerts(scored)   # filter to HIGH / MEDIUM only
    detector.save("data/model.pkl")      # persist for later use
    """

    def __init__(self):
        self.pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(
                n_estimators=200,          # more trees → more stable scores
                contamination=config.CONTAMINATION_RATE,
                max_samples="auto",
                random_state=42,
                n_jobs=-1,                 # use all CPU cores
            )),
        ])
        self.is_trained = False

    # ── Training ─────────────────────────────────────────────

    def train(self, features: pd.DataFrame) -> None:
        """
        Fit the model on historical feature data.
        The more history (days × users) the better the baseline.

        Parameters
        ----------
        features : pd.DataFrame
            Output of feature_extractor.extract_features().
        """
        if features.empty:
            raise ValueError("Cannot train on an empty features DataFrame.")

        for _col in FEATURE_COLUMNS:
            if _col not in features.columns:
                features[_col] = 0
        X = features[FEATURE_COLUMNS].fillna(0)
        logger.info(
            f"Training Isolation Forest on {len(X):,} samples, "
            f"{len(FEATURE_COLUMNS)} features …"
        )
        self.pipeline.fit(X)
        self.is_trained = True
        logger.info("Training complete.")

    # ── Scoring ──────────────────────────────────────────────

    def score(self, features: pd.DataFrame) -> pd.DataFrame:
        """
        Score a features DataFrame and attach anomaly metadata.

        Returns the same DataFrame with three extra columns:
            anomaly_score  — raw Isolation Forest decision score
                             (more negative = more anomalous)
            is_anomaly     — bool  (True if score < threshold)
            risk_level     — "HIGH" | "MEDIUM" | "LOW"
        """
        if not self.is_trained:
            raise RuntimeError(
                "Model not trained.  Call detector.train(features) first."
            )
        if features.empty:
            return features

        for _col in FEATURE_COLUMNS:
            if _col not in features.columns:
                features[_col] = 0
        X = features[FEATURE_COLUMNS].fillna(0)

        scores      = self.pipeline.decision_function(X)
        predictions = self.pipeline.predict(X)        # −1 anomaly, +1 normal

        out = features.copy()
        out["anomaly_score"] = scores.round(5)
        out["is_anomaly"]    = (predictions == -1)
        # Apply risk level per-row so we can override to LOW when there
        # are no genuine threat indicators (avoids false positives from
        # sparse live-agent captures that differ structurally from the
        # baseline but contain nothing actually suspicious).
        out["risk_level"]    = out.apply(_row_to_risk, axis=1)

        n_anomalies = out["is_anomaly"].sum()
        logger.info(
            f"Scored {len(out):,} records — "
            f"{n_anomalies} anomalies detected."
        )
        return out

    # ── Persistence ──────────────────────────────────────────

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self, fh)
        logger.info(f"Model saved → {path}")

    @classmethod
    def load(cls, path: str) -> "InsiderThreatDetector":
        with open(path, "rb") as fh:
            obj = pickle.load(fh)
        logger.info(f"Model loaded ← {path}")
        return obj


# ── Alert generation ─────────────────────────────────────────

def generate_alerts(scored: pd.DataFrame) -> pd.DataFrame:
    """
    Filter scored records to HIGH and MEDIUM risk, sort by severity,
    and attach a human-readable reason string.

    Parameters
    ----------
    scored : pd.DataFrame  Output of InsiderThreatDetector.score()

    Returns
    -------
    pd.DataFrame  of alerts, sorted HIGH first.
    """
    alerts = scored[scored["risk_level"].isin(["HIGH", "MEDIUM"])].copy()

    priority = {"HIGH": 0, "MEDIUM": 1}
    alerts["_p"] = alerts["risk_level"].map(priority)
    alerts = (
        alerts.sort_values(["_p", "anomaly_score"])
              .drop(columns=["_p"])
              .reset_index(drop=True)
    )
    alerts["reason"] = alerts.apply(_explain, axis=1)
    return alerts


# ── Helpers ──────────────────────────────────────────────────

def _score_to_risk(score: float) -> str:
    if score <= config.RISK_HIGH_THRESHOLD:
        return "HIGH"
    if score <= config.RISK_MEDIUM_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def _has_threat_indicators(row: pd.Series) -> bool:
    """
    Return True if the row contains at least one genuine threat signal.

    The Isolation Forest can flag a day as anomalous purely because it is
    structurally different from the baseline (e.g. a sparse live-agent
    capture with no login event). To avoid these false positives, a day is
    only allowed to escalate to HIGH/MEDIUM if it also shows at least one
    real indicator of compromise. This mirrors how a human analyst reasons:
    "unusual" alone is not "threatening" — there must be something concrete.
    """
    return (
        row.get("suspicious_process_count", 0) > 0 or
        row.get("failed_login_count", 0) > 5      or
        row.get("off_hours_ratio", 0) > 0.50      or
        row.get("scheduled_tasks_created", 0) > 0 or
        row.get("services_installed", 0) > 0      or
        row.get("unique_computers", 0) > 3        or
        # ── Multi-modal detection signals ────────────────────────
        row.get("recon_burst", 0) > 0             or  # T1033/T1082/T1087/T1016/T1057/T1018
        row.get("log_clearing", 0) > 0            or  # T1070 Indicator Removal
        row.get("account_creation", 0) > 0        or  # T1136 Create Account
        row.get("encoded_command", 0) > 0         or  # T1059 Command & Scripting
        row.get("ingress_transfer", 0) > 0            # T1105 Ingress Tool Transfer
    )


def _row_to_risk(row: pd.Series) -> str:
    """
    Map a scored row to a risk level by combining the statistical anomaly
    score with corroborating threat indicators.

    The two signals answer different questions. The anomaly score measures
    how far behaviour deviates from the learned baseline; it says nothing
    about whether that deviation is threatening. A threat indicator
    identifies a specific adversary behaviour (a credential-dumping tool,
    log clearing, service installation); it says nothing about how unusual
    the day was overall. Neither is sufficient alone.

    The indicator layer therefore acts in BOTH directions:

      CAP   — no indicator fired: risk cannot exceed LOW, however extreme
              the anomaly score. Statistically unusual is not threatening.
              Evaluation showed an idle endpoint scoring as anomalously as
              deliberate event-log clearing, so score alone is not a safe
              basis for escalation.

      FLOOR — an indicator fired: risk is at least MEDIUM, however mild the
              anomaly score. A confirmed adversary behaviour warrants
              analyst attention even when the day looks statistically
              ordinary, which is precisely the case for a low-volume
              targeted action such as creating a single scheduled task.

    An earlier implementation applied the cap without the floor. That
    asymmetry meant techniques the system had positively identified were
    still reported as LOW because their statistical footprint was small,
    which suppressed genuine detections and understated recall.
    """
    base_risk = _score_to_risk(row.get("anomaly_score", 0))
    has_indicator = _has_threat_indicators(row)

    # CAP: statistically unusual, but nothing concrete to act on.
    if not has_indicator:
        return "LOW"

    # FLOOR: a concrete adversary behaviour was observed. The score may
    # still raise this to HIGH, but it may not reduce it below MEDIUM.
    if base_risk == "LOW":
        return "MEDIUM"

    return base_risk


def _explain(row: pd.Series) -> str:
    """Generate a plain-English explanation of the alert."""
    reasons = []

    if row.get("failed_login_ratio", 0) > 0.30:
        reasons.append(
            f"High failed-login ratio ({row['failed_login_ratio']:.0%})"
        )
    if row.get("off_hours_ratio", 0) > 0.50:
        reasons.append(
            f"Majority of activity outside work hours ({row['off_hours_ratio']:.0%})"
        )
    if row.get("suspicious_process_count", 0) > 0:
        n = int(row["suspicious_process_count"])
        reasons.append(f"{n} known threat tool(s) executed")
    if row.get("scheduled_tasks_created", 0) > 2:
        reasons.append(
            f"{int(row['scheduled_tasks_created'])} scheduled tasks created (persistence)"
        )
    if row.get("unique_computers", 0) > 3:
        reasons.append(
            f"Accessed {int(row['unique_computers'])} different computers (lateral movement)"
        )
    if row.get("services_installed", 0) > 0:
        reasons.append(
            f"{int(row['services_installed'])} new service(s) installed"
        )
    if row.get("failed_login_count", 0) > 10:
        reasons.append(
            f"{int(row['failed_login_count'])} failed logins (possible brute force)"
        )
    if row.get("recon_burst", 0) > 0:
        reasons.append(
            f"Reconnaissance burst — {int(row.get('recon_distinct', 0))} distinct "
            f"discovery commands (system/account/network enumeration)"
        )
    if row.get("log_clearing", 0) > 0:
        reasons.append("Event log clearing detected (anti-forensics / T1070)")
    if row.get("account_creation", 0) > 0:
        reasons.append("Account creation/modification detected (T1136)")
    if row.get("encoded_command", 0) > 0:
        reasons.append("Encoded/obfuscated command execution (T1059)")
    if row.get("ingress_transfer", 0) > 0:
        reasons.append("Remote file download / tool transfer (T1105)")

    return (
        "; ".join(reasons)
        if reasons
        else "Statistical deviation from established behaviour baseline"
    )
