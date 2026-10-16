r"""
evaluation/compare_models.py
─────────────────────────────
Compares candidate unsupervised anomaly-detection models on identical data,
to justify the choice of Isolation Forest with evidence rather than argument.

Every model is trained on the same seeded synthetic baseline, sees the same
eighteen features, and is evaluated on the same captured samples. Only the
algorithm changes.

Candidates (all unsupervised, all from scikit-learn):
    Isolation Forest      — isolates points with random cuts (the production model)
    One-Class SVM         — learns a boundary around normal data
    Local Outlier Factor  — compares a point's density with its neighbours'
    Elliptic Envelope     — fits a statistical ellipse around normal data

Supervised models are excluded by design: they need labelled insider attacks,
which a deployed system cannot obtain.

WHY THE MODELS ARE COMPARED ON THEIR OWN SCORES
The production risk thresholds (-0.08 / -0.03) are calibrated to Isolation
Forest's scoring scale. Other models score on different scales, so those
thresholds are meaningless for them. Each model is therefore judged:
  1. Threshold-free — how well its score separates attacks from benign
     captures (ROC-AUC and average precision).
  2. At its own built-in cut-off — the model's predict() decision, set by the
     shared expected anomaly rate (contamination / nu = 0.05).
This is the score-only question RQ1 asks.

With the threat-indicator layer applied, the alert decision depends only on
whether an indicator fired, not on the model. The script verifies this and
reports it once.

USAGE (Ubuntu, from the project root):
    python3 evaluation/compare_models.py
    python3 evaluation/compare_models.py --seed 7 --csv model_comparison.csv
"""

import argparse
import glob
import json
import os
import random
import sys
import time
import warnings
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.covariance import EllipticEnvelope
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config                                                      # noqa: E402
from collector.log_simulator import generate_logs                  # noqa: E402
from processor.feature_extractor import extract_features           # noqa: E402
from detector.anomaly_detector import (                            # noqa: E402
    FEATURE_COLUMNS, _has_threat_indicators)


# ── Candidate models ─────────────────────────────────────────────────────────
# Each uses library defaults apart from the shared expected anomaly rate, so
# no model is favoured by extra tuning. Isolation Forest mirrors production.

def candidate_models(seed: int) -> dict:
    rate = config.CONTAMINATION_RATE
    return {
        "Isolation Forest": (
            IsolationForest(n_estimators=200, contamination=rate,
                            max_samples="auto", random_state=seed, n_jobs=-1),
            "trees, contamination"),
        "One-Class SVM": (
            OneClassSVM(kernel="rbf", gamma="scale", nu=rate),
            "kernel, gamma, nu"),
        "Local Outlier Factor": (
            LocalOutlierFactor(n_neighbors=20, contamination=rate, novelty=True),
            "neighbours, contamination"),
        "Elliptic Envelope": (
            EllipticEnvelope(contamination=rate, random_state=seed),
            "contamination, support fraction"),
    }


# ── Data ─────────────────────────────────────────────────────────────────────

def load_captures(folder: str) -> list:
    samples = []
    for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
        with open(path, encoding="utf-8") as fh:
            s = json.load(fh)
        if s.get("events"):
            samples.append(s)
    return samples


def capture_features(samples: list) -> pd.DataFrame:
    rows = []
    for s in samples:
        f = extract_features(pd.DataFrame(s["events"])).iloc[0].copy()
        f["sample_id"] = s["sample_id"]
        f["label"] = s["label"]
        rows.append(f)
    return pd.DataFrame(rows).reset_index(drop=True)


# ── Metrics ──────────────────────────────────────────────────────────────────

def detection_metrics(labels, alerted) -> dict:
    tp = sum(1 for l, a in zip(labels, alerted) if l == "attack" and a)
    fn = sum(1 for l, a in zip(labels, alerted) if l == "attack" and not a)
    fp = sum(1 for l, a in zip(labels, alerted) if l == "benign" and a)
    tn = sum(1 for l, a in zip(labels, alerted) if l == "benign" and not a)
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": p, "recall": r, "f1": f1}


def evaluate_model(name, model, baseline, caps) -> dict:
    pipe = Pipeline([("scaler", StandardScaler()), ("model", model)])
    X_train = baseline[FEATURE_COLUMNS].fillna(0)
    X_test = caps[FEATURE_COLUMNS].fillna(0)

    start = time.perf_counter()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            pipe.fit(X_train)
            scores = pipe.decision_function(X_test)   # lower = more anomalous
            preds = pipe.predict(X_test)              # -1 = anomaly
    except Exception as exc:                          # report, do not hide
        return {"model": name, "error": f"{type(exc).__name__}: {exc}"}
    fit_ms = (time.perf_counter() - start) * 1000

    y_true = (caps["label"] == "attack").astype(int).to_numpy()
    anomaly = -scores                                 # higher = more anomalous

    out = {"model": name, "error": "", "fit_ms": fit_ms}
    if len(set(y_true)) == 2:
        out["roc_auc"] = roc_auc_score(y_true, anomaly)
        out["avg_precision"] = average_precision_score(y_true, anomaly)
    else:
        out["roc_auc"] = out["avg_precision"] = float("nan")

    out.update(detection_metrics(caps["label"].tolist(), (preds == -1).tolist()))

    ranked = caps.assign(anomaly=anomaly).sort_values("anomaly", ascending=False)
    out["top3"] = [f'{r.sample_id} ({r.label})' for r in ranked.head(3).itertuples()]
    out["benign_in_top3"] = int((ranked.head(3)["label"] == "benign").sum())
    return out


# ── Report ───────────────────────────────────────────────────────────────────

def report(results, caps, settings):
    W = 92
    n_att = int((caps["label"] == "attack").sum())
    n_ben = int((caps["label"] == "benign").sum())
    print("=" * W)
    print("  MODEL COMPARISON — score only, threat indicators OFF")
    print(f"  {n_att} attack captures, {n_ben} benign captures, identical baseline and features")
    print("=" * W)
    print(f"  {'MODEL':<22}{'ROC-AUC':>9}{'AVG PREC':>10}{'PREC':>8}{'RECALL':>8}"
          f"{'F1':>7}{'BENIGN':>8}{'FIT ms':>9}")
    print(f"  {'':<22}{'':>9}{'':>10}{'':>8}{'':>8}{'':>7}{'FLAGGED':>8}")
    print("-" * W)
    for r in results:
        if r["error"]:
            print(f"  {r['model']:<22}FAILED — {r['error'][:60]}")
            continue
        print(f"  {r['model']:<22}{r['roc_auc']:>9.3f}{r['avg_precision']:>10.3f}"
              f"{r['precision']:>8.3f}{r['recall']:>8.3f}{r['f1']:>7.3f}"
              f"{str(r['fp']) + '/' + str(n_ben):>8}{r['fit_ms']:>9.1f}")
    print("-" * W)
    print("  ROC-AUC: 1.0 = every attack scored more anomalous than every benign capture;")
    print("           0.5 = no better than chance. Threshold-free, so comparable across models.")
    print("  PREC / RECALL / F1 use each model's own built-in cut-off (expected rate 0.05).")
    print()
    print("  MOST ANOMALOUS SAMPLES BY EACH MODEL'S SCORE")
    for r in results:
        if not r["error"]:
            print(f"  {r['model']:<22}{', '.join(r['top3'])}")
    print()
    print("  SETTINGS EACH MODEL NEEDS")
    for name, s in settings.items():
        print(f"  {name:<22}{s}")
    print()

    with_layer = detection_metrics(caps["label"].tolist(),
                                   [_has_threat_indicators(r) for _, r in caps.iterrows()])
    print("=" * W)
    print("  WITH THREAT INDICATORS ON")
    print("=" * W)
    print("  The alert decision depends only on whether an indicator fired, so it is")
    print("  identical for every model:")
    print(f"    precision {with_layer['precision']:.3f}   recall {with_layer['recall']:.3f}"
          f"   F1 {with_layer['f1']:.3f}")
    print("  The model affects only severity (MEDIUM vs HIGH) and triage ranking.")
    print("=" * W)
    print("  Small sample: results are descriptive. Re-run with other --seed values")
    print("  to check the ranking is stable.")
    print("=" * W)


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Compare unsupervised models on identical data.")
    ap.add_argument("--captures", default=os.path.join(here, "captures"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--baseline-date", default=config.EVALUATION_BASELINE_DATE,
                    help="Reference date (YYYY-MM-DD) for the synthetic baseline")
    ap.add_argument("--csv", help="Optional path to write the comparison table")
    args = ap.parse_args()

    samples = load_captures(args.captures)
    if not samples:
        print(f"No captures found in {args.captures}")
        return

    random.seed(args.seed)
    np.random.seed(args.seed)
    as_of = datetime.strptime(args.baseline_date, "%Y-%m-%d")
    baseline = extract_features(generate_logs(days=30, as_of=as_of))
    caps = capture_features(samples)

    models = candidate_models(args.seed)
    results = [evaluate_model(n, m, baseline, caps) for n, (m, _) in models.items()]
    report(results, caps, {n: s for n, (_, s) in models.items()})

    if args.csv:
        pd.DataFrame([{k: v for k, v in r.items() if k != "top3"} for r in results]) \
          .to_csv(args.csv, index=False)
        print(f"  Written: {args.csv}")


if __name__ == "__main__":
    main()
