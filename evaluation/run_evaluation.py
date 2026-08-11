r"""
evaluation/run_evaluation.py
─────────────────────────────
Replays captured technique samples through the detection pipeline and
computes precision, recall and F1-score.

GROUND TRUTH
────────────
Two levels are reported, as committed in the project proposal.

PRIMARY — label level. Each captured sample is either an attack (an
Atomic Red Team technique was executed) or benign (normal user
activity). The system either raises an actionable alert (HIGH or
MEDIUM) or it does not. This yields a standard confusion matrix.

SECONDARY — technique level. Of the MITRE techniques the system
attributes, how many were genuinely evidenced by the commands that
ran? This is reported separately because adversary-emulation test
labels describe intent rather than exhaustively enumerating behaviour:
the Atomic test labelled T1033 also executes commands evidencing
T1087.001 and T1018. Treating those as errors would misrepresent the
system; reporting them separately makes the ambiguity explicit.

WHY BENIGN SAMPLES ARE REQUIRED
───────────────────────────────
Precision is TP / (TP + FP). With attack-only samples no false positive
is possible, so precision would be 1.0 by construction and meaningless.
Benign control captures are what make the figure informative.

USAGE
─────
  python evaluation/run_evaluation.py
  python evaluation/run_evaluation.py --captures evaluation/captures
  python evaluation/run_evaluation.py --csv results.csv
"""

import argparse
import json
import os
import sys
import glob
import random

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collector.log_simulator import generate_logs           # noqa: E402
from processor.feature_extractor import extract_features    # noqa: E402
from detector.anomaly_detector import (                     # noqa: E402
    InsiderThreatDetector, _score_to_risk, _row_to_risk)
from detector import mitre_catalogue                        # noqa: E402

ACTIONABLE = {"HIGH", "MEDIUM"}


# ── Pipeline ─────────────────────────────────────────────────────────

def build_detector(baseline_days=30, seed=42):
    """
    Train the detector on the same synthetic baseline the deployed
    system uses, so evaluation reflects the system as it actually runs.
    The synthetic baseline is a documented limitation; see the proposal.

    The generator is SEEDED. Without a fixed seed each run produces a
    different baseline, the model trains on different data, and anomaly
    scores shift between runs on identical inputs — observed varying by
    a factor of three across consecutive runs. Classifications proved
    stable because the threat-indicator layer dominates, but borderline
    cases could flip, and unseeded scores cannot be reported as
    reproducible results.
    """
    random.seed(seed)
    np.random.seed(seed)
    logs = generate_logs(days=baseline_days, anomaly_users=[])
    feats = extract_features(logs)
    det = InsiderThreatDetector()
    det.train(feats)
    return det


def evaluate_sample(det, sample, use_indicator_layer=True):
    """
    Run one captured sample through the pipeline and record the outcome.

    `use_indicator_layer` controls the ablation. When False the risk level
    is derived from the anomaly score alone, i.e. the unsupervised model
    without the threat-indicator validation layer. Comparing the two
    configurations isolates the layer's contribution to precision and
    recall, which is what RQ3 asks.
    """
    events = sample.get("events", [])
    if not events:
        return {
            "sample_id":  sample["sample_id"],
            "label":      sample["label"],
            "risk_level": "NONE",
            "alerted":    False,
            "score":      None,
            "attributed": [],
            "expected":   sample.get("expected_techniques", []),
            "note":       "no events captured",
        }

    df = pd.DataFrame(events)
    feats = extract_features(df)
    scored = det.score(feats)

    # A capture covers one user on one day, so a single row is expected.
    row = scored.iloc[0]
    # scored["risk_level"] already has the layer applied; recompute from the
    # raw score when ablating so both arms use the same trained model.
    risk = (str(row.get("risk_level", "LOW")) if use_indicator_layer
            else _score_to_risk(float(row.get("anomaly_score", 0))))
    attributed = [t["id"] for t in mitre_catalogue.candidates_for(row)]

    return {
        "sample_id":  sample["sample_id"],
        "label":      sample["label"],
        "risk_level": risk,
        "alerted":    risk in ACTIONABLE,
        "score":      round(float(row.get("anomaly_score", 0)), 4),
        "attributed": attributed,
        "expected":   sample.get("expected_techniques", []),
        "note":       "",
    }


# ── Metrics ──────────────────────────────────────────────────────────

def label_metrics(results):
    tp = sum(1 for r in results if r["label"] == "attack" and r["alerted"])
    fn = sum(1 for r in results if r["label"] == "attack" and not r["alerted"])
    fp = sum(1 for r in results if r["label"] == "benign" and r["alerted"])
    tn = sum(1 for r in results if r["label"] == "benign" and not r["alerted"])

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall    = tp / (tp + fn) if (tp + fn) else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) else 0.0)
    accuracy  = (tp + tn) / len(results) if results else 0.0

    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall,
            "f1": f1, "accuracy": accuracy}


def technique_metrics(results):
    """
    Secondary analysis: were attributed techniques genuinely evidenced?

    'Expected' is the technique named by the Atomic test. Attributions
    beyond it are counted separately rather than as errors, because the
    test label under-describes what the test actually executes.
    """
    matched = extra = missed = 0
    for r in results:
        if r["label"] != "attack":
            continue
        exp, got = set(r["expected"]), set(r["attributed"])
        # Sub-technique tolerance: T1003 satisfies an expectation of T1003.001
        def covers(e, g):
            return any(x == e or x.startswith(e + ".") or e.startswith(x + ".")
                       for x in g)
        matched += sum(1 for e in exp if covers(e, got))
        missed  += sum(1 for e in exp if not covers(e, got))
        extra   += sum(1 for g in got
                       if not any(g == e or g.startswith(e + ".")
                                  or e.startswith(g + ".") for e in exp))
    return {"matched": matched, "missed": missed, "beyond_label": extra}


# ── Reporting ────────────────────────────────────────────────────────

def report(results, m, tm):
    W = 78
    print()
    print("=" * W)
    print("  ITDS EVALUATION RESULTS")
    print("=" * W)
    print()
    print(f"  {'SAMPLE':<26}{'LABEL':<9}{'RISK':<9}{'SCORE':>9}  ATTRIBUTED")
    print("  " + "-" * (W - 4))
    for r in sorted(results, key=lambda x: (x["label"], x["sample_id"])):
        att = ", ".join(r["attributed"][:3]) or "-"
        if len(r["attributed"]) > 3:
            att += f" (+{len(r['attributed']) - 3})"
        score = f"{r['score']:.4f}" if r["score"] is not None else "-"
        print(f"  {r['sample_id']:<26}{r['label']:<9}{r['risk_level']:<9}"
              f"{score:>9}  {att}")
        if r["note"]:
            print(f"  {'':<26}^ {r['note']}")

    print()
    print("  " + "-" * (W - 4))
    print("  PRIMARY — LABEL-LEVEL DETECTION")
    print("  " + "-" * (W - 4))
    print(f"    True positives  (attack detected)      {m['tp']:>4}")
    print(f"    False negatives (attack missed)        {m['fn']:>4}")
    print(f"    False positives (benign alerted)       {m['fp']:>4}")
    print(f"    True negatives  (benign quiet)         {m['tn']:>4}")
    print()
    print(f"    Precision   {m['precision']:.3f}")
    print(f"    Recall      {m['recall']:.3f}")
    print(f"    F1-score    {m['f1']:.3f}")
    print(f"    Accuracy    {m['accuracy']:.3f}")

    print()
    print("  " + "-" * (W - 4))
    print("  SECONDARY — TECHNIQUE ATTRIBUTION")
    print("  " + "-" * (W - 4))
    print(f"    Expected techniques attributed         {tm['matched']:>4}")
    print(f"    Expected techniques not attributed     {tm['missed']:>4}")
    print(f"    Attributed beyond the test label       {tm['beyond_label']:>4}")
    print()
    print("    Attributions beyond the label are not errors by default:")
    print("    Atomic test labels describe intent, and a single test often")
    print("    executes commands evidencing several techniques. Verify each")
    print("    against the captured command lines before reporting.")

    if m["fp"] == 0 and m["tn"] == 0:
        print()
        print("  NOTE: no benign samples present, so precision is 1.0 by")
        print("  construction and not meaningful. Capture benign controls:")
        print("    python evaluation\\capture_technique.py --benign --label browsing")
    print()
    print("=" * W)


def ablation_report(with_layer, without_layer):
    """
    Side-by-side comparison of the pipeline with and without the
    threat-indicator validation layer. This is the experiment behind RQ3:
    it quantifies how the design decision shifts the precision-recall
    trade-off rather than asserting that it helps.
    """
    a = label_metrics(with_layer)
    b = label_metrics(without_layer)
    W = 78
    print()
    print("=" * W)
    print("  ABLATION — CONTRIBUTION OF THE THREAT-INDICATOR LAYER")
    print("=" * W)
    print()
    print(f"  {'METRIC':<22}{'WITH LAYER':>14}{'SCORE ONLY':>14}{'CHANGE':>12}")
    print("  " + "-" * (W - 4))
    for name, key, fmt in [("True positives", "tp", "d"),
                           ("False negatives", "fn", "d"),
                           ("False positives", "fp", "d"),
                           ("True negatives", "tn", "d"),
                           ("Precision", "precision", "f"),
                           ("Recall", "recall", "f"),
                           ("F1-score", "f1", "f"),
                           ("Accuracy", "accuracy", "f")]:
        if fmt == "d":
            print(f"  {name:<22}{a[key]:>14d}{b[key]:>14d}"
                  f"{a[key]-b[key]:>+12d}")
        else:
            print(f"  {name:<22}{a[key]:>14.3f}{b[key]:>14.3f}"
                  f"{a[key]-b[key]:>+12.3f}")

    print()
    print("  " + "-" * (W - 4))
    print("  SAMPLES RECLASSIFIED BY THE LAYER")
    print("  " + "-" * (W - 4))
    by_id = {r["sample_id"]: r for r in without_layer}
    changed = False
    for r in sorted(with_layer, key=lambda x: x["sample_id"]):
        o = by_id.get(r["sample_id"])
        if o and r["alerted"] != o["alerted"]:
            changed = True
            direction = "suppressed" if o["alerted"] else "promoted"
            effect = ("correctly" if
                      (direction == "suppressed" and r["label"] == "benign") or
                      (direction == "promoted" and r["label"] == "attack")
                      else "incorrectly")
            print(f"    {r['sample_id']:<24}{r['label']:<9}"
                  f"{o['risk_level']:>8} -> {r['risk_level']:<8} "
                  f"{effect} {direction}")
    if not changed:
        print("    (none)")
    print()
    print("=" * W)


# ── Entry point ──────────────────────────────────────────────────────

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.path.join(here, "captures"))
    ap.add_argument("--csv", help="Optional path to write per-sample results")
    ap.add_argument("--ablation", action="store_true",
                    help="Also run without the threat-indicator layer and "
                         "report the difference (the RQ3 experiment)")
    ap.add_argument("--seed", type=int, default=42,
                    help="Baseline generator seed; fixed so scores are reproducible")
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.captures, "*.json")))
    if not files:
        print(f"No captures found in {args.captures}")
        print("Capture samples first on the Windows endpoint:")
        print("  python evaluation\\capture_technique.py --technique T1033 --test 1")
        return

    print(f"Loaded {len(files)} capture(s). Training baseline detector "
          f"(seed={args.seed})...")
    det = build_detector(seed=args.seed)

    results = []
    for path in files:
        with open(path, encoding="utf-8") as fh:
            sample = json.load(fh)
        results.append(evaluate_sample(det, sample))

    m  = label_metrics(results)
    tm = technique_metrics(results)
    report(results, m, tm)

    if args.ablation:
        samples = []
        for path in files:
            with open(path, encoding="utf-8") as fh:
                samples.append(json.load(fh))
        without = [evaluate_sample(det, s, use_indicator_layer=False)
                   for s in samples]
        ablation_report(results, without)

    if args.csv:
        rows = [{**r, "attributed": ";".join(r["attributed"]),
                 "expected": ";".join(r["expected"])} for r in results]
        pd.DataFrame(rows).to_csv(args.csv, index=False)
        print(f"Per-sample results written to {args.csv}")


if __name__ == "__main__":
    main()
