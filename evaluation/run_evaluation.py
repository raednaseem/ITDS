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

# ── Standard-library imports ─────────────────────────────────────────
import argparse   # reads command-line options such as --ablation and --seed
import json       # loads each capture file (captures are stored as JSON)
import os         # builds file and folder paths that work on any OS
import sys        # used to extend Python's module search path (below)
import glob       # finds every file matching a pattern, e.g. every *.json
import random     # Python's random generator; seeded so runs are repeatable

# ── Third-party imports ──────────────────────────────────────────────
import numpy as np   # numpy has its own separate random generator, seeded too
import pandas as pd  # tables: events and results are held as DataFrames
from datetime import datetime  # parses the pinned baseline date

# This file lives in evaluation/, but needs code from the project root
# (collector, processor, detector). This line adds the project root to the
# front of Python's search path so those packages can be imported.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Project code, reused so evaluation matches the live system exactly.
# "noqa: E402" tells the style checker to allow these imports here rather
# than at the very top, since the sys.path line above must run first.
from collector.log_simulator import generate_logs           # noqa: E402  builds the synthetic baseline
from processor.feature_extractor import extract_features    # noqa: E402  events -> 18 features
from detector.anomaly_detector import (                     # noqa: E402
    InsiderThreatDetector, _score_to_risk)                  # the detector, and score->risk helper
from detector import mitre_catalogue                        # noqa: E402  technique shortlist
import config                                              # noqa: E402  pinned baseline date

# Risk levels that count as a real alert. A set is used for fast membership
# tests ("risk in ACTIONABLE"); LOW is deliberately absent.
ACTIONABLE = {"HIGH", "MEDIUM"}


# ── Pipeline ─────────────────────────────────────────────────────────

def build_detector(baseline_days=30, seed=42, baseline_date=None):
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
    random.seed(seed)          # fix Python's random generator (used by the simulator)
    np.random.seed(seed)       # fix numpy's generator (used inside the Isolation Forest)
    # Pin the baseline to a fixed date: the seed alone is not enough, because
    # the number of weekdays in a window ending "today" changes with the
    # calendar. See EVALUATION_BASELINE_DATE in config.py.
    as_of = datetime.strptime(baseline_date or config.EVALUATION_BASELINE_DATE, "%Y-%m-%d")
    logs = generate_logs(days=baseline_days, as_of=as_of)   # build the clean synthetic baseline
    feats = extract_features(logs)             # turn those events into the 18-feature table
    det = InsiderThreatDetector()              # create an untrained detector
    det.train(feats)                           # train it on the baseline
    return det                                 # hand back the trained detector


def evaluate_sample(det, sample, use_indicator_layer=True):
    """
    Run one captured sample through the pipeline and record the outcome.

    `use_indicator_layer` controls the ablation. When False the risk level
    is derived from the anomaly score alone, i.e. the unsupervised model
    without the threat-indicator validation layer. Comparing the two
    configurations isolates the layer's contribution to precision and
    recall, which is what RQ3 asks.
    """
    events = sample.get("events", [])   # the captured events; [] if the key is missing
    if not events:
        # Empty capture: return a result in the SAME shape as a normal one,
        # so downstream counting never has to special-case it.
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

    df = pd.DataFrame(events)        # events (a list of dicts) -> a table
    feats = extract_features(df)     # that table -> the 18-feature row
    scored = det.score(feats)        # score it; adds anomaly_score and risk_level columns

    # A capture covers one user on one day, so a single row is expected.
    row = scored.iloc[0]             # take that one row (.iloc[0] = first row by position)
    # scored["risk_level"] already has the layer applied; recompute from the
    # raw score when ablating so both arms use the same trained model.
    risk = (str(row.get("risk_level", "LOW")) if use_indicator_layer   # layer ON: use the decided level
            else _score_to_risk(float(row.get("anomaly_score", 0))))   # layer OFF: score alone decides
    # Ask the catalogue which MITRE techniques the evidence supports; keep just their IDs.
    attributed = [t["id"] for t in mitre_catalogue.candidates_for(row)]

    return {
        "sample_id":  sample["sample_id"],                 # the capture's name
        "label":      sample["label"],                     # ground truth: "attack" or "benign"
        "risk_level": risk,                                # LOW / MEDIUM / HIGH
        "alerted":    risk in ACTIONABLE,                  # True if MEDIUM or HIGH
        "score":      round(float(row.get("anomaly_score", 0)), 4),  # the anomaly score, 4 dp
        "attributed": attributed,                          # techniques the system named
        "expected":   sample.get("expected_techniques", []),  # techniques the test claims
        "note":       "",
    }


# ── Metrics ──────────────────────────────────────────────────────────

def label_metrics(results):
    # Each line below counts one outcome. The generator "1 for r in results if ..."
    # yields a 1 for every result matching the condition; sum() totals them.
    tp = sum(1 for r in results if r["label"] == "attack" and r["alerted"])       # attack, alerted  (caught)
    fn = sum(1 for r in results if r["label"] == "attack" and not r["alerted"])   # attack, quiet    (missed)
    fp = sum(1 for r in results if r["label"] == "benign" and r["alerted"])       # benign, alerted  (false alarm)
    tn = sum(1 for r in results if r["label"] == "benign" and not r["alerted"])   # benign, quiet    (correct)

    # Each metric guards against division by zero with "if (...) else 0.0".
    precision = tp / (tp + fp) if (tp + fp) else 0.0          # of alerts raised, how many were real
    recall    = tp / (tp + fn) if (tp + fn) else 0.0          # of real attacks, how many were caught
    f1        = (2 * precision * recall / (precision + recall)   # harmonic mean of the two
                 if (precision + recall) else 0.0)
    accuracy  = (tp + tn) / len(results) if results else 0.0  # everything correct over everything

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
    matched = extra = missed = 0        # three running totals, all starting at 0
    for r in results:
        if r["label"] != "attack":      # benign samples have no expected technique
            continue                    # so skip them
        exp, got = set(r["expected"]), set(r["attributed"])   # expected vs attributed, as sets

        # A technique counts as matched even across the sub-technique boundary:
        # T1003 satisfies an expectation of T1003.001, and vice versa.
        def covers(e, g):
            return any(x == e or x.startswith(e + ".") or e.startswith(x + ".")
                       for x in g)

        matched += sum(1 for e in exp if covers(e, got))        # expected AND attributed
        missed  += sum(1 for e in exp if not covers(e, got))    # expected but NOT attributed
        extra   += sum(1 for g in got                            # attributed but beyond the label
                       if not any(g == e or g.startswith(e + ".")
                                  or e.startswith(g + ".") for e in exp))
    return {"matched": matched, "missed": missed, "beyond_label": extra}


# ── Reporting ────────────────────────────────────────────────────────

def report(results, m, tm):
    W = 78                              # line width for the printed box
    print()
    print("=" * W)                      # a line of 78 "=" characters
    print("  ITDS EVALUATION RESULTS")
    print("=" * W)
    print()
    # Column headers. :<26 = left-aligned in 26 chars; :>9 = right-aligned in 9.
    print(f"  {'SAMPLE':<26}{'LABEL':<9}{'RISK':<9}{'SCORE':>9}  ATTRIBUTED")
    print("  " + "-" * (W - 4))
    # Print each sample, sorted by label then name so attacks and benign group together.
    for r in sorted(results, key=lambda x: (x["label"], x["sample_id"])):
        att = ", ".join(r["attributed"][:3]) or "-"   # show up to 3 techniques, or "-" if none
        if len(r["attributed"]) > 3:
            att += f" (+{len(r['attributed']) - 3})"   # note how many more were attributed
        score = f"{r['score']:.4f}" if r["score"] is not None else "-"
        print(f"  {r['sample_id']:<26}{r['label']:<9}{r['risk_level']:<9}"
              f"{score:>9}  {att}")
        if r["note"]:
            print(f"  {'':<26}^ {r['note']}")           # show any note under the row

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

    # Safety note: precision is meaningless with no benign samples to fail on.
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
    a = label_metrics(with_layer)       # metrics with the layer on
    b = label_metrics(without_layer)    # metrics with the layer off
    W = 78
    print()
    print("=" * W)
    print("  ABLATION — CONTRIBUTION OF THE THREAT-INDICATOR LAYER")
    print("=" * W)
    print()
    print(f"  {'METRIC':<22}{'INDICATORS ON':>17}{'INDICATORS OFF':>17}{'CHANGE':>12}")
    print("  " + "-" * (W - 4))
    # One row per metric. fmt "d" prints whole numbers, "f" prints 3 decimals.
    for name, key, fmt in [("True positives", "tp", "d"),
                           ("False negatives", "fn", "d"),
                           ("False positives", "fp", "d"),
                           ("True negatives", "tn", "d"),
                           ("Precision", "precision", "f"),
                           ("Recall", "recall", "f"),
                           ("F1-score", "f1", "f"),
                           ("Accuracy", "accuracy", "f")]:
        if fmt == "d":
            print(f"  {name:<22}{a[key]:>17d}{b[key]:>17d}"
                  f"{a[key]-b[key]:>+12d}")        # "+" always shows the sign of the change
        else:
            print(f"  {name:<22}{a[key]:>17.3f}{b[key]:>17.3f}"
                  f"{a[key]-b[key]:>+12.3f}")

    print()
    print("  " + "-" * (W - 4))
    print("  SAMPLES RECLASSIFIED BY THE LAYER")
    print("  " + "-" * (W - 4))
    # Look up each sample's "layer off" result by name, to compare with "layer on".
    by_id = {r["sample_id"]: r for r in without_layer}
    changed = False
    for r in sorted(with_layer, key=lambda x: x["sample_id"]):
        o = by_id.get(r["sample_id"])
        if o and r["alerted"] != o["alerted"]:       # only show samples whose outcome changed
            changed = True
            # Alerted without the layer but not with it => the layer suppressed it, and vice versa.
            direction = "suppressed" if o["alerted"] else "promoted"
            # Suppressing a benign sample, or promoting an attack, is the correct effect.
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
    here = os.path.dirname(os.path.abspath(__file__))   # this file's folder
    ap = argparse.ArgumentParser()
    # Define the command-line options:
    ap.add_argument("--captures", default=os.path.join(here, "captures"))  # where the captures are
    ap.add_argument("--csv", help="Optional path to write per-sample results")
    ap.add_argument("--ablation", action="store_true",   # a flag: present = True, absent = False
                    help="Also run without the threat-indicator layer and "
                         "report the difference (the RQ3 experiment)")
    ap.add_argument("--baseline-date", default=config.EVALUATION_BASELINE_DATE,
                    help="Reference date (YYYY-MM-DD) for the synthetic baseline; "
                         "fixed so results reproduce on any day")
    ap.add_argument("--seed", type=int, default=42,
                    help="Baseline generator seed; fixed so scores are reproducible")
    args = ap.parse_args()              # read what the user actually typed

    files = sorted(glob.glob(os.path.join(args.captures, "*.json")))   # every capture file
    if not files:
        print(f"No captures found in {args.captures}")
        print("Capture samples first on the Windows endpoint:")
        print("  python evaluation\\capture_technique.py --technique T1033 --test 1")
        return                         # nothing to do, so stop here

    print(f"Loaded {len(files)} capture(s). Training baseline detector "
          f"(baseline as of {args.baseline_date}) "
          f"(seed={args.seed})...")
    det = build_detector(seed=args.seed, baseline_date=args.baseline_date)   # train once

    results = []
    for path in files:                 # evaluate each capture in turn
        with open(path, encoding="utf-8") as fh:   # "with" closes the file automatically
            sample = json.load(fh)
        results.append(evaluate_sample(det, sample))

    m  = label_metrics(results)        # the primary metrics
    tm = technique_metrics(results)    # the secondary analysis
    report(results, m, tm)             # print everything

    if args.ablation:                  # only if --ablation was typed
        samples = []
        for path in files:             # re-load the captures
            with open(path, encoding="utf-8") as fh:
                samples.append(json.load(fh))
        # Score each one again with the layer OFF, using the same trained model.
        without = [evaluate_sample(det, s, use_indicator_layer=False)
                   for s in samples]
        ablation_report(results, without)

    if args.csv:                       # only if --csv PATH was given
        # Turn the technique lists into semicolon-joined text, since a CSV cell
        # holds a single value, then write one row per sample.
        rows = [{**r, "attributed": ";".join(r["attributed"]),
                 "expected": ";".join(r["expected"])} for r in results]
        pd.DataFrame(rows).to_csv(args.csv, index=False)
        print(f"Per-sample results written to {args.csv}")


# Run main() only when this file is executed directly, not when imported.
if __name__ == "__main__":
    main()
