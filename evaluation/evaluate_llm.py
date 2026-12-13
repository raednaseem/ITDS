import argparse
import contextlib
import csv
import glob
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd

import config
from detector import llm_enricher as llm
from detector import mitre_catalogue
from detector.anomaly_detector import generate_alerts
from processor.feature_extractor import extract_features
from evaluation.run_evaluation import build_detector

HERE = os.path.dirname(os.path.abspath(__file__))

SPECIFIC_ACTION_STEMS = (
    "isolat", "quarantin", "disconnect", "disabl", "suspend", "lock",
    "reset", "rotat", "revok", "block", "terminat", "kill",
    "remov", "delet", "uninstall", "preserv", "acquir", "snapshot",
    "forensic imag", "memory dump",
)

META_FIELDS = ("name", "tactic", "description", "url")


def load_captures(folder):
    samples = []
    for path in sorted(glob.glob(os.path.join(folder, "*.json"))):
        with open(path, encoding="utf-8") as fh:
            samples.append(json.load(fh))
    return samples


def alert_row(det, sample):
    events = sample.get("events", [])
    if not events:
        return None
    scored = det.score(extract_features(pd.DataFrame(events)))
    alerts = generate_alerts(scored)
    if alerts.empty:
        return None
    return alerts.iloc[0]


def call_model(prompt, api_key, retries=3):
    payload = json.dumps({
        "model":           llm.GROQ_MODEL,
        "messages":        [{"role": "user", "content": prompt}],
        "max_tokens":      3000,
        "temperature":     0.1,
        "response_format": {"type": "json_object"},
    }).encode("utf-8")

    for attempt in range(1, retries + 1):
        req = urllib.request.Request(
            llm.GROQ_API_URL, data=payload, method="POST",
            headers={
                "Content-Type":  "application/json",
                "Authorization": f"Bearer {api_key}",
                "User-Agent":    "ITDS-Client/1.0",
                "Accept":        "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data["choices"][0]["message"]["content"], ""
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="ignore")[:200]
            if e.code in (429, 500, 502, 503) and attempt < retries:
                wait = 10 * attempt
                print(f"    HTTP {e.code}; retrying in {wait}s ...")
                time.sleep(wait)
                continue
            return "", f"HTTP {e.code}: {body}"
        except Exception as e:
            if attempt < retries:
                time.sleep(5 * attempt)
                continue
            return "", f"request failed: {e}"
    return "", "request failed"


def parse_raw(raw):
    clean = re.sub(r"```[\w]*", "", raw.strip()).replace("```", "").strip()
    start, end = clean.find("{"), clean.rfind("}") + 1
    if start == -1 or end == 0:
        raise ValueError("no JSON object in response")
    return json.loads(clean[start:end])


def specific_actions(text):
    text = (text or "").lower()
    return sorted({s for s in SPECIFIC_ACTION_STEMS
                   if re.search(r"\b" + re.escape(s), text)})


def measure(raw, row):
    allowed = {t["id"]: t for t in mitre_catalogue.candidates_for(row)}
    m = {
        "candidates":       sorted(allowed),
        "proposed":         [],
        "off_list":         [],
        "chosen":           [],
        "altered_fields":   0,
        "altered_detail":   [],
        "parse_ok":         False,
        "action_text":      "",
        "action_matches":   [],
        "names_technique":  False,
        "specific_step":    False,
        "actionable":       False,
    }
    try:
        parsed = parse_raw(raw)
    except Exception as exc:
        m["altered_detail"].append(f"parse failed: {exc}")
        return m

    m["parse_ok"] = True
    for t in parsed.get("mitre_techniques", []) or []:
        tid = str(t.get("id", "")).strip().upper() or "(no id)"
        m["proposed"].append(tid)
        if tid not in allowed:
            m["off_list"].append(tid)
            continue
        m["chosen"].append(tid)
        for f in META_FIELDS:
            given = str(t.get(f, "")).strip()
            if given != str(allowed[tid][f]).strip():
                m["altered_fields"] += 1
                m["altered_detail"].append(f"{tid}.{f}")

    m["action_text"]     = str(parsed.get("recommended_action", ""))
    m["action_matches"]  = specific_actions(m["action_text"])
    m["names_technique"] = bool(m["chosen"])
    m["specific_step"]   = bool(m["action_matches"])
    m["actionable"]      = m["names_technique"] and m["specific_step"]
    return m


def system_output(raw, row):
    with contextlib.redirect_stdout(io.StringIO()):
        out = llm._parse_response(raw, row)
    return [t["id"] for t in json.loads(out.get("llm_mitre_techniques", "[]"))]


def report(rows, runs):
    W = 92
    ok = [r for r in rows if r["error"] == ""]
    print()
    print("=" * W)
    print("  RQ2 — LLM EXPLANATION RELIABILITY AND ACTIONABILITY")
    print(f"  Model: {llm.GROQ_MODEL}   Alerts: {len({r['sample_id'] for r in rows})}"
          f"   Runs per alert: {runs}")
    print("=" * W)
    print(f"  {'SAMPLE':<26}{'RUN':>3}  {'CAND':>4} {'CHOSEN':>6} {'OFF-LIST':>8}"
          f" {'ALTERED':>7}  {'NAMES':>5} {'STEP':>4}  {'ACTIONABLE':>10}")
    print("  " + "-" * (W - 4))
    for r in rows:
        if r["error"]:
            print(f"  {r['sample_id']:<26}{r['run']:>3}  ERROR: {r['error'][:50]}")
            continue
        yn = lambda b: "yes" if b else "no"
        print(f"  {r['sample_id']:<26}{r['run']:>3}  {len(r['candidates']):>4}"
              f" {len(r['chosen']):>6} {len(r['off_list']):>8} {r['altered_fields']:>7}"
              f"  {yn(r['names_technique']):>5} {yn(r['specific_step']):>4}"
              f"  {yn(r['actionable']):>10}")
        if r["off_list"]:
            print(f"  {'':<29}off-list: {', '.join(r['off_list'])}")

    n = len(ok)
    off_total = sum(len(r["off_list"]) for r in ok)
    off_resp  = sum(1 for r in ok if r["off_list"])
    alt_resp  = sum(1 for r in ok if r["altered_fields"])
    parse_bad = sum(1 for r in ok if not r["parse_ok"])
    names     = sum(1 for r in ok if r["names_technique"])
    steps     = sum(1 for r in ok if r["specific_step"])
    action    = sum(1 for r in ok if r["actionable"])
    leaked    = sum(1 for r in ok if set(r["displayed"]) - set(r["candidates"]))

    print()
    print("  " + "-" * (W - 4))
    print(f"  RELIABILITY  ({n} responses)")
    print("  " + "-" * (W - 4))
    print(f"    Off-list technique attempts (before filtering)   {off_total:>4}"
          f"   in {off_resp} of {n} responses")
    print(f"    Responses with altered technique metadata        {alt_resp:>4}   of {n}")
    print(f"    Parse failures                                   {parse_bad:>4}   of {n}")
    print(f"    Off-list techniques reaching the display         {leaked:>4}"
          "   (should be 0 — grounding check)")
    print()
    print("  " + "-" * (W - 4))
    print(f"  ACTIONABILITY  ({n} responses)")
    print("  " + "-" * (W - 4))
    print(f"    A. Names at least one alert technique            {names:>4}   of {n}")
    print(f"    B. Recommends a specific step                    {steps:>4}   of {n}")
    print(f"    Actionable (A and B)                             {action:>4}   of {n}")
    print()
    print("  Criterion B is keyword-based: confirm each recommended action by")
    print("  hand in evaluation/llm_results.csv before reporting.")
    if any(r["error"] for r in rows):
        print(f"  {sum(1 for r in rows if r['error'])} request(s) failed and are excluded above.")
    print("=" * W)


def write_outputs(rows, raws):
    csv_path = os.path.join(HERE, "llm_results.csv")
    cols = ["sample_id", "label", "run", "risk_level", "candidates", "proposed",
            "off_list", "chosen", "displayed", "altered_fields", "altered_detail",
            "parse_ok", "names_technique", "specific_step", "action_matches",
            "actionable", "action_text", "error"]
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: (";".join(r[c]) if isinstance(r[c], list) else r[c])
                        for c in cols})

    raw_path = os.path.join(HERE, "llm_raw_responses.jsonl")
    with open(raw_path, "w", encoding="utf-8") as fh:
        for item in raws:
            fh.write(json.dumps(item) + "\n")
    print(f"  Saved {csv_path}")
    print(f"  Saved {raw_path}")


def main():
    ap = argparse.ArgumentParser(description="RQ2: evaluate LLM explanations")
    ap.add_argument("--captures", default=os.path.join(HERE, "captures"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--baseline-date", default=config.EVALUATION_BASELINE_DATE)
    ap.add_argument("--runs", type=int, default=1,
                    help="Requests per alert (1 = the IPR design)")
    ap.add_argument("--include-false-positives", action="store_true",
                    help="Also explain benign captures that raised an alert")
    args = ap.parse_args()

    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        print("GROQ_API_KEY is not set. Run: export GROQ_API_KEY=\"your-key\"")
        sys.exit(1)

    samples = load_captures(args.captures)
    if not samples:
        print(f"No captures found in {args.captures}")
        sys.exit(1)

    print(f"Loaded {len(samples)} capture(s). Training baseline detector "
          f"(baseline as of {args.baseline_date}) (seed={args.seed})...")
    det = build_detector(seed=args.seed, baseline_date=args.baseline_date)

    targets = []
    for s in samples:
        row = alert_row(det, s)
        if row is None:
            continue
        if s["label"] == "attack" or args.include_false_positives:
            targets.append((s, row))
    print(f"{len(targets)} alert(s) to explain, {args.runs} run(s) each.")

    rows, raws = [], []
    for s, row in targets:
        prompt = llm._build_prompt(row)
        for run in range(1, args.runs + 1):
            print(f"  {s['sample_id']} (run {run}) ...")
            raw, err = call_model(prompt, api_key)
            m = measure(raw, row) if not err else measure("", row)
            rows.append({
                "sample_id":  s["sample_id"],
                "label":      s["label"],
                "run":        run,
                "risk_level": row.get("risk_level", ""),
                "displayed":  system_output(raw, row) if not err else [],
                "error":      err,
                **m,
            })
            raws.append({"sample_id": s["sample_id"], "run": run,
                         "model": llm.GROQ_MODEL, "prompt": prompt,
                         "raw_response": raw, "error": err})
            time.sleep(llm.REQUEST_DELAY)

    report(rows, args.runs)
    write_outputs(rows, raws)


if __name__ == "__main__":
    main()
