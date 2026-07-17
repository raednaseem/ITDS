"""
detector/llm_enricher.py
─────────────────────────
Uses Google Gemini (free tier) to enrich anomaly alerts.

HOW TO GET YOUR FREE API KEY
─────────────────────────────
  1. Go to https://aistudio.google.com
  2. Sign in with your Google account
  3. Click "Get API Key" → "Create API Key"
  4. Set environment variable:
     Windows:  setx GOOGLE_API_KEY "your-key-here"  (restart terminal after)
     Linux:    export GOOGLE_API_KEY="your-key-here"
"""

import json
import logging
import os
import time
import urllib.request
import urllib.error

import pandas as pd

logger = logging.getLogger(__name__)

# Try these models in order until one works
GEMINI_MODELS = [
    "gemini-2.0-flash",
    "gemini-2.5-flash",
    "gemini-2.0-flash-lite",
]

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"
REQUEST_DELAY_SECONDS = 4.5


def enrich_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    if alerts.empty:
        return alerts

    api_key = os.environ.get("GOOGLE_API_KEY", "").strip()

    if not api_key:
        print("\n  [LLM] GOOGLE_API_KEY not set — skipping AI enrichment.")
        print("  [LLM] Get a free key at https://aistudio.google.com\n")
        return _add_fallback_columns(alerts, "GOOGLE_API_KEY not configured.")

    # Test the API key and find a working model first
    working_model = _find_working_model(api_key)
    if not working_model:
        return _add_fallback_columns(alerts, "Gemini API unreachable — check your key and internet connection.")

    print(f"\n  [LLM] Using model: {working_model}")
    print(f"  [LLM] Enriching {len(alerts)} alert(s) ...\n")

    enriched_rows = []
    total = len(alerts)

    for i, (_, row) in enumerate(alerts.iterrows(), 1):
        print(f"  [LLM] Alert {i}/{total} — user: {row['username']} [{row['risk_level']}]")
        result = _enrich_single(row, api_key, working_model)
        enriched_rows.append({**row.to_dict(), **result})
        if i < total:
            time.sleep(REQUEST_DELAY_SECONDS)

    print("\n  [LLM] Enrichment complete.\n")
    return pd.DataFrame(enriched_rows)


def _find_working_model(api_key: str) -> str | None:
    """Try each model with a simple test prompt, return first one that works."""
    test_payload = json.dumps({
        "contents": [{"parts": [{"text": "Reply with the word OK only."}]}],
        "generationConfig": {"maxOutputTokens": 5},
    }).encode("utf-8")

    for model in GEMINI_MODELS:
        url = f"{GEMINI_BASE_URL}/{model}:generateContent?key={api_key}"
        req = urllib.request.Request(
            url, data=test_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    print(f"  [LLM] Connected to Gemini ({model}) ✓")
                    return model
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="ignore")
            print(f"  [LLM] Model {model} failed (HTTP {e.code}): {body[:150]}")
        except Exception as e:
            print(f"  [LLM] Model {model} failed: {e}")

    print("\n  [LLM] ERROR: Could not connect to any Gemini model.")
    print("  [LLM] Possible reasons:")
    print("    - API key is invalid or not yet activated")
    print("    - No internet connection")
    print("    - Gemini API not enabled for your Google account")
    print("  [LLM] Visit https://aistudio.google.com to verify your key.\n")
    return None


def _enrich_single(row: pd.Series, api_key: str, model: str) -> dict:
    prompt  = _build_prompt(row)
    payload = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 800},
    }).encode("utf-8")

    url = f"{GEMINI_BASE_URL}/{model}:generateContent?key={api_key}"
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw_text = (
            data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
        )
        return _parse_response(raw_text)

    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        print(f"  [LLM] HTTP error {e.code}: {body[:200]}")
        return _fallback(row)
    except Exception as exc:
        print(f"  [LLM] Request failed: {exc}")
        return _fallback(row)


def _build_prompt(row: pd.Series) -> str:
    return f"""You are a senior SOC analyst reviewing a user behaviour anomaly alert from an insider threat detection system on a Windows 11 endpoint.

ALERT DATA:
- Username:                {row.get('username', 'unknown')}
- Date:                    {row.get('window', 'unknown')}
- Risk Level:              {row.get('risk_level', 'unknown')}
- Anomaly Score:           {row.get('anomaly_score', 0):.4f}  (more negative = more anomalous)
- System-generated reason: {row.get('reason', 'N/A')}

BEHAVIOURAL FEATURES:
- Successful logins:           {int(row.get('login_count', 0))}
- Failed login attempts:       {int(row.get('failed_login_count', 0))}
- Failed login ratio:          {float(row.get('failed_login_ratio', 0)):.1%}
- Unique computers accessed:   {int(row.get('unique_computers', 0))}
- Processes launched:          {int(row.get('process_count', 0))}
- Unique processes:            {int(row.get('unique_processes', 0))}
- Suspicious tools executed:   {int(row.get('suspicious_process_count', 0))}
- Off-hours events:            {int(row.get('off_hours_events', 0))}
- Off-hours ratio:             {float(row.get('off_hours_ratio', 0)):.1%}
- Scheduled tasks created:     {int(row.get('scheduled_tasks_created', 0))}
- New services installed:      {int(row.get('services_installed', 0))}
- Avg session duration (mins): {float(row.get('session_duration_avg', 0)):.1f}
- Activity spread (hours):     {int(row.get('activity_spread', 0))}

Respond ONLY with a valid JSON object. No preamble, no markdown fences, pure JSON only.

{{
  "narrative": "2-3 sentence plain-English explanation for a non-technical manager.",
  "mitre_techniques": [
    {{"id": "TXXXX", "name": "Technique Name", "relevance": "One sentence why this applies."}}
  ],
  "recommended_action": "Specific action the SOC analyst should take right now.",
  "confidence": "HIGH or MEDIUM or LOW",
  "threat_category": "One of: Credential Access / Lateral Movement / Persistence / Exfiltration / Reconnaissance / Insider Abuse / False Positive"
}}"""


def _parse_response(raw: str) -> dict:
    try:
        clean = raw.strip()
        if "```" in clean:
            for part in clean.split("```"):
                part = part.strip().lstrip("json").strip()
                if part.startswith("{"):
                    clean = part
                    break
        parsed = json.loads(clean)
        return {
            "llm_narrative":          parsed.get("narrative", ""),
            "llm_mitre_techniques":   json.dumps(parsed.get("mitre_techniques", [])),
            "llm_recommended_action": parsed.get("recommended_action", ""),
            "llm_confidence":         parsed.get("confidence", "MEDIUM"),
            "llm_threat_category":    parsed.get("threat_category", "Unknown"),
        }
    except Exception as exc:
        print(f"  [LLM] JSON parse failed: {exc} — Raw: {raw[:200]}")
        return {
            "llm_narrative":          raw[:500] if raw else "Analysis unavailable.",
            "llm_mitre_techniques":   "[]",
            "llm_recommended_action": "Manual review required.",
            "llm_confidence":         "MEDIUM",
            "llm_threat_category":    "Unknown",
        }


def _fallback(row: pd.Series) -> dict:
    return {
        "llm_narrative":          f"AI analysis unavailable for this alert. Review the {row.get('risk_level', 'flagged')} risk indicators manually.",
        "llm_mitre_techniques":   "[]",
        "llm_recommended_action": "Review user activity logs and escalate if suspicious behaviour is confirmed.",
        "llm_confidence":         row.get("risk_level", "MEDIUM"),
        "llm_threat_category":    "Unknown",
    }


def _add_fallback_columns(alerts: pd.DataFrame, reason: str) -> pd.DataFrame:
    out = alerts.copy()
    out["llm_narrative"]          = reason
    out["llm_mitre_techniques"]   = "[]"
    out["llm_recommended_action"] = "Set GOOGLE_API_KEY environment variable to enable AI analysis."
    out["llm_confidence"]         = alerts["risk_level"]
    out["llm_threat_category"]    = "Unknown"
    return out
