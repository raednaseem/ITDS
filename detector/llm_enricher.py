"""
detector/llm_enricher.py
─────────────────────────
Uses Groq API (free tier) for LLM alert enrichment with detailed
MITRE ATT&CK technique information.

WHY GROQ?
─────────
- Free tier: 14,400 requests/day
- No quota issues
- Very fast responses (sub-second)

HOW TO GET A FREE API KEY
──────────────────────────
  1. Go to https://console.groq.com
  2. Sign up with Google or email
  3. Click API Keys -> Create API Key
  4. Set environment variable:
     Linux:   export GROQ_API_KEY="your-key-here"
     Windows: setx GROQ_API_KEY "your-key-here"
"""

import json
import logging
import os
import re
import time
import urllib.request
import urllib.error

import pandas as pd

from detector import mitre_catalogue

logger = logging.getLogger(__name__)

GROQ_API_URL  = "https://api.groq.com/openai/v1/chat/completions"

# Groq retires hosted models periodically, so the model has changed during
# the project:
#   - llama-3.1-8b-instant  original; withdrawn from the API (HTTP 404)
#   - openai/gpt-oss-20b    trialled; replies truncated at 900 tokens
#   - groq/compound-mini    used for live testing; decommissioned
#                           21 September 2026
#   - openai/gpt-oss-120b   current; Groq's recommended production
#                           replacement
# gpt-oss-120b is a reasoning model, so max_tokens in _enrich_single is
# set high enough for its reasoning plus the JSON answer.
# Confirm the current model list with:
#   curl -s https://api.groq.com/openai/v1/models \
#        -H "Authorization: Bearer $GROQ_API_KEY"
# The model must support json_mode, since _build_prompt requires a
# structured JSON response that _parse_response then validates.
GROQ_MODEL    = "openai/gpt-oss-120b"
REQUEST_DELAY = 2.0


# Cache of previously enriched alerts, keyed by a fingerprint of the
# evidence that would change the narrative. The live processor re-runs
# the whole pipeline whenever a single new event arrives, so without
# this every 15-second cycle issued a fresh API call for an alert whose
# content had not changed — exhausting the daily token allowance during
# testing. Enrichment is only re-requested when the underlying evidence
# actually differs.
_ENRICHMENT_CACHE = {}

# Feature values that materially change what the LLM would say. A change
# in anomaly score alone does not warrant re-enrichment; a change in
# which indicators fired does.
_CACHE_FIELDS = (
    "username", "risk_level", "suspicious_process_count", "recon_burst",
    "recon_techniques", "log_clearing", "account_creation",
    "encoded_command", "ingress_transfer", "scheduled_tasks_created",
    "services_installed", "failed_login_count", "unique_computers",
)


def _cache_key(row) -> str:
    """Fingerprint an alert by the evidence that drives its narrative."""
    return "|".join(f"{f}={row.get(f, '')}" for f in _CACHE_FIELDS)


def enrich_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    if alerts.empty:
        return alerts

    api_key = os.environ.get("GROQ_API_KEY", "").strip()

    if not api_key:
        print("\n  [LLM] GROQ_API_KEY not set — skipping AI enrichment.")
        print("  [LLM] Get a free key at https://console.groq.com\n")
        return _add_fallback_columns(alerts, "GROQ_API_KEY not configured.")

    # Skip the connection probe entirely when every alert is already
    # cached — the probe is itself a billable API call.
    if all(_cache_key(r) in _ENRICHMENT_CACHE for _, r in alerts.iterrows()):
        return pd.DataFrame([{**r.to_dict(), **_ENRICHMENT_CACHE[_cache_key(r)]}
                             for _, r in alerts.iterrows()])

    if not _test_connection(api_key):
        return _add_fallback_columns(alerts, "Groq API unreachable — check key.")

    print(f"\n  [LLM] Groq connected ({GROQ_MODEL})")
    print(f"  [LLM] Enriching {len(alerts)} alert(s) with MITRE ATT&CK mapping ...\n")

    enriched_rows = []
    for i, (_, row) in enumerate(alerts.iterrows(), 1):
        key = _cache_key(row)
        if key in _ENRICHMENT_CACHE:
            print(f"  [LLM] Alert {i}/{len(alerts)} — {row['username']} "
                  f"[{row['risk_level']}] (cached, evidence unchanged)")
            enriched_rows.append({**row.to_dict(), **_ENRICHMENT_CACHE[key]})
            continue

        print(f"  [LLM] Alert {i}/{len(alerts)} — {row['username']} [{row['risk_level']}]")
        result = _enrich_single(row, api_key)
        _ENRICHMENT_CACHE[key] = result
        enriched_rows.append({**row.to_dict(), **result})
        if i < len(alerts):
            time.sleep(REQUEST_DELAY)

    print("\n  [LLM] Enrichment complete.\n")
    return pd.DataFrame(enriched_rows)


def _test_connection(api_key: str) -> bool:
    payload = json.dumps({
        "model": GROQ_MODEL,
        "messages": [{"role": "user", "content": "Reply OK only."}],
        "max_tokens": 5,
    }).encode("utf-8")

    req = urllib.request.Request(
        GROQ_API_URL, data=payload,
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent":    "ITDS-Client/1.0",
            "Accept":        "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                print("  [LLM] Groq API connection OK")
                return True
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        print(f"  [LLM] Groq API error (HTTP {e.code}): {body[:200]}")
    except Exception as e:
        print(f"  [LLM] Groq connection failed: {e}")
    return False


def _enrich_single(row: pd.Series, api_key: str) -> dict:
    prompt  = _build_prompt(row)
    payload = json.dumps({
        "model":       GROQ_MODEL,
        "messages":    [{"role": "user", "content": prompt}],
        # 900 tokens proved too tight: responses were truncated mid-object
        # so no closing brace was ever emitted, and _parse_response could
        # not locate a complete JSON object. Reasoning-capable models made
        # this worse by consuming the budget before producing any output.
        "max_tokens":  3000,
        "temperature": 0.1,
        # Ask the API itself to guarantee syntactically valid JSON rather
        # than relying solely on the prompt instruction.
        "response_format": {"type": "json_object"},
    }).encode("utf-8")

    req = urllib.request.Request(
        GROQ_API_URL, data=payload,
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent":    "ITDS-Client/1.0",
            "Accept":        "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data     = json.loads(resp.read().decode("utf-8"))
            raw_text = data["choices"][0]["message"]["content"]
            return _parse_response(raw_text, row)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        print(f"  [LLM] HTTP {e.code}: {body[:200]}")
        return _fallback(row)
    except Exception as e:
        print(f"  [LLM] Request failed: {e}")
        return _fallback(row)


def _build_prompt(row: pd.Series) -> str:
    """
    Build a detailed SOC analyst prompt that requests rich MITRE ATT&CK
    technique information including tactic, description, and URL.
    """
    susp      = int(row.get("suspicious_process_count", 0))
    tasks     = int(row.get("scheduled_tasks_created", 0))
    off_ratio = float(row.get("off_hours_ratio", 0))
    failed    = int(row.get("failed_login_count", 0))
    computers = int(row.get("unique_computers", 0))
    processes = int(row.get("process_count", 0))
    score     = float(row.get("anomaly_score", 0))

    # Verified technique metadata for indicators that actually fired.
    # Supplied as grounded facts rather than relying on model recall.
    candidates = mitre_catalogue.candidates_for(row)
    if candidates:
        candidate_block = "\n".join(
            f"- id: {t['id']}\n"
            f"  name: {t['name']}\n"
            f"  tactic: {t['tactic']}\n"
            f"  description: {t['description']}\n"
            f"  url: {t['url']}\n"
            f"  (candidate because indicator '{t['triggered_by']}' fired)"
            for t in candidates
        )
    else:
        candidate_block = (
            "- (none — no known indicator fired; this alert reflects a "
            "statistical deviation only. Return an EMPTY mitre_techniques "
            "list and say so in the narrative.)"
        )

    return f"""You are a senior SOC (Security Operations Centre) analyst and MITRE ATT&CK expert.
Analyse this Windows endpoint insider threat alert and provide a detailed response.
Respond ONLY with a valid JSON object. No markdown. No backticks. Start with {{ end with }}.

ALERT DATA:
- Username:              {row.get("username", "unknown")}
- Date:                  {row.get("window", "unknown")}
- Risk Level:            {row.get("risk_level", "unknown")}
- Anomaly Score:         {score:.4f} (more negative = more anomalous)
- System reason:         {row.get("reason", "N/A")}

BEHAVIOURAL FEATURES:
- Failed login attempts:    {failed}
- Suspicious processes:     {susp}
- Off-hours activity:       {off_ratio:.0%}
- Scheduled tasks created:  {tasks}
- Unique computers accessed:{computers}
- Total processes launched: {processes}

CANDIDATE MITRE ATT&CK TECHNIQUES:
The following techniques are candidates because the detection engine
observed the corresponding indicator. This metadata is authoritative.

{candidate_block}

STRICT RULES FOR TECHNIQUE SELECTION:
1. You may ONLY cite techniques from the candidate list above.
   Do NOT introduce any technique not listed, however plausible.
2. Copy the id, name, tactic and description EXACTLY as given.
   Do not paraphrase or rename them.
3. Include a technique ONLY if the evidence genuinely supports it.
   Discarding a weak candidate is correct and expected.
4. Do NOT infer credential theft, exfiltration or lateral movement from
   process volume alone. High process counts are not evidence of an
   attack technique.
5. Write "relevance" yourself, citing the specific observed values.

Required JSON format (return exactly this structure):
{{
  "narrative": "3-4 sentence plain-English explanation of what this behaviour pattern suggests, written for a non-technical manager. Reference only indicators actually observed.",
  "mitre_techniques": [
    {{
      "id": "<copy exactly from candidates>",
      "name": "<copy exactly from candidates>",
      "tactic": "<copy exactly from candidates>",
      "description": "<copy exactly from candidates>",
      "relevance": "Your explanation of why this applies, citing observed values.",
      "url": "<copy exactly from candidates>"
    }}
  ],
  "attack_chain": "Brief description of the likely attack chain — what the attacker likely did step by step based on the evidence.",
  "recommended_action": "Specific prioritised action the SOC analyst should take immediately, including which systems to check and who to notify.",
  "ioc_indicators": "List of indicators of compromise to look for based on this alert (process names, registry keys, file paths, etc.)",
  "confidence": "HIGH or MEDIUM or LOW",
  "threat_category": "One of: Credential Access / Lateral Movement / Persistence / Exfiltration / Reconnaissance / Insider Abuse / False Positive",
  "severity_justification": "One sentence explaining why this was rated as the given risk level."
}}"""


def _parse_response(raw: str, row: pd.Series) -> dict:
    """Robustly parse Groq JSON response."""
    try:
        clean = raw.strip()
        clean = re.sub(r'```[\w]*', '', clean).replace('```', '').strip()

        start = clean.find("{")
        end   = clean.rfind("}") + 1
        if start == -1 or end == 0:
            raise ValueError("No JSON object found in response")

        parsed = json.loads(clean[start:end])

        # Validate confidence
        conf = parsed.get("confidence", "MEDIUM")
        if conf not in ("HIGH", "MEDIUM", "LOW"):
            conf = "MEDIUM"

        # ── Validate techniques against the verified catalogue ────
        # The model is instructed to copy metadata exactly and to select
        # only from supplied candidates, but instruction-following is not
        # guaranteed. This enforces it: any technique the detector did not
        # actually justify is dropped, and all metadata is overwritten from
        # the catalogue so displayed names, tactics and URLs are always
        # correct regardless of what the model returned.
        allowed = {t["id"]: t for t in mitre_catalogue.candidates_for(row)}
        techniques, dropped = [], []

        for t in parsed.get("mitre_techniques", []):
            tid = str(t.get("id", "")).strip().upper()
            if tid not in allowed:
                dropped.append(tid or "(no id)")
                continue
            verified = allowed[tid]
            techniques.append({
                "id":          verified["id"],
                "name":        verified["name"],
                "tactic":      verified["tactic"],
                "description": verified["description"],
                "url":         verified["url"],
                # Only the reasoning is the model's own contribution
                "relevance":   t.get("relevance", ""),
            })

        if dropped:
            print(f"  [LLM] Dropped unsupported technique(s): {', '.join(dropped)}")

        return {
            "llm_narrative":           parsed.get("narrative", ""),
            "llm_mitre_techniques":    json.dumps(techniques),
            "llm_attack_chain":        parsed.get("attack_chain", ""),
            "llm_recommended_action":  parsed.get("recommended_action", ""),
            "llm_ioc_indicators":      parsed.get("ioc_indicators", ""),
            "llm_confidence":          conf,
            "llm_threat_category":     parsed.get("threat_category", "Unknown"),
            "llm_severity_justification": parsed.get("severity_justification", ""),
        }

    except Exception as exc:
        print(f"  [LLM] Parse failed: {exc}")
        print(f"  [LLM] Raw: {raw[:300]}")
        return _fallback(row)


def _fallback(row: pd.Series) -> dict:
    return {
        "llm_narrative":              f"AI analysis unavailable. Review {row.get('risk_level', 'flagged')} risk indicators manually.",
        "llm_mitre_techniques":       "[]",
        "llm_attack_chain":           "",
        "llm_recommended_action":     "Review user activity logs and escalate if suspicious behaviour is confirmed.",
        "llm_ioc_indicators":         "",
        "llm_confidence":             row.get("risk_level", "MEDIUM"),
        "llm_threat_category":        "Unknown",
        "llm_severity_justification": "",
    }


def _add_fallback_columns(alerts: pd.DataFrame, reason: str) -> pd.DataFrame:
    out = alerts.copy()
    out["llm_narrative"]              = reason
    out["llm_mitre_techniques"]       = "[]"
    out["llm_attack_chain"]           = ""
    out["llm_recommended_action"]     = "Set GROQ_API_KEY to enable AI analysis."
    out["llm_ioc_indicators"]         = ""
    out["llm_confidence"]             = alerts["risk_level"]
    out["llm_threat_category"]        = "Unknown"
    out["llm_severity_justification"] = ""
    return out
