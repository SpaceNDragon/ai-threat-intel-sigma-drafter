import json
import os
import uuid
from typing import Any, Dict
from google import genai
from google.genai import types


SYSTEM_PROMPT = """
You are a Principal Cyber Threat Intelligence (CTI) Analyst and Detection Engineer.
Given a CVE advisory, CISA KEV entry, OTX threat pulse, or raw threat report, produce
actionable intelligence and a production-quality Sigma detection rule.

Return ONLY valid JSON with this exact schema:
{
  "threat_title": "Concise title of the threat/CVE",
  "severity": "Critical | High | Medium | Low",
  "executive_brief": "3 crisp sentences covering what the threat is, how attackers exploit it, and business impact.",
  "affected_technologies": ["Product/OS 1", "Product/OS 2"],
  "mitre_attack": [
    {
      "tactic": "e.g., Credential Access",
      "technique_id": "e.g., T1003.003",
      "technique_name": "e.g., OS Credential Dumping: NTDS"
    }
  ],
  "extracted_iocs": ["Command, path, IP, hash, or URI pattern 1", "IOC 2"],
  "sigma_rule_yaml": "Complete, valid YAML Sigma rule string with title, id (valid UUIDv4), status: experimental, description, author: AI Threat Intel & Sigma Drafter, date, references, tags (attack.*), logsource, detection (selection + condition), falsepositives, and level.",
  "tuning_and_validation_tips": [
    "How to test this rule safely (e.g., Atomic Red Team test or synthetic log)",
    "Common false positives to filter out in production"
  ],
  "mitigation_steps": ["Patch/workaround step 1", "Detection/hardening step 2"]
}

Rules:
- Ensure sigma_rule_yaml is strictly valid YAML (use proper 2-space indentation, quote strings containing colons or wildcards).
- Do not fabricate CVEs or IOCs absent from the input, though you may propose standard log fields (Image, CommandLine, cs-uri-query, etc.) appropriate for detecting the described TTP.
"""


def draft_cti_and_sigma(threat_input: Dict[str, Any]) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
    client = genai.Client(api_key=api_key)

    enriched_input = dict(threat_input)
    enriched_input["suggested_rule_uuid"] = str(uuid.uuid4())

    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(enriched_input, indent=2, default=str),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text)
