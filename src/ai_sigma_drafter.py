import json
import os
import uuid
from typing import Any, Dict
import requests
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


def _parse_json_response(text: str) -> Dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return json.loads(cleaned)


def _selected_provider() -> str:
    configured = os.getenv("AI_PROVIDER", "").strip().lower()
    if configured:
        return configured

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key and gemini_key != "your_gemini_api_key_here":
        return "gemini"
    return "groq"


def _draft_openai_compatible(threat_input: Dict[str, Any]) -> Dict[str, Any]:
    provider = _selected_provider()
    providers = {
        "groq": {
            "url": "https://api.groq.com/openai/v1/chat/completions",
            "key": os.getenv("GROQ_API_KEY", "").strip(),
            "key_name": "GROQ_API_KEY",
            "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-20b").strip(),
        },
        "openrouter": {
            "url": "https://openrouter.ai/api/v1/chat/completions",
            "key": os.getenv("OPENROUTER_API_KEY", "").strip(),
            "key_name": "OPENROUTER_API_KEY",
            "model": os.getenv(
                "OPENROUTER_MODEL",
                "meta-llama/llama-3.3-70b-instruct:free",
            ).strip(),
        },
        "huggingface": {
            "url": "https://router.huggingface.co/v1/chat/completions",
            "key": os.getenv("HF_API_TOKEN", "").strip(),
            "key_name": "HF_API_TOKEN",
            "model": os.getenv(
                "HF_MODEL",
                "meta-llama/Llama-3.3-70B-Instruct",
            ).strip(),
        },
    }
    if provider not in providers:
        supported = ", ".join(["gemini", *providers])
        raise ValueError(f"Unsupported AI_PROVIDER '{provider}'. Use one of: {supported}.")

    config = providers[provider]
    api_key = config["key"]
    if not api_key or api_key.startswith("your_"):
        raise ValueError(f"{config['key_name']} is missing in your .env file.")

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if provider == "openrouter":
        site_url = os.getenv("OPENROUTER_SITE_URL", "").strip()
        if site_url:
            headers["HTTP-Referer"] = site_url
        headers["X-Title"] = os.getenv(
            "OPENROUTER_APP_NAME",
            "AI Threat Intel Sigma Drafter",
        ).strip()

    payload = {
        "model": config["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(threat_input, indent=2, default=str)},
        ],
        "temperature": 0.2,
    }
    # Groq JSON mode can reject valid prompts while GPT-OSS generation
    # is in progress. Prompt-and-parse JSON locally instead.
    if provider != "groq":
        payload["response_format"] = {"type": "json_object"}
    if provider == "groq":
        payload["max_tokens"] = 8000
    response = requests.post(config["url"], headers=headers, json=payload, timeout=120)
    if not response.ok:
        raise RuntimeError(
            f"{provider} request failed ({response.status_code}): {response.text[:500]}"
        )

    data = response.json()
    try:
        text = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"{provider} returned an unexpected response: {data}") from exc
    return _parse_json_response(text)


def draft_cti_and_sigma(threat_input: Dict[str, Any]) -> Dict[str, Any]:
    provider = _selected_provider()
    enriched_input = dict(threat_input)
    enriched_input["suggested_rule_uuid"] = str(uuid.uuid4())

    if provider != "gemini":
        return _draft_openai_compatible(enriched_input)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-2.0-flash").strip() or "gemini-2.0-flash"
    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(enriched_input, indent=2, default=str),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
        ),
    )

    return _parse_json_response(response.text)
