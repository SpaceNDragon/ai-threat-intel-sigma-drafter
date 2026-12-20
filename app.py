import streamlit as st
from dotenv import load_dotenv

from src.threat_feeds import SAMPLE_ADVISORIES, fetch_cisa_kev, fetch_otx_pulses
from src.ai_sigma_drafter import draft_cti_and_sigma
from src.sigma_utils import translate_sigma_to_siem, validate_sigma_yaml

load_dotenv()

st.set_page_config(page_title="AI Threat Intel & Sigma Rule Drafter", layout="wide")
st.title("AI Threat Intel & Sigma Rule Drafter")
st.caption(
    "Ingests live CISA KEV advisories, AlienVault OTX pulses, or raw threat reports to produce CTI briefs, validated YAML Sigma rules, and Splunk SPL / Sentinel KQL translations"
)


@st.cache_data(ttl=1800)
def get_cisa_kev_cached():
    return fetch_cisa_kev(limit=50)


def build_cti_markdown(cti: dict, sigma_yaml: str, siem_queries: dict) -> str:
    mitre = "\n".join(
        f"- **{m.get('technique_id')}** ({m.get('tactic')}): {m.get('technique_name')}"
        for m in cti.get("mitre_attack", [])
    )
    iocs = "\n".join(f"- `{ioc}`" for ioc in cti.get("extracted_iocs", []))
    mitigations = "\n".join(f"- [ ] {step}" for step in cti.get("mitigation_steps", []))
    tuning = "\n".join(f"- {tip}" for tip in cti.get("tuning_and_validation_tips", []))

    return f"""# Cyber Threat Intelligence & Detection Brief
- **Threat:** {cti.get('threat_title')}
- **Severity:** {cti.get('severity')}
- **Affected Technologies:** {', '.join(cti.get('affected_technologies', [])) or 'N/A'}

## Executive Brief
{cti.get('executive_brief')}

## MITRE ATT&CK Mapping
{mitre or '- None mapped'}

## Extracted Indicators & Artifacts
{iocs or '- None extracted'}

## Sigma Detection Rule (YAML)
```yaml
{sigma_yaml}
