# AI Threat Intel & Sigma Rule Drafter

A Cyber Threat Intelligence (CTI) and Detection Engineering assistant that ingests live **CISA Known Exploited Vulnerabilities (KEV)**, optional **AlienVault OTX** pulses, or raw DFIR threat reports, produces structured **MITRE ATT&CK** threat briefs, drafts **validated YAML Sigma detection rules**, and deterministically translates those rules into **Splunk SPL** and **Microsoft Sentinel KQL** hunt queries.

## Why I Built This
When a new zero-day or ransomware TTP drops, detection engineers lose valuable hours reading long advisories, extracting log-level artifacts, writing Sigma YAML by hand, and translating rules across SIEM platforms. This tool cuts first-draft detection turnaround from hours to seconds while validating YAML structure before analyst review.

## Architecture
`Live CISA KEV / OTX / Raw Advisory` → `Gemini AI CTI & Sigma Generator` → `PyYAML Sigma Spec Validator` → `Deterministic Sigma-to-SPL & KQL Translator` → `Streamlit Dashboard + Exportable .yml & .md Brief`

## Key Features
- **Live CISA KEV Feed Integration:** Fetches real-time actively exploited CVEs directly from CISA with a ransomware campaign filter (zero API key required).
- **Sigma Spec Validator:** Parses AI-drafted YAML using `PyYAML` and verifies required fields (`title`, `logsource`, `detection`, `condition`), UUIDv4 format, and severity levels.
- **SIEM-Agnostic Translation:** Automatically translates Sigma `detection` selections and modifiers (`|contains`, `|endswith`, `|all`, `filter`) into starter **Splunk SPL** and **Microsoft Sentinel KQL** queries.
- **Exportable Detection Packages:** One-click downloads for `.yml` Sigma rules and full `.md` CTI briefs with tuning/validation notes.

## Demo Screenshots

### 1. Threat Intelligence Brief & Validated Sigma Rule (YAML)
![Sigma Rule Drafter](screenshots/sigma-rule.png)

### 2. Auto-Translated Splunk SPL & Microsoft Sentinel KQL Queries
![SIEM Query Translation](screenshots/siem-queries.png)

### 3. MITRE ATT&CK Mapping, IOCs & Mitigation Checklist
![CTI Brief and Mitigations](screenshots/cti-mitre.png)

## Quick Start

```bash
git clone [https://github.com/SpaceNDragon/ai-threat-intel-sigma-drafter.git](https://github.com/SpaceNDragon/ai-threat-intel-sigma-drafter.git)
cd ai-threat-intel-sigma-drafter
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Add GEMINI_API_KEY (and optional OTX_API_KEY) to .env
python -m streamlit run app.py
