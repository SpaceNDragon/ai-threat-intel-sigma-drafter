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

    return "\n".join(
        [
            "# Cyber Threat Intelligence & Detection Brief",
            f"- **Threat:** {cti.get('threat_title')}",
            f"- **Severity:** {cti.get('severity')}",
            f"- **Affected Technologies:** {', '.join(cti.get('affected_technologies', [])) or 'N/A'}",
            "",
            "## Executive Brief",
            str(cti.get("executive_brief") or ""),
            "",
            "## MITRE ATT&CK Mapping",
            mitre or "- None mapped",
            "",
            "## Extracted Indicators & Artifacts",
            iocs or "- None extracted",
            "",
            "## Sigma Detection Rule (YAML)",
            "```yaml",
            sigma_yaml,
            "```",
            "",
            "## SIEM Hunt Queries",
            "",
            "### Splunk SPL",
            "```spl",
            siem_queries.get("splunk_spl", ""),
            "```",
            "",
            "### Microsoft Sentinel KQL",
            "```kql",
            siem_queries.get("sentinel_kql", ""),
            "```",
            "",
            "## Mitigation and Hardening Checklist",
            mitigations or "- None provided",
            "",
            "## Tuning and Validation Tips",
            tuning or "- None provided",
        ]
    )


st.sidebar.header("Threat Input")
source = st.sidebar.radio(
    "Source",
    ["CISA KEV", "OTX Pulses", "Sample Advisory", "Raw Report"],
)

threat_input = None

if source == "CISA KEV":
    kev = get_cisa_kev_cached()
    if kev.get("status") != "ok":
        st.sidebar.error(f"Unable to load CISA KEV: {kev.get('reason', 'unknown error')}")
    elif kev.get("items"):
        options = [
            f"{item.get('cveID', 'Unknown CVE')} — {item.get('vulnerabilityName', 'Unknown')}"
            for item in kev["items"]
        ]
        selected = st.sidebar.selectbox("Advisory", options)
        selected_item = kev["items"][options.index(selected)]
        threat_input = {"source": "CISA KEV", **selected_item}
    else:
        st.sidebar.warning("No CISA KEV entries are available.")

elif source == "OTX Pulses":
    query = st.sidebar.text_input("OTX search", value="ransomware")
    limit = st.sidebar.slider("Pulse limit", 1, 20, 10)
    if st.sidebar.button("Load OTX pulses"):
        st.session_state["otx_pulses"] = fetch_otx_pulses(query=query, limit=limit)

    otx = st.session_state.get("otx_pulses", {"status": "idle", "items": []})
    if otx.get("status") == "skipped":
        st.sidebar.info(otx.get("reason"))
    elif otx.get("status") == "error":
        st.sidebar.error(otx.get("reason"))
    elif otx.get("status") == "ok" and otx.get("items"):
        pulse_names = [pulse.get("name", f"Pulse {i + 1}") for i, pulse in enumerate(otx["items"])]
        pulse_name = st.sidebar.selectbox("Pulse", pulse_names)
        threat_input = {
            "source": "AlienVault OTX",
            **otx["items"][pulse_names.index(pulse_name)],
        }

elif source == "Sample Advisory":
    advisory_name = st.sidebar.selectbox("Advisory", list(SAMPLE_ADVISORIES))
    threat_input = {"source": "Sample Advisory", **SAMPLE_ADVISORIES[advisory_name]}

else:
    raw_report = st.sidebar.text_area("Threat report", height=260)
    if raw_report.strip():
        threat_input = {"source": "Raw threat report", "report": raw_report.strip()}

generate = st.sidebar.button("Generate CTI & Sigma", type="primary", disabled=threat_input is None)

if generate:
    with st.spinner("Generating CTI brief and Sigma rule..."):
        try:
            cti = draft_cti_and_sigma(threat_input)
            sigma_yaml = cti.get("sigma_rule_yaml", "")
            validation = validate_sigma_yaml(sigma_yaml)
            siem_queries = translate_sigma_to_siem(validation.get("parsed") or {})

            st.session_state["analysis"] = {
                "cti": cti,
                "sigma_yaml": validation.get("cleaned_yaml", sigma_yaml),
                "validation": validation,
                "siem_queries": siem_queries,
            }
        except Exception as exc:
            st.error(f"Generation failed: {exc}")

analysis = st.session_state.get("analysis")
if not analysis:
    st.info("Choose a threat source, then select **Generate CTI & Sigma**.")
else:
    cti = analysis["cti"]
    sigma_yaml = analysis["sigma_yaml"]
    validation = analysis["validation"]
    siem_queries = analysis["siem_queries"]

    st.subheader(cti.get("threat_title", "Threat Intelligence Brief"))
    severity = cti.get("severity", "Unknown")
    st.caption(f"Severity: {severity}")
    st.write(cti.get("executive_brief", ""))

    left, right = st.columns(2)
    with left:
        st.markdown("### MITRE ATT&CK")
        mitre_rows = cti.get("mitre_attack", [])
        if mitre_rows:
            for mapping in mitre_rows:
                st.markdown(
                    f"- **{mapping.get('technique_id', 'N/A')}** "
                    f"({mapping.get('tactic', 'N/A')}): {mapping.get('technique_name', 'N/A')}"
                )
        else:
            st.write("No mappings provided.")

        st.markdown("### Indicators and Artifacts")
        iocs = cti.get("extracted_iocs", [])
        if iocs:
            for ioc in iocs:
                st.code(ioc)
        else:
            st.write("No indicators extracted.")

    with right:
        st.markdown("### Mitigation Checklist")
        for step in cti.get("mitigation_steps", []):
            st.checkbox(step, key=f"mitigation_{step}")

        st.markdown("### Tuning and Validation")
        for tip in cti.get("tuning_and_validation_tips", []):
            st.markdown(f"- {tip}")

    st.markdown("### Sigma Detection Rule")
    if validation["is_valid"]:
        st.success("Sigma YAML passed core validation.")
    else:
        st.error("Sigma YAML failed core validation.")
    for error in validation.get("errors", []):
        st.error(error)
    for warning in validation.get("warnings", []):
        st.warning(warning)
    st.code(sigma_yaml, language="yaml")
    st.download_button(
        "Download Sigma rule",
        data=sigma_yaml,
        file_name="detection-rule.yml",
        mime="text/yaml",
    )

    splunk_tab, sentinel_tab = st.tabs(["Splunk SPL", "Microsoft Sentinel KQL"])
    with splunk_tab:
        st.code(siem_queries.get("splunk_spl", ""), language="sql")
    with sentinel_tab:
        st.code(siem_queries.get("sentinel_kql", ""), language="sql")

    markdown = build_cti_markdown(cti, sigma_yaml, siem_queries)
    st.download_button(
        "Download CTI brief",
        data=markdown,
        file_name="cti-detection-brief.md",
        mime="text/markdown",
    )
