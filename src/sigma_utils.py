import re
import uuid
from typing import Any, Dict, List, Tuple
import yaml


REQUIRED_SIGMA_FIELDS = ["title", "logsource", "detection"]
RECOMMENDED_SIGMA_FIELDS = ["id", "status", "description", "level", "tags", "falsepositives"]


def clean_yaml_block(text: str) -> str:
    """Strips markdown code fences if the LLM wrapped the YAML in ```yaml ... ```."""
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:ya?ml)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def validate_sigma_yaml(yaml_text: str) -> Dict[str, Any]:
    """Parses and validates a Sigma YAML rule against core Sigma specification rules."""
    cleaned = clean_yaml_block(yaml_text)
    errors: List[str] = []
    warnings: List[str] = []

    try:
        parsed = yaml.safe_load(cleaned)
    except yaml.YAMLError as exc:
        return {
            "is_valid": False,
            "errors": [f"YAML syntax error: {exc}"],
            "warnings": [],
            "parsed": None,
            "cleaned_yaml": cleaned,
        }

    if not isinstance(parsed, dict):
        return {
            "is_valid": False,
            "errors": ["Parsed YAML is not a key-value mapping."],
            "warnings": [],
            "parsed": None,
            "cleaned_yaml": cleaned,
        }

    for field in REQUIRED_SIGMA_FIELDS:
        if field not in parsed or not parsed[field]:
            errors.append(f"Missing required Sigma field: '{field}'")

    detection = parsed.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append("Missing required 'detection.condition' clause.")
        selection_keys = [k for k in detection.keys() if k != "condition"]
        if not selection_keys:
            errors.append("Detection block must contain at least one selection criteria.")
    elif "detection" in parsed:
        errors.append("'detection' must be a dictionary/mapping.")

    for field in RECOMMENDED_SIGMA_FIELDS:
        if field not in parsed or not parsed[field]:
            warnings.append(f"Missing recommended Sigma field: '{field}'")

    rule_id = str(parsed.get("id", ""))
    if rule_id:
        try:
            uuid.UUID(rule_id)
        except ValueError:
            warnings.append(f"Rule 'id' ({rule_id}) is not a standard UUIDv4.")

    level = str(parsed.get("level", "")).lower()
    if level and level not in {"informational", "low", "medium", "high", "critical"}:
        warnings.append(f"Non-standard Sigma severity level: '{level}'.")

    return {
        "is_valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "parsed": parsed,
        "cleaned_yaml": cleaned,
    }


def _extract_field_conditions(selection: Any) -> List[Tuple[str, List[str]]]:
    pairs: List[Tuple[str, List[str]]] = []
    if isinstance(selection, dict):
        for field, val in selection.items():
            values = val if isinstance(val, list) else [val]
            pairs.append((str(field), [str(v) for v in values if v is not None]))
    elif isinstance(selection, list):
        for item in selection:
            if isinstance(item, dict):
                pairs.extend(_extract_field_conditions(item))
            else:
                pairs.append(("raw", [str(item)]))
    return pairs


def translate_sigma_to_siem(parsed_sigma: Dict[str, Any]) -> Dict[str, str]:
    """
    Lightweight rule-based translator converting Sigma detection fields into starter
    Splunk SPL and Microsoft Sentinel KQL queries.
    """
    if not isinstance(parsed_sigma, dict):
        return {"splunk_spl": "", "sentinel_kql": ""}

    logsource = parsed_sigma.get("logsource", {}) or {}
    category = str(logsource.get("category", "process_creation")).lower()
    product = str(logsource.get("product", "windows")).lower()
    detection = parsed_sigma.get("detection", {}) or {}

    spl_clauses: List[str] = []
    kql_clauses: List[str] = []

    for key, block in detection.items():
        if key == "condition":
            continue
        is_filter = "filter" in key.lower()
        field_pairs = _extract_field_conditions(block)
        sub_spl = []
        sub_kql = []

        for raw_field, vals in field_pairs:
            base_field = raw_field.split("|")[0]
            modifiers = raw_field.split("|")[1:]
            joiner = " AND " if "all" in modifiers else " OR "

            if base_field == "raw":
                spl_expr = joiner.join(f'"*{v}*"' for v in vals)
                kql_expr = joiner.join(f'RawData contains "{v}"' for v in vals)
            elif "endswith" in modifiers:
                spl_expr = joiner.join(f'{base_field}="*{v}"' for v in vals)
                kql_expr = joiner.join(f'{base_field} endswith "{v}"' for v in vals)
            elif "startswith" in modifiers:
                spl_expr = joiner.join(f'{base_field}="{v}*"' for v in vals)
                kql_expr = joiner.join(f'{base_field} startswith "{v}"' for v in vals)
            elif "contains" in modifiers or not modifiers:
                spl_expr = joiner.join(f'{base_field}="*{v}*"' for v in vals)
                kql_expr = joiner.join(f'{base_field} contains "{v}"' for v in vals)
            else:
                spl_expr = joiner.join(f'{base_field}="{v}"' for v in vals)
                kql_expr = joiner.join(f'{base_field} == "{v}"' for v in vals)

            sub_spl.append(f"({spl_expr})")
            sub_kql.append(f"({kql_expr})")

        if sub_spl:
            group_spl = " AND ".join(sub_spl)
            group_kql = " and ".join(sub_kql)
            if is_filter:
                spl_clauses.append(f"NOT ({group_spl})")
                kql_clauses.append(f"not ({group_kql})")
            else:
                spl_clauses.append(f"({group_spl})")
                kql_clauses.append(f"({group_kql})")

    spl_index = f'index=* sourcetype="*{product}*"' if product else "index=*"
    spl_query = (
        f"{spl_index} "
        + (" AND ".join(spl_clauses) if spl_clauses else "*")
        + "\n| table _time, host, user, Image, CommandLine"
    )

    kql_table = (
        "DeviceProcessEvents"
        if "process" in category
        else ("DeviceNetworkEvents" if "network" in category else "SecurityEvent")
    )
    kql_where = "\n| where ".join(kql_clauses) if kql_clauses else "TimeGenerated > ago(24h)"
    kql_query = (
        f"{kql_table}\n| where {kql_where}\n"
        "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine"
    )

    return {
        "splunk_spl": spl_query.strip(),
        "sentinel_kql": kql_query.strip(),
    }
