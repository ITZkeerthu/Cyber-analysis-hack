from typing import Any, Dict, List

DEFAULT_QUERY = "forensic incident investigation"
ANOMALY_QUERY_THRESHOLD = 0.5


def build_case_query(case_data: Dict[str, Any]) -> str:
    """Build a retrieval query string from rule/anomaly results.

    Tolerates missing keys, ``None`` values, malformed entities and
    non-numeric anomaly scores, falling back to a generic query.
    """
    parts: List[str] = []

    for entity in case_data.get("flagged_entities") or []:
        if not isinstance(entity, dict):
            continue
        entity_type = entity.get("type")
        value = entity.get("value")
        if entity_type is None or value is None:
            continue
        parts.append(f"{entity_type}: {value}")

    parts.extend(str(rule) for rule in case_data.get("triggered_rules") or [])

    for user, score in (case_data.get("anomaly_scores") or {}).items():
        try:
            if float(score) > ANOMALY_QUERY_THRESHOLD:
                parts.append(f"user anomaly {user}")
        except (TypeError, ValueError):
            continue

    return "; ".join(parts) if parts else DEFAULT_QUERY
