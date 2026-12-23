import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.rag_query import DEFAULT_QUERY, build_case_query  # noqa: E402


def test_empty_case_uses_default_query():
    assert build_case_query({}) == DEFAULT_QUERY


def test_none_values_are_tolerated():
    data = {"flagged_entities": None, "triggered_rules": None, "anomaly_scores": None}
    assert build_case_query(data) == DEFAULT_QUERY


def test_entities_rules_and_anomalies_are_joined():
    data = {
        "flagged_entities": [{"type": "ip", "value": "10.0.0.5"}],
        "triggered_rules": ["failed_login_burst"],
        "anomaly_scores": {"alice": 0.9, "bob": 0.1},
    }
    assert build_case_query(data) == (
        "ip: 10.0.0.5; failed_login_burst; user anomaly alice"
    )


def test_malformed_entities_are_skipped():
    data = {"flagged_entities": ["oops", {"type": "ip"}, {"value": "x"}, {"type": "user", "value": "eve"}]}
    assert build_case_query(data) == "user: eve"


def test_non_numeric_scores_are_skipped():
    data = {"anomaly_scores": {"a": "high", "b": None, "c": "0.8"}}
    assert build_case_query(data) == "user anomaly c"


def test_score_at_threshold_is_not_flagged():
    assert build_case_query({"anomaly_scores": {"a": 0.5}}) == DEFAULT_QUERY
