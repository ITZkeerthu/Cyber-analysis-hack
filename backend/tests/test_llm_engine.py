import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import llm_engine  # noqa: E402
from app.llm_engine import LLMEngine  # noqa: E402

DATA = {
    "case_id": "C-1",
    "rule_analysis": {"triggered_rules": ["R1"], "flagged_entities": [{"entity": "u1"}]},
    "anomaly_analysis": {"flagged_users": ["u1"]},
    "similarity_analysis": {"matched_case_id": "C-0"},
}


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body if body is not None else {}

    def json(self):
        return self._body


def fake_client(response=None, error=None):
    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, *args, **kwargs):
            if error:
                raise error
            return response

        get = post

    return FakeClient


def run(monkeypatch, response=None, error=None):
    monkeypatch.setattr(llm_engine.httpx, "AsyncClient", fake_client(response, error))
    return asyncio.run(LLMEngine().generate_report(DATA))


def test_valid_json_report_is_formatted(monkeypatch):
    text = json.dumps({"summary": "S", "risk_level": "high", "key_findings": ["a"]})
    report = run(monkeypatch, FakeResponse(200, {"response": text}))
    assert report["summary"] == "S"
    assert report["risk_level"] == "High"
    assert report["key_findings"] == ["a"]


def test_non_object_json_does_not_crash_and_is_extracted_as_text(monkeypatch):
    report = run(monkeypatch, FakeResponse(200, {"response": "[1, 2, 3]"}))
    assert report["summary"] == "[1, 2, 3]"
    assert report["risk_level"] == "Medium"
    assert "note" not in report  # handled without hitting the error fallback


def test_invalid_json_is_extracted_as_text(monkeypatch):
    report = run(monkeypatch, FakeResponse(200, {"response": "not json"}))
    assert report["summary"] == "not json"


def test_non_string_risk_level_defaults_to_medium(monkeypatch):
    text = json.dumps({"summary": "S", "risk_level": None})
    report = run(monkeypatch, FakeResponse(200, {"response": text}))
    assert report["risk_level"] == "Medium"


def test_http_error_and_network_error_use_fallback_report(monkeypatch):
    for kwargs in ({"response": FakeResponse(500)}, {"error": RuntimeError("down")}):
        report = run(monkeypatch, **kwargs)
        assert report["note"] == "LLM fallback report generated"
        assert report["risk_level"] == "High"  # rules triggered and users flagged
        assert "1 rules triggered" in report["summary"]


def test_health_check_reflects_status_and_swallows_errors(monkeypatch):
    monkeypatch.setattr(llm_engine.httpx, "AsyncClient", fake_client(FakeResponse(200)))
    assert asyncio.run(LLMEngine().check_ollama_health()) is True
    monkeypatch.setattr(llm_engine.httpx, "AsyncClient", fake_client(FakeResponse(503)))
    assert asyncio.run(LLMEngine().check_ollama_health()) is False
    monkeypatch.setattr(llm_engine.httpx, "AsyncClient", fake_client(error=OSError("refused")))
    assert asyncio.run(LLMEngine().check_ollama_health()) is False
