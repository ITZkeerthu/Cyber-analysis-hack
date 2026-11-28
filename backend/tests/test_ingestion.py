import json
import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database import Base  # noqa: E402
from app.models import Entity  # noqa: E402
from app.ingestion import EvidenceIngestor  # noqa: E402


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def test_parse_timestamp_variants(db):
    ing = EvidenceIngestor(db)
    assert ing.parse_timestamp("2026-01-05 12:30:00") == datetime(2026, 1, 5, 12, 30)
    assert ing.parse_timestamp(datetime(2026, 1, 1)) == datetime(2026, 1, 1)
    assert isinstance(ing.parse_timestamp(1767614400), datetime)
    # Unparseable values fall back to "now" instead of raising
    assert isinstance(ing.parse_timestamp("not a date"), datetime)


def test_normalize_log_entry_aliases(db):
    ing = EvidenceIngestor(db)
    n = ing.normalize_log_entry(
        {"ts": "2026-01-05T10:00:00", "username": "  Alice ", "source_ip": " 10.0.0.5 ",
         "hostname": "ws-1", "filepath": "/etc/passwd", "event": " LOGIN "}
    )
    assert n["user"] == "alice"
    assert n["ip_address"] == "10.0.0.5"
    assert n["device"] == "ws-1"
    assert n["file_path"] == "/etc/passwd"
    assert n["action"] == "login"
    assert n["timestamp"] == datetime(2026, 1, 5, 10, 0)


def test_normalize_log_entry_defaults(db):
    n = EvidenceIngestor(db).normalize_log_entry({})
    assert n["user"] == "unknown"
    assert n["ip_address"] == "0.0.0.0"
    assert n["device"] == "unknown"
    assert n["action"] == "unknown"


def test_ingest_json_single_object_and_entities(db):
    ing = EvidenceIngestor(db)
    payload = json.dumps({"timestamp": "2026-01-05 09:00:00", "user": "bob",
                          "ip": "192.168.1.9", "device": "srv", "file": "a.txt",
                          "action": "read"})
    records = ing.ingest_json("case-1", payload)
    assert len(records) == 1
    types = {e.entity_type for e in db.query(Entity).all()}
    assert types == {"user", "ip", "device", "file", "process"}


def test_ingest_skips_placeholder_entities(db):
    ing = EvidenceIngestor(db)
    ing.ingest_logs("case-2", [{"action": "ping"}])
    types = {e.entity_type for e in db.query(Entity).all()}
    # unknown user/device, 0.0.0.0 ip and empty file path produce no entities
    assert types == {"process"}


def test_ingest_csv_and_case_filtering(db):
    ing = EvidenceIngestor(db)
    csv_data = "timestamp,user,ip,action\n2026-01-05 08:00:00,carol,10.1.1.1,login\n" \
               "2026-01-05 08:05:00,dave,10.1.1.2,logout\n"
    ing.ingest_csv("case-a", csv_data)
    ing.ingest_logs("case-b", [{"user": "erin", "action": "login"}])
    assert len(ing.get_evidence_by_case("case-a")) == 2
    assert len(ing.get_evidence_by_case("case-b")) == 1
    assert ing.get_evidence_by_case("missing") == []


def test_parse_timestamp_epoch_milliseconds_match_seconds(db):
    ing = EvidenceIngestor(db)
    assert ing.parse_timestamp(1767614400000) == ing.parse_timestamp(1767614400)


def test_parse_timestamp_out_of_range_numbers_do_not_raise(db):
    ing = EvidenceIngestor(db)
    assert isinstance(ing.parse_timestamp(1e30), datetime)
    assert isinstance(ing.parse_timestamp(float("inf")), datetime)
