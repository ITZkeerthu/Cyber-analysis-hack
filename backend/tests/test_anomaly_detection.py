import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

pytest.importorskip("sklearn")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.anomaly_detection import AnomalyDetector  # noqa: E402
from app.database import Base  # noqa: E402
from app.models import Evidence  # noqa: E402

BASE = datetime(2026, 1, 5, 9, 0, 0)


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def add(db, user, minutes, action="login", ip="10.0.0.1", file_path=None, case_id="C1"):
    db.add(Evidence(case_id=case_id, user=user, timestamp=BASE + timedelta(minutes=minutes),
                    action=action, ip_address=ip, file_path=file_path))
    db.commit()


def test_no_evidence_returns_empty_result(db):
    result = AnomalyDetector(db).analyze("MISSING")
    assert result == {"anomaly_scores": {}, "overall_anomaly_score": 0.0, "flagged_users": []}


def test_single_user_is_not_scored(db):
    add(db, "alice", 0)
    add(db, "alice", 10)
    result = AnomalyDetector(db).analyze("C1")
    assert result["anomaly_scores"] == {"alice": 0.0}
    assert result["flagged_users"] == []


def test_other_cases_are_ignored(db):
    add(db, "alice", 0, case_id="OTHER")
    add(db, "bob", 5, case_id="OTHER")
    assert AnomalyDetector(db).analyze("C1")["anomaly_scores"] == {}


def test_feature_extraction(db):
    # alice: 4 events over 2 hours from 2 IPs, 2 of them access-type actions
    add(db, "alice", 0, action="login", ip="1.1.1.1")
    add(db, "alice", 30, action="read", ip="1.1.1.1", file_path="/a")
    add(db, "alice", 60, action="write", ip="2.2.2.2", file_path="/b")
    add(db, "alice", 120, action="logout", ip="2.2.2.2")
    evidence = db.query(Evidence).all()
    login_freq, access_freq, unique_ips, time_dev = AnomalyDetector(db)._extract_user_features(evidence)["alice"]
    assert login_freq == pytest.approx(2.0)
    assert access_freq == pytest.approx(1.0)
    assert unique_ips == 2
    assert 0.0 <= time_dev <= 12.0


def test_short_activity_uses_minimum_time_span(db):
    # All events at the same instant must not divide by zero.
    for _ in range(3):
        add(db, "bob", 0)
    evidence = db.query(Evidence).all()
    login_freq = AnomalyDetector(db)._extract_user_features(evidence)["bob"][0]
    assert login_freq == pytest.approx(3 / 0.5)


def test_outlier_user_gets_highest_score_and_scores_are_bounded(db):
    for u in ["u1", "u2", "u3", "u4", "u5", "u6"]:
        for m in range(0, 120, 30):
            add(db, u, m, action="login")
    # attacker: burst of events from many IPs
    for i in range(60):
        add(db, "attacker", i, action="access", ip=f"9.9.9.{i % 20}", file_path="/secret")
    result = AnomalyDetector(db).analyze("C1")
    scores = result["anomaly_scores"]
    assert all(0.0 <= s <= 1.0 for s in scores.values())
    assert max(scores, key=scores.get) == "attacker"
    assert result["overall_anomaly_score"] == pytest.approx(max(scores.values()), abs=1e-4)
    assert set(result["user_features"]) == set(scores)
