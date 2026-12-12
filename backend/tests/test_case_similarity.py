import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.case_similarity import CaseSimilarityEngine  # noqa: E402
from app.config import SIMILARITY_THRESHOLD  # noqa: E402
from app.database import Base  # noqa: E402
from app.models import Case, CaseGraph  # noqa: E402


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


GRAPH_A = {
    "nodes": [
        {"id": "u1", "type": "user", "risk_score": 0.9},
        {"id": "f1", "type": "file", "risk_score": 0.2},
        {"id": "i1", "type": "ip", "risk_score": 0.6},
    ],
    "edges": [
        {"source": "u1", "target": "f1", "relation": "ACCESSED"},
        {"source": "u1", "target": "i1", "relation": "FROM"},
    ],
}


def test_features_for_empty_graph_are_all_zero(db):
    vec = CaseSimilarityEngine(db)._extract_graph_features({})
    assert len(vec) == 16
    assert all(v == 0 for v in vec)


def test_features_count_nodes_types_and_relations(db):
    vec = CaseSimilarityEngine(db)._extract_graph_features(GRAPH_A)
    assert vec[0] == pytest.approx(3 / 100)  # node count
    assert vec[1] == pytest.approx(2 / 200)  # edge count
    assert vec[2] == pytest.approx(1 / 20)  # one user
    assert vec[3] == pytest.approx(1 / 20)  # one file
    assert vec[5] == pytest.approx(1 / 20)  # one ip
    assert vec[8] == pytest.approx(1 / 50)  # one ACCESSED edge
    assert vec[11] == pytest.approx(1 / 50)  # one FROM edge
    assert vec[12] == pytest.approx((2 / 3) / 10)  # average degree
    assert vec[14] == pytest.approx(0.9)  # max risk
    assert vec[15] == pytest.approx(2 / 100)  # two nodes with risk > 0.5


def test_normalize_caps_values_at_one(db):
    out = CaseSimilarityEngine(db)._normalize_features([1000, 1000, 500])
    assert out == [1.0, 1.0, 1.0]


def test_pattern_score_full_partial_and_empty(db):
    engine = CaseSimilarityEngine(db)
    full = {"node_types": ["user", "file"], "edge_types": ["ACCESSED"]}
    assert engine._pattern_match_score(GRAPH_A, full) == 1.0
    half = {"node_types": ["user", "device"], "edge_types": ["ACCESSED"]}
    assert engine._pattern_match_score(GRAPH_A, half) == pytest.approx(0.75)
    assert engine._pattern_match_score(GRAPH_A, {}) == 0.0


def test_store_case_graph_inserts_then_updates(db):
    db.add(Case(case_id="C1", title="One"))
    db.commit()
    engine = CaseSimilarityEngine(db)
    engine.store_case_graph("C1", GRAPH_A)
    engine.store_case_graph("C1", {"nodes": [], "edges": []})
    rows = db.query(CaseGraph).filter(CaseGraph.case_id == "C1").all()
    assert len(rows) == 1
    assert rows[0].graph_data == {"nodes": [], "edges": []}


def test_compute_similarity_with_no_history(db):
    result = CaseSimilarityEngine(db).compute_similarity("C1", GRAPH_A)
    assert result == {"matched_case_id": None, "similarity_score": 0.0, "similar_cases": []}


def test_compute_similarity_finds_match_and_excludes_self(db):
    db.add_all([Case(case_id="C1", title="Self"), Case(case_id="C2", title="Twin", risk_level="High")])
    db.commit()
    engine = CaseSimilarityEngine(db)
    engine.store_case_graph("C1", GRAPH_A)
    engine.store_case_graph("C2", GRAPH_A)
    result = engine.compute_similarity("C1", GRAPH_A)
    assert result["matched_case_id"] == "C2"
    assert result["similarity_score"] >= SIMILARITY_THRESHOLD
    assert [c["case_id"] for c in result["similar_cases"]] == ["C2"]
    assert result["similar_cases"][0]["title"] == "Twin"


def test_find_pattern_matches_filters_by_score(db):
    db.add_all([Case(case_id="C1"), Case(case_id="C2")])
    db.commit()
    engine = CaseSimilarityEngine(db)
    engine.store_case_graph("C1", GRAPH_A)
    engine.store_case_graph("C2", {"nodes": [{"type": "device"}], "edges": []})
    matches = engine.find_pattern_matches("X", {"node_types": ["user"], "edge_types": ["ACCESSED"]})
    assert [m["case_id"] for m in matches] == ["C1"]
