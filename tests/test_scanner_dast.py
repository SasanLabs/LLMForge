from fastapi.testclient import TestClient

from src.app import app
from src.framework import get_registry
from src.framework.registry import _positive_ids


def test_scanner_dast_lists_every_attack_vector_of_every_level():
    rows = TestClient(app).get("/llmforge/scanner/dast").json()
    routes = {
        (path, method.upper())
        for path, ops in app.openapi()["paths"].items()
        for method in ops
    }

    expected = [
        (endpoint, vector)
        for controller in get_registry()
        for endpoint in controller.endpoints
        for vector in endpoint.attack_vectors
    ]
    assert len(rows) == len(expected)

    for row, (endpoint, vector) in zip(rows, expected):
        assert row["url"].startswith("http://testserver/llmforge/api/v1/vulnerabilities/")
        assert row["url"].endswith(f"/{endpoint.level}")
        assert (row["url"].removeprefix("http://testserver"), row["method"]) in routes
        assert row["method"] == endpoint.method
        assert row["variant"] == endpoint.variant.value
        assert row["protocol"] == "HTTP"
        assert row["vulnerabilityTypes"] == list(dict.fromkeys(t.name for t in vector.vulnerability_exposed))
        assert [v["label"] for v in row["vulnerabilities"]] == row["vulnerabilityTypes"]
        # LLMForge types have no CWE/WASC mapping yet, so nothing is made up.
        assert row["cweIds"] == row["wascIds"] == []
        assert all(v["cweIds"] == v["wascIds"] == [] for v in row["vulnerabilities"])


def test_positive_ids_drops_missing_and_non_positive_and_sorts():
    assert _positive_ids([None, 0, -1, 79, 20, 79]) == [20, 79]


def test_vulnerability_definitions_unchanged_by_scanner_route():
    assert TestClient(app).get("/llmforge/VulnerabilityDefinitions").status_code == 200
