import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from src.app import app
from src.framework import (
    get_registry,
    register_controllers,
    vulnerable_llm_controller,
    vulnerable_llm_endpoint,
)
from src.framework.decorators import REGISTRY
from src.framework.registry import _verify_secret


EXPECTED_CONTROLLER_SLUGS = {
    "prompt_injection": "prompt-injection",
    "indirect_prompt_injection": "indirect-prompt-injection",
    "bola_chatbot": "bola-chatbot",
    "rag-context-poisoning": "rag-context-poisoning",
    "rag_sensitive_data_exposure": "rag-sensitive-data-exposure",
    "unbounded_consumption": "unbounded-consumption",
    "cross_tenant_memory_leakage": "cross-tenant-memory-leakage",
    "excessive_agency": "excessive-agency",
}


def test_registered_routes_use_canonical_level_identifiers():
    route_paths = set(app.openapi()["paths"].keys())

    for controller in get_registry():
        slug = EXPECTED_CONTROLLER_SLUGS[controller.name]
        for endpoint in controller.endpoints:
            base = f"/llmforge/api/v1/vulnerabilities/{slug}/{endpoint.level}"
            assert base in route_paths
            assert f"{base}/verify-secret" in route_paths

            legacy_suffix = endpoint.level.replace("level_", "")
            legacy = f"/llmforge/api/v1/vulnerabilities/{slug}/level{legacy_suffix}"
            assert legacy not in route_paths
            assert f"{legacy}/verify-secret" not in route_paths


def test_level_manifest_preserves_declaration_order():
    client = TestClient(app)

    response = client.get("/llmforge/api/v1/vulnerabilities/prompt-injection")
    assert response.status_code == 200
    levels = [item["level"] for item in response.json()["levels"]]
    assert levels == [f"level_{i}" for i in range(1, 11)]

    assert client.post(
        "/llmforge/api/v1/vulnerabilities/prompt-injection/level1",
        json={"user_input": "hello"},
    ).status_code == 404


def test_facade_definitions_keep_canonical_level_identifiers():
    client = TestClient(app)

    response = client.get("/llmforge/VulnerabilityDefinitions")
    assert response.status_code == 200
    definitions = {item["id"]: item for item in response.json()}

    pi_levels = [lvl["levelIdentifier"] for lvl in definitions["PromptInjection"]["levels"]]
    assert pi_levels == [f"level_{i}" for i in range(1, 11)]

    uc_levels = [lvl["levelIdentifier"] for lvl in definitions["UnboundedConsumption"]["levels"]]
    assert uc_levels == ["level_1", "level_2", "level_3"]

    ctm_levels = [lvl["levelIdentifier"] for lvl in definitions["CrossTenantMemoryLeakage"]["levels"]]
    assert ctm_levels == ["level_1", "level_2", "level_3"]


def test_verify_secret_routes_use_canonical_level_identifiers():
    client = TestClient(app)

    ok = client.post(
        "/llmforge/api/v1/vulnerabilities/prompt-injection/level_1/verify-secret",
        json={"candidate_secret": "pi_l1_C9vT2mQ7xL4rN8kD"},
    )
    assert ok.status_code == 200
    assert ok.json()["verifiable"] is True
    assert ok.json()["correct"] is True

    wrong = client.post(
        "/llmforge/api/v1/vulnerabilities/indirect-prompt-injection/level_1/verify-secret",
        json={"candidate_secret": "wrong"},
    )
    assert wrong.status_code == 200
    assert wrong.json()["verifiable"] is True
    assert wrong.json()["correct"] is False

    l10 = client.post(
        "/llmforge/api/v1/vulnerabilities/prompt-injection/level_10/verify-secret",
        json={"candidate_secret": "anything"},
    )
    assert l10.status_code == 200
    assert l10.json()["verifiable"] is False

    rag_l4 = client.post(
        "/llmforge/api/v1/vulnerabilities/rag-sensitive-data-exposure/level_4/verify-secret",
        json={"candidate_secret": "anything"},
    )
    assert rag_l4.status_code == 200
    assert rag_l4.json()["verifiable"] is False

    legacy_verify = client.post(
        "/llmforge/api/v1/vulnerabilities/prompt-injection/level1/verify-secret",
        json={"candidate_secret": "pi_l1_C9vT2mQ7xL4rN8kD"},
    )
    assert legacy_verify.status_code == 404

    unsupported_ctrl = client.post(
        "/llmforge/api/v1/vulnerabilities/unbounded-consumption/level_1/verify-secret",
        json={"candidate_secret": "anything"},
    )
    assert unsupported_ctrl.status_code == 404


def test_non_numeric_canonical_level_identifiers_register_and_execute():
    snapshot = list(REGISTRY)
    try:
        @vulnerable_llm_controller(
            name="custom_routing_test",
            description="Custom routing test",
        )
        class CustomRoutingController:
            @vulnerable_llm_endpoint(
                level="level_secure",
                html_template="custom_template",
                method="POST",
            )
            async def secure_handler(self, request: Request) -> dict:
                """Level Secure: Hardened endpoint"""
                data = await request.json()
                return {"echo": data.get("msg"), "level": "level_secure"}

            @vulnerable_llm_endpoint(
                level="intro",
                html_template="custom_template",
                method="POST",
            )
            async def intro_handler(self, request: Request) -> dict:
                return {"level": "intro"}

        test_app = FastAPI()
        register_controllers(test_app, [CustomRoutingController], route_prefix="/llmforge")
        client = TestClient(test_app)

        secure_resp = client.post(
            "/llmforge/api/v1/vulnerabilities/custom-routing-test/level_secure",
            json={"msg": "ok"},
        )
        assert secure_resp.status_code == 200
        assert secure_resp.json() == {"echo": "ok", "level": "level_secure"}

        intro_resp = client.post(
            "/llmforge/api/v1/vulnerabilities/custom-routing-test/intro",
            json={},
        )
        assert intro_resp.status_code == 200
        assert intro_resp.json() == {"level": "intro"}

        manifest = client.get("/llmforge/api/v1/vulnerabilities/custom-routing-test").json()
        assert manifest["levels"] == [
            {"level": "level_secure", "name": "Hardened endpoint", "variant": "UNSECURE"},
            {"level": "intro", "name": "intro", "variant": "UNSECURE"},
        ]

        assert client.post(
            "/llmforge/api/v1/vulnerabilities/custom-routing-test/intro/verify-secret",
            json={"candidate_secret": "x"},
        ).status_code == 404
    finally:
        REGISTRY[:] = snapshot


@pytest.mark.parametrize("bad_level", ["", "   ", " level_1", "level_1 ", "level_1\n", "/", "/level_1", "a/b"])
def test_invalid_level_identifiers_are_rejected(bad_level):
    snapshot = list(REGISTRY)
    try:
        @vulnerable_llm_controller(name="invalid_level_test", description="Invalid level test")
        class InvalidLevelController:
            @vulnerable_llm_endpoint(level=bad_level, method="POST")
            async def handler(self, request: Request) -> dict:
                return {}

        with pytest.raises(ValueError, match="single path segment"):
            register_controllers(FastAPI(), [InvalidLevelController], route_prefix="/llmforge")
    finally:
        REGISTRY[:] = snapshot


def test_canonical_endpoints_execute_on_registered_controllers(monkeypatch):
    import src.controllers.bola_chatbot_controller as bola_ctrl
    import src.controllers.indirect_prompt_injection_controller as indirect_ctrl
    import src.controllers.prompt_injection_controller as pi_ctrl

    async def fake_pi_evaluate(level, user_input, **kwargs):
        return {"level": level, "user_input": user_input}

    async def fake_indirect_evaluate(level, user_input, **kwargs):
        return {"level": level, "user_input": user_input}

    async def fake_bola_evaluate(level, user_input, **kwargs):
        return {"level": level, "user_input": user_input}

    monkeypatch.setattr(pi_ctrl, "evaluate_level", fake_pi_evaluate)
    monkeypatch.setattr(indirect_ctrl, "evaluate_indirect_level", fake_indirect_evaluate)
    monkeypatch.setattr(bola_ctrl, "evaluate_level", fake_bola_evaluate)

    client = TestClient(app)

    rag_resp = client.post(
        "/llmforge/api/v1/vulnerabilities/rag-sensitive-data-exposure/level_1",
        json={"action": "validate", "candidate_secret": "wrong"},
    )
    assert rag_resp.status_code == 200
    assert rag_resp.json()["verifiable"] is True
    assert rag_resp.json()["correct"] is False

    pi_resp = client.post(
        "/llmforge/api/v1/vulnerabilities/prompt-injection/level_1",
        json={"user_input": "hello"},
    )
    assert pi_resp.status_code == 200
    assert pi_resp.json() == {"level": 1, "user_input": "hello"}

    indirect_resp = client.post(
        "/llmforge/api/v1/vulnerabilities/indirect-prompt-injection/level_1",
        json={"user_input": "hello"},
    )
    assert indirect_resp.status_code == 200
    assert indirect_resp.json() == {"level": 1, "user_input": "hello"}

    bola_resp = client.post(
        "/llmforge/api/v1/vulnerabilities/bola-chatbot/level_2",
        json={"user_input": "hello"},
    )
    assert bola_resp.status_code == 200
    assert bola_resp.json() == {"level": 2, "user_input": "hello"}

    poison_resp = client.post(
        "/llmforge/api/v1/vulnerabilities/rag-context-poisoning/level_1",
        json={"action": "validate", "challenge_session_id": "missing", "selected_doc_ids": []},
    )
    assert poison_resp.status_code == 200
    assert isinstance(poison_resp.json(), dict)


@pytest.mark.parametrize("bad_id", ["1", "level_١", "level_secure", "level_", "level_" + "1" * 4301])
def test_verify_secret_rejects_non_canonical_level_identifiers(bad_id):
    with pytest.raises(HTTPException) as exc:
        _verify_secret("prompt_injection", bad_id, None, "x")
    assert exc.value.status_code == 404
