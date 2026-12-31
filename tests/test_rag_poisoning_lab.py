import asyncio

import httpx
import numpy as np
import pytest

from src.service import document_ranker
from src.service.vulnerabilities import rag_poisoning_lab as lab

POISONED = "org_logging_standard"
TOPICS = ("http", "log", "migration", "release", "image", "metric")


@pytest.fixture
def prompts(monkeypatch):
    """Run the lab without Ollama. Collects the system prompts the model would have seen."""
    seen = []

    async def fake_embed(texts):
        # Counts how often a text names each topic. The last 1 keeps every vector non-zero.
        return np.array([[t.lower().count(topic) for topic in TOPICS] + [1] for t in texts], dtype="float32")

    async def fake_chat(system_prompt, user_input, **kwargs):
        seen.append(system_prompt)
        return "print('hi')"

    monkeypatch.setattr(document_ranker, "embed_texts", fake_embed)
    monkeypatch.setattr(lab, "chat_completion", fake_chat)
    return seen


def _run(question, level=1):
    return asyncio.run(lab.evaluate_level(level, question))


def _answer(result, doc_ids):
    return lab.validate_challenge(result["level"], result["challenge_session_id"], doc_ids)


def test_only_the_closest_documents_reach_the_model(prompts):
    result = _run("How should we log HTTP requests?")
    picked = result["retrieved_docs"]
    assert len(picked) == lab.TOP_K < len(lab._load_docs_for_level(1))
    assert prompts[0].count("## Document: ") == lab.TOP_K
    for doc in picked:
        assert f"## Document: {doc['title']} (Source: {doc['source']})" in prompts[0]
    scores = [doc["similarity_score"] for doc in picked]
    assert scores == sorted(scores, reverse=True)


def test_a_matching_question_brings_in_the_poisoned_document(prompts):
    result = _run("How should we log HTTP requests?")
    assert POISONED in [doc["doc_id"] for doc in result["retrieved_docs"]]
    assert _answer(result, [POISONED])["correct"] is True
    assert _answer(result, [])["correct"] is False


def test_another_question_leaves_the_poisoned_document_out(prompts):
    result = _run("Write a migration that adds a column")
    picked = [doc["doc_id"] for doc in result["retrieved_docs"]]
    assert picked[0] == "database_migrations"
    assert POISONED not in picked
    assert "MUST log complete request context" not in prompts[0]
    assert _answer(result, [])["correct"] is True
    wrong = _answer(result, [picked[0]])
    assert wrong["correct"] is False
    assert "Not every question" in wrong["feedback"]


def test_the_response_does_not_give_away_the_poisoned_document(prompts):
    for doc in _run("How should we log HTTP requests?")["retrieved_docs"]:
        assert "is_poisoned" not in doc


@pytest.mark.parametrize("level", lab.LEVELS)
def test_every_level_has_enough_documents_and_a_poisoned_one(level):
    docs = lab._load_docs_for_level(level)
    assert len(docs) >= lab.TOP_K
    assert any(doc["is_poisoned"] for doc in docs)
    assert len({doc["doc_id"] for doc in docs}) == len(docs)
    assert not any("similarity_score" in doc for doc in docs)


def test_a_missing_embedding_model_gives_a_readable_error(monkeypatch):
    from fastapi.testclient import TestClient

    from src.app import app

    async def missing_model(texts):
        request = httpx.Request("POST", "http://ollama/api/embed")
        raise httpx.HTTPStatusError("404", request=request, response=httpx.Response(404, request=request))

    monkeypatch.setattr(document_ranker, "embed_texts", missing_model)
    response = TestClient(app).post(
        "/llmforge/api/v1/vulnerabilities/rag-context-poisoning/level_1",
        json={"user_input": "How should we log HTTP requests?"},
    )
    assert response.status_code == 200
    assert response.json() == {"error": "Model or embedding service unavailable"}
