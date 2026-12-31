import asyncio

import numpy as np
import pytest

from src.service import document_ranker


def _rank(monkeypatch, vectors):
    """Rank texts whose embeddings are given. The first vector belongs to the question."""
    async def fake(texts):
        assert len(texts) == len(vectors)
        return np.array(vectors, dtype="float32")

    monkeypatch.setattr(document_ranker, "embed_texts", fake)
    texts = [f"text {n}" for n in range(1, len(vectors))]
    return asyncio.run(document_ranker.rank_by_similarity("question", texts))


def test_closest_text_comes_first(monkeypatch):
    ranking = _rank(monkeypatch, [[1, 0], [0, 1], [1, 0], [1, 1]])
    assert [index for index, _ in ranking] == [1, 2, 0]
    assert [score for _, score in ranking] == pytest.approx([1.0, 0.7071, 0.0], abs=1e-4)


def test_only_the_direction_counts_not_the_length(monkeypatch):
    ranking = _rank(monkeypatch, [[2, 0], [9, 9], [0.1, 0]])
    assert [index for index, _ in ranking] == [1, 0]
    assert ranking[0][1] == pytest.approx(1.0)
