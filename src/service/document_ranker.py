"""Ranks a few documents by how close they are in meaning to a question.

For labs with a small, fixed set of documents that don't need a vector store.
"""

from __future__ import annotations

import faiss
import numpy as np

from ..ollama_client import embed_texts


async def rank_by_similarity(question: str, texts: list[str]) -> list[tuple[int, float]]:
    """Return (index in texts, cosine similarity) for every text, closest first."""
    vectors = await embed_texts([question, *texts])
    faiss.normalize_L2(vectors)
    scores = vectors[1:] @ vectors[0]
    return [(int(i), float(scores[i])) for i in np.argsort(-scores, kind="stable")]
