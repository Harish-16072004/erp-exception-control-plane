"""Deterministic 1536-dim semantic feature-hashing embeddings with optional remote OpenAI-compatible provider."""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Sequence

import httpx

DEFAULT_EMBEDDING_DIM = int(os.getenv("EMBEDDING_DIM", "1536"))
_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def compute_deterministic_embedding(text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
    """Compute an L2-normalized 1536-d vector using multi-scale word + char n-gram feature hashing."""
    vec = [0.0] * dim
    normalized = text.lower().strip()
    if not normalized:
        vec[0] = 1.0
        return vec

    tokens = _TOKEN_RE.findall(normalized)
    features: list[tuple[str, float]] = []

    # Word unigrams (higher weight) and bigrams
    for tok in tokens:
        features.append((f"w:{tok}", 2.0))
    for i in range(len(tokens) - 1):
        features.append((f"b:{tokens[i]}_{tokens[i + 1]}", 1.5))

    # Character 3-grams for morphological / error-code similarity (e.g. ASN, BLR-02, TOLERANCE)
    compact = " ".join(tokens)
    for i in range(max(0, len(compact) - 2)):
        features.append((f"c:{compact[i : i + 3]}", 0.5))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        vec[0] = 1.0
        return vec
    return [round(v / norm, 6) for v in vec]


def format_pgvector_literal(vec: Sequence[float]) -> str:
    """Format a float vector as a pgvector literal string '[...]'."""
    return "[" + ",".join(f"{v:.6f}" for v in vec) + "]"


async def embed_text(text: str, dim: int = DEFAULT_EMBEDDING_DIM) -> list[float]:
    """Generate an embedding via remote LLM_API_KEY when configured, else deterministic hashing."""
    api_key = os.getenv("LLM_API_KEY", "").strip()
    provider = os.getenv("EMBEDDING_PROVIDER", "local").strip().lower()
    if api_key and provider == "remote":
        base_url = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        model = os.getenv("EMBEDDING_MODEL", "text-embedding-3-small")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    f"{base_url}/embeddings",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": model, "input": text},
                )
                resp.raise_for_status()
                data = resp.json()
                emb = data["data"][0]["embedding"]
                if len(emb) == dim:
                    return [float(x) for x in emb]
        except Exception:
            pass
    return compute_deterministic_embedding(text, dim=dim)
