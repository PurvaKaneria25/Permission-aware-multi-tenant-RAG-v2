import hashlib
import math
import os
from functools import lru_cache
from typing import List

from google import genai
from google.genai import types

EMBEDDING_DIM = 1536


def chunk_text(text: str, chunk_size: int = 800, overlap: int = 120) -> List[str]:
    """Splits text into overlapping character chunks (simple & deterministic)."""
    cleaned = " ".join(text.split())
    if not cleaned:
        return []
    if chunk_size <= overlap:
        raise ValueError("chunk_size must be greater than overlap")

    chunks: List[str] = []
    start = 0
    while start < len(cleaned):
        end = min(start + chunk_size, len(cleaned))
        chunks.append(cleaned[start:end])
        if end == len(cleaned):
            break
        start = end - overlap
    return chunks


def _normalize(values: List[float]) -> List[float]:
    norm = math.sqrt(sum(v * v for v in values)) or 1.0
    return [round(v / norm, 6) for v in values]


def embed_text_deterministic(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """Deterministic unit-normalized 1536-dim placeholder for offline/CI tests."""
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    values = [((digest[i % len(digest)] / 127.5) - 1.0) for i in range(dim)]
    return _normalize(values)


@lru_cache(maxsize=1)
def _get_gemini_client() -> genai.Client:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is required when EMBEDDING_PROVIDER=gemini")
    return genai.Client(api_key=api_key)


def embed_text_gemini(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """Generates a 1536-dim normalized embedding via Gemini Embedding API."""
    model = os.getenv("GEMINI_EMBEDDING_MODEL", "gemini-embedding-001")
    client = _get_gemini_client()
    response = client.models.embed_content(
        model=model,
        contents=text,
        config=types.EmbedContentConfig(output_dimensionality=dim),
    )
    if not response.embeddings or not response.embeddings[0].values:
        raise RuntimeError("Gemini embedding response was empty")
    return _normalize(list(response.embeddings[0].values))


def embed_text(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """
    Configurable embedding provider:
      - EMBEDDING_PROVIDER=gemini        -> Gemini Embedding API (1536-dim)
      - EMBEDDING_PROVIDER=deterministic -> Local deterministic stub (default for CI/tests)
    """
    provider = os.getenv("EMBEDDING_PROVIDER", "deterministic").strip().lower()
    if provider == "gemini":
        return embed_text_gemini(text, dim=dim)
    if provider == "deterministic":
        return embed_text_deterministic(text, dim=dim)
    raise ValueError(f"Unsupported EMBEDDING_PROVIDER: {provider}")