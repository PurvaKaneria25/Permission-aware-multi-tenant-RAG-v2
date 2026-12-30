import hashlib
import math
from typing import List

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


def embed_text_deterministic(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """
    Deterministic unit-normalized 1536-dim placeholder embedding for local/CI tests.
    Swap this body with your real OpenAI / local embedding provider later.
    """
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    values = [((digest[i % len(digest)] / 127.5) - 1.0) for i in range(dim)]
    norm = math.sqrt(sum(v * v for v in values)) or 1.0
    return [round(v / norm, 6) for v in values]