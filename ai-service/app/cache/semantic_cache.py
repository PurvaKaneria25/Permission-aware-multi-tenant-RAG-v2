import hashlib
import json
import os
import struct
import time
import uuid
from typing import Optional

import redis

from app.ingestion.chunker import EMBEDDING_DIM, embed_text

INDEX_NAME = "idx:rag_semantic_cache"
KEY_PREFIX = "cache:entry:"
EXACT_PREFIX = "cache:exact:"
DOC_SET_PREFIX = "cache:doc:"
TENANT_SET_PREFIX = "cache:tenant:"

DEFAULT_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "3600"))
DEFAULT_DISTANCE_THRESHOLD = float(os.getenv("CACHE_DISTANCE_THRESHOLD", "0.15"))  # cosine dist <= 0.15 => sim >= 0.85


def _get_redis() -> redis.Redis:
    return redis.Redis(
        host=os.getenv("REDIS_HOST", "127.0.0.1"),
        port=int(os.getenv("REDIS_PORT", "6379")),
        password=os.getenv("REDIS_PASSWORD"),
        decode_responses=False,
    )


def compute_scope_hash(tenant_id: str, role: str, grant_ids: list[str] | tuple[str, ...]) -> str:
    normalized = ",".join(sorted(g.strip() for g in grant_ids if g and g.strip()))
    raw = f"{tenant_id}|{role}|{normalized}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _normalize_question(question: str) -> str:
    return " ".join(question.lower().strip().split())


def _exact_key(scope_hash: str, question: str) -> str:
    q_hash = hashlib.sha256(_normalize_question(question).encode("utf-8")).hexdigest()[:24]
    return f"{EXACT_PREFIX}{scope_hash}:{q_hash}"


def _escape_tag(value: str) -> str:
    # Escape special RediSearch TAG characters (UUID hyphens, etc.)
    return value.replace("-", r"\-").replace(":", r"\:").replace(".", r"\.")


def _vec_to_bytes(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def ensure_cache_index(r: Optional[redis.Redis] = None) -> None:
    client = r or _get_redis()
    try:
        client.execute_command("FT.INFO", INDEX_NAME)
        return
    except redis.ResponseError:
        pass

    client.execute_command(
        "FT.CREATE", INDEX_NAME,
        "ON", "HASH",
        "PREFIX", "1", KEY_PREFIX,
        "SCHEMA",
        "tenant_id", "TAG",
        "role", "TAG",
        "scope_hash", "TAG",
        "question", "TEXT",
        "answer", "TEXT",
        "cited_doc_ids", "TEXT",
        "hits_json", "TEXT",
        "embedding", "VECTOR", "FLAT", "6",
        "TYPE", "FLOAT32",
        "DIM", str(EMBEDDING_DIM),
        "DISTANCE_METRIC", "COSINE",
    )


def lookup_cache(
    tenant_id: str,
    role: str,
    grant_ids: list[str] | tuple[str, ...],
    question: str,
    distance_threshold: float = DEFAULT_DISTANCE_THRESHOLD,
) -> Optional[dict]:
    r = _get_redis()
    ensure_cache_index(r)
    scope_hash = compute_scope_hash(tenant_id, role, grant_ids)

    # Fast path: exact normalized question match (avoids calling Gemini embedding API)
    ek = _exact_key(scope_hash, question)
    exact_entry_key = r.get(ek)
    if exact_entry_key:
        data = r.hgetall(exact_entry_key)
        if data:
            return _decode_entry(data, match_type="exact", distance=0.0)
        r.delete(ek)

    # Semantic path: cosine KNN filtered strictly by tenant_id, role, and scope_hash
    query_vec = _vec_to_bytes(embed_text(question))
    pre_filter = (
        f"(@tenant_id:{{{_escape_tag(tenant_id)}}} "
        f"@role:{{{_escape_tag(role)}}} "
        f"@scope_hash:{{{_escape_tag(scope_hash)}}})"
    )
    res = r.execute_command(
        "FT.SEARCH", INDEX_NAME,
        f"{pre_filter}=>[KNN 1 @embedding $vec AS vector_distance]",
        "PARAMS", "2", "vec", query_vec,
        "SORTBY", "vector_distance", "ASC",
        "RETURN", "5", "answer", "cited_doc_ids", "hits_json", "question", "vector_distance",
        "DIALECT", "2",
    )

    # FT.SEARCH returns [total_count, key1, [field, val, ...], ...]
    if not res or res[0] == 0:
        return None

    fields_list = res[2]
    data = {fields_list[i]: fields_list[i + 1] for i in range(0, len(fields_list), 2)}
    distance = float(data.get(b"vector_distance", b"1.0").decode("utf-8"))
    if distance > distance_threshold:
        return None

    return _decode_entry(data, match_type="semantic", distance=distance)


def store_cache(
    tenant_id: str,
    role: str,
    grant_ids: list[str] | tuple[str, ...],
    question: str,
    answer: str,
    cited_doc_ids: list[str],
    hits: list[dict],
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> str:
    r = _get_redis()
    ensure_cache_index(r)

    scope_hash = compute_scope_hash(tenant_id, role, grant_ids)
    entry_id = str(uuid.uuid4())
    entry_key = f"{KEY_PREFIX}{entry_id}"
    ek = _exact_key(scope_hash, question)
    vec_bytes = _vec_to_bytes(embed_text(question))

    pipe = r.pipeline()
    pipe.hset(entry_key, mapping={
        "tenant_id": tenant_id,
        "role": role,
        "scope_hash": scope_hash,
        "question": question,
        "answer": answer,
        "cited_doc_ids": json.dumps(cited_doc_ids),
        "hits_json": json.dumps(hits),
        "created_at": str(int(time.time())),
        "embedding": vec_bytes,
    })
    pipe.expire(entry_key, ttl_seconds)

    pipe.set(ek, entry_key, ex=ttl_seconds)

    # Reverse index for instant revocation invalidation
    tenant_set = f"{TENANT_SET_PREFIX}{tenant_id}"
    pipe.sadd(tenant_set, entry_key)
    pipe.expire(tenant_set, ttl_seconds)

    # Also track every document whose chunk contributed to the answer
    all_doc_ids = set(cited_doc_ids) | {
        h.get("document_id") or h.get("documentId") for h in hits if h.get("document_id") or h.get("documentId")
    }
    for doc_id in all_doc_ids:
        doc_set = f"{DOC_SET_PREFIX}{doc_id}"
        pipe.sadd(doc_set, entry_key)
        pipe.expire(doc_set, ttl_seconds)

    pipe.execute()
    return entry_key


def invalidate_by_document(doc_id: str) -> int:
    r = _get_redis()
    doc_set = f"{DOC_SET_PREFIX}{doc_id}"
    keys = r.smembers(doc_set)
    deleted = 0
    if keys:
        pipe = r.pipeline()
        for k in keys:
            pipe.delete(k)
        pipe.delete(doc_set)
        results = pipe.execute()
        deleted = sum(1 for x in results[:-1] if x)
    return deleted


def invalidate_by_tenant(tenant_id: str) -> int:
    r = _get_redis()
    tenant_set = f"{TENANT_SET_PREFIX}{tenant_id}"
    keys = r.smembers(tenant_set)
    deleted = 0
    if keys:
        pipe = r.pipeline()
        for k in keys:
            pipe.delete(k)
        pipe.delete(tenant_set)
        results = pipe.execute()
        deleted = sum(1 for x in results[:-1] if x)
    return deleted


def _decode_entry(data: dict, match_type: str, distance: float) -> dict:
    return {
        "answer": data.get(b"answer", b"").decode("utf-8"),
        "cited_doc_ids": json.loads(data.get(b"cited_doc_ids", b"[]").decode("utf-8")),
        "hits": json.loads(data.get(b"hits_json", b"[]").decode("utf-8")),
        "match_type": match_type,
        "distance": round(distance, 6),
    }