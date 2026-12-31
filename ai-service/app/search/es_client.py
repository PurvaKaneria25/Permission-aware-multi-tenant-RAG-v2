import os
import httpx

ES_URL = os.getenv("ELASTICSEARCH_URL", "http://127.0.0.1:9200").rstrip("/")
ES_INDEX = os.getenv("ELASTICSEARCH_INDEX", "rag_v2_chunks")

INDEX_MAPPING = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
    },
    "mappings": {
        "properties": {
            "chunk_id": {"type": "keyword"},
            "tenant_id": {"type": "keyword"},
            "document_id": {"type": "keyword"},
            "chunk_index": {"type": "integer"},
            "content": {"type": "text"},
            "dept": {"type": "keyword"},
            "classification": {"type": "integer"},
            "allowed_roles": {"type": "keyword"},
            "granted_user_ids": {"type": "keyword"},
            "is_revoked": {"type": "boolean"},
            "embedding": {
                "type": "dense_vector",
                "dims": 1536,
                "index": True,
                "similarity": "cosine",
            },
        }
    },
}


def ensure_index() -> None:
    """Create the chunk search index if it does not already exist."""
    with httpx.Client(timeout=10.0) as client:
        exists = client.head(f"{ES_URL}/{ES_INDEX}")
        if exists.status_code == 200:
            return
        resp = client.put(f"{ES_URL}/{ES_INDEX}", json=INDEX_MAPPING)
        resp.raise_for_status()


def search_chunks(
    *,
    tenant_id: str,
    role: str,
    grant_ids: tuple[str, ...],
    query_text: str,
    query_vector: list[float],
    top_k: int = 5,
) -> list[dict]:
    """
    Hybrid BM25 + cosine kNN search with mandatory ACL pre-filtering.
    Never returns revoked chunks or chunks outside the caller's tenant.
    """
    access_should: list[dict] = [{"term": {"allowed_roles": role}}]
    if grant_ids:
        access_should.append({"terms": {"document_id": list(grant_ids)}})

    acl_filter = [
        {"term": {"tenant_id": tenant_id}},
        {"term": {"is_revoked": False}},
        {
            "bool": {
                "should": access_should,
                "minimum_should_match": 1,
            }
        },
    ]

    body = {
        "size": top_k,
        "_source": ["chunk_id", "document_id", "chunk_index", "content", "dept", "classification"],
        "query": {
            "bool": {
                "filter": acl_filter,
                "must": [
                    {
                        "match": {
                            "content": {
                                "query": query_text,
                                "boost": 0.4,
                            }
                        }
                    }
                ],
            }
        },
        "knn": {
            "field": "embedding",
            "query_vector": query_vector,
            "k": max(top_k * 2, 10),
            "num_candidates": max(top_k * 10, 50),
            "boost": 0.6,
            "filter": acl_filter,
        },
    }

    with httpx.Client(timeout=10.0) as client:
        resp = client.post(f"{ES_URL}/{ES_INDEX}/_search", json=body)
        resp.raise_for_status()
        data = resp.json()

    hits: list[dict] = []
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        hits.append(
            {
                "chunk_id": src.get("chunk_id") or hit.get("_id"),
                "document_id": src.get("document_id"),
                "chunk_index": src.get("chunk_index", 0),
                "content": src.get("content", ""),
                "score": float(hit.get("_score") or 0.0),
            }
        )
    return hits