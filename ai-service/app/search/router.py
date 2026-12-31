from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.ingestion.chunker import embed_text_deterministic
from app.search.es_client import ensure_index, search_chunks

router = APIRouter(prefix="/internal", tags=["search"])


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=20)


class SearchHit(BaseModel):
    chunk_id: str
    document_id: str
    chunk_index: int
    content: str
    score: float


class SearchResponse(BaseModel):
    tenant_id: str
    query: str
    hits: list[SearchHit]


@router.post("/search", response_model=SearchResponse)
def search(body: SearchRequest, request: Request):
    ctx = getattr(request.state, "tenant_context", None)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Missing verified tenant context")

    ensure_index()
    query_vector = embed_text_deterministic(body.query)
    raw_hits = search_chunks(
        tenant_id=ctx.tenant_id,
        role=ctx.role,
        grant_ids=ctx.grant_ids,
        query_text=body.query,
        query_vector=query_vector,
        top_k=body.top_k,
    )
    return SearchResponse(
        tenant_id=ctx.tenant_id,
        query=body.query,
        hits=[SearchHit(**h) for h in raw_hits],
    )