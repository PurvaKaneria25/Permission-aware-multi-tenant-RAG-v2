from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.cache.semantic_cache import (
    invalidate_by_document,
    invalidate_by_tenant,
    lookup_cache,
    store_cache,
)

router = APIRouter(prefix="/internal/cache", tags=["cache"])


class CacheLookupRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


class CacheLookupResponse(BaseModel):
    hit: bool
    answer: str | None = None
    cited_doc_ids: list[str] = Field(default_factory=list)
    hits: list[dict] = Field(default_factory=list)
    match_type: str | None = None
    distance: float | None = None


class CacheStoreRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    answer: str
    cited_doc_ids: list[str] = Field(default_factory=list)
    hits: list[dict] = Field(default_factory=list)


class CacheInvalidateRequest(BaseModel):
    document_id: str | None = None
    scope: str = Field(default="document")  # "document" or "tenant"


@router.post("/lookup", response_model=CacheLookupResponse)
def cache_lookup(body: CacheLookupRequest, request: Request):
    ctx = getattr(request.state, "tenant_context", None)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Missing verified tenant context")

    found = lookup_cache(
        tenant_id=ctx.tenant_id,
        role=ctx.role,
        grant_ids=ctx.grant_ids,
        question=body.question,
    )
    if found is None:
        return CacheLookupResponse(hit=False)

    return CacheLookupResponse(
        hit=True,
        answer=found["answer"],
        cited_doc_ids=found["cited_doc_ids"],
        hits=found["hits"],
        match_type=found["match_type"],
        distance=found["distance"],
    )


@router.post("/store")
def cache_store(body: CacheStoreRequest, request: Request):
    ctx = getattr(request.state, "tenant_context", None)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Missing verified tenant context")

    key = store_cache(
        tenant_id=ctx.tenant_id,
        role=ctx.role,
        grant_ids=ctx.grant_ids,
        question=body.question,
        answer=body.answer,
        cited_doc_ids=body.cited_doc_ids,
        hits=body.hits,
    )
    return {"stored": True, "key": key}


@router.post("/invalidate")
def cache_invalidate(body: CacheInvalidateRequest, request: Request):
    ctx = getattr(request.state, "tenant_context", None)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Missing verified tenant context")

    if body.scope == "tenant":
        deleted = invalidate_by_tenant(ctx.tenant_id)
    elif body.document_id:
        deleted = invalidate_by_document(body.document_id)
    else:
        raise HTTPException(status_code=400, detail="document_id required when scope=document")

    return {"invalidated": deleted}