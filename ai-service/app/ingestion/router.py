from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.ingestion.chunker import chunk_text, embed_text_deterministic

router = APIRouter(prefix="/internal", tags=["ingestion"])


class IngestRequest(BaseModel):
    document_id: str
    content: str = Field(min_length=1)
    chunk_size: int = Field(default=800, ge=100, le=4000)
    overlap: int = Field(default=120, ge=0, le=500)


class ChunkPayload(BaseModel):
    chunk_index: int
    content: str
    embedding: list[float]


class IngestResponse(BaseModel):
    document_id: str
    tenant_id: str
    chunks: list[ChunkPayload]


@router.post("/ingest", response_model=IngestResponse)
def ingest(body: IngestRequest, request: Request):
    ctx = getattr(request.state, "tenant_context", None)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Missing verified tenant context")
    if ctx.role not in ("ADMIN", "EDITOR"):
        raise HTTPException(status_code=403, detail="Only ADMIN or EDITOR can ingest documents")

    raw_chunks = chunk_text(body.content, chunk_size=body.chunk_size, overlap=body.overlap)
    if not raw_chunks:
        raise HTTPException(status_code=400, detail="Document content is empty after normalization")

    chunks = [
        ChunkPayload(
            chunk_index=idx,
            content=chunk,
            embedding=embed_text_deterministic(chunk),
        )
        for idx, chunk in enumerate(raw_chunks)
    ]
    return IngestResponse(
        document_id=body.document_id,
        tenant_id=ctx.tenant_id,
        chunks=chunks,
    )