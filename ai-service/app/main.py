import logging
import time
import uuid

from dotenv import load_dotenv
from fastapi import FastAPI, Request

load_dotenv()

from app.security.hmac_middleware import HmacAuthMiddleware  # noqa: E402
from app.ingestion.router import router as ingestion_router  # noqa: E402
from app.search.router import router as search_router  # noqa: E402
from app.generation.router import router as generation_router  # noqa: E402
from app.cache.router import router as cache_router  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
logger = logging.getLogger("ai-service")

app = FastAPI(title="RAG v2 AI Service")
app.add_middleware(HmacAuthMiddleware)
app.include_router(ingestion_router)
app.include_router(search_router)
app.include_router(generation_router)
app.include_router(cache_router)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-Id") or str(uuid.uuid4())
    request.state.request_id = request_id
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000
    response.headers["X-Request-Id"] = request_id
    logger.info(
        "[%s] %s %s -> %s (%.1fms)",
        request_id,
        request.method,
        request.url.path,
        response.status_code,
        elapsed_ms,
    )
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/internal/whoami")
def whoami(request: Request):
    ctx = request.state.tenant_context
    return {
        "tenant_id": ctx.tenant_id,
        "user_id": ctx.user_id,
        "role": ctx.role,
        "grant_ids": list(ctx.grant_ids),
    }