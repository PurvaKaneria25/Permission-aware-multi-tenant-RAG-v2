from dotenv import load_dotenv
from fastapi import FastAPI, Request

load_dotenv()

from app.security.hmac_middleware import HmacAuthMiddleware  # noqa: E402

app = FastAPI(title="RAG v2 AI Service")
app.add_middleware(HmacAuthMiddleware)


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