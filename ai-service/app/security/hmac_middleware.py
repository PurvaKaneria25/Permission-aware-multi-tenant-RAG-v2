import hashlib
import hmac
import os
import time
import redis
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.security.context import TenantContext

MAX_SKEW_SECONDS = 30
NONCE_TTL_SECONDS = 60


class HmacAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        secret = os.environ.get("INTERNAL_HMAC_SECRET", "")
        if not secret:
            raise RuntimeError("INTERNAL_HMAC_SECRET must be set")
        self.secret = secret.encode("utf-8")
        self.redis = redis.Redis(
            host="127.0.0.1",
            port=6379,
            password=os.environ.get("REDIS_PASSWORD"),
            decode_responses=True,
        )

    async def dispatch(self, request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)

        headers = request.headers
        timestamp = headers.get("x-timestamp", "")
        nonce = headers.get("x-nonce", "")
        signature = headers.get("x-signature", "")

        if not timestamp or not nonce or not signature:
            return JSONResponse(status_code=401, content={"detail": "Missing HMAC headers"})

        try:
            ts = int(timestamp)
        except ValueError:
            return JSONResponse(status_code=401, content={"detail": "Invalid timestamp"})

        if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
            return JSONResponse(status_code=401, content={"detail": "Request timestamp expired"})

        try:
            ctx = TenantContext.from_headers(headers)
        except ValueError:
            return JSONResponse(status_code=403, content={"detail": "Invalid tenant context"})

        body = await request.body()
        body_hash = hashlib.sha256(body).hexdigest()
        canonical = "|".join([
            request.method.upper(),
            request.url.path,
            timestamp,
            nonce,
            ctx.tenant_id,
            ctx.user_id,
            ctx.role,
            ",".join(ctx.grant_ids),
            body_hash,
        ])
        expected = hmac.new(self.secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(expected, signature):
            return JSONResponse(status_code=401, content={"detail": "Invalid HMAC signature"})

        # Atomic replay protection
        accepted = self.redis.set(f"hmac_nonce:{nonce}", "1", nx=True, ex=NONCE_TTL_SECONDS)
        if not accepted:
            return JSONResponse(status_code=401, content={"detail": "Replayed nonce"})

        request.state.tenant_context = ctx
        return await call_next(request)