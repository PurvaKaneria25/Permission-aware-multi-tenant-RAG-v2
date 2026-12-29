import hashlib
import hmac
import time
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.security.context import TenantContext
from app.security.hmac_middleware import HmacAuthMiddleware, MAX_SKEW_SECONDS, NONCE_TTL_SECONDS

SECRET = "test-hmac-secret-key"


class FakeRedis:
    """In-memory stub implementing atomic SET ... NX EX semantics."""

    def __init__(self):
        self.store = {}
        self.calls = []

    def set(self, key, value, nx=False, ex=None):
        self.calls.append((key, value, nx, ex))
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True


def _make_app(monkeypatch, fake_redis=None):
    monkeypatch.setenv("INTERNAL_HMAC_SECRET", SECRET)
    app = FastAPI()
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

    client = TestClient(app)
    if fake_redis is not None:
        # Force middleware stack build so we can swap self.redis cleanly.
        client.get("/health")
        middleware = app.middleware_stack
        while middleware is not None and not isinstance(middleware, HmacAuthMiddleware):
            middleware = getattr(middleware, "app", None)
        assert isinstance(middleware, HmacAuthMiddleware)
        middleware.redis = fake_redis
    return client


def _sign_headers(
    method: str,
    path: str,
    body: bytes,
    *,
    timestamp: str | None = None,
    nonce: str = "nonce-1",
    tenant_id: str = "tenant-1",
    user_id: str = "user-1",
    role: str = "ADMIN",
    grant_ids: str = "doc-1,doc-2",
    secret: str = SECRET,
) -> dict[str, str]:
    ts = timestamp if timestamp is not None else str(int(time.time()))
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "|".join([
        method.upper(),
        path,
        ts,
        nonce,
        tenant_id,
        user_id,
        role,
        ",".join(g.strip() for g in grant_ids.split(",") if g.strip()),
        body_hash,
    ])
    sig = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "x-timestamp": ts,
        "x-nonce": nonce,
        "x-signature": sig,
        "x-tenant-id": tenant_id,
        "x-user-id": user_id,
        "x-role": role,
        "x-grant-ids": grant_ids,
        "content-type": "application/json",
    }


def test_middleware_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("INTERNAL_HMAC_SECRET", raising=False)
    app = FastAPI()
    app.add_middleware(HmacAuthMiddleware)
    with pytest.raises(RuntimeError, match="INTERNAL_HMAC_SECRET must be set"):
        TestClient(app).get("/health")


def test_health_bypasses_hmac(monkeypatch):
    client = _make_app(monkeypatch, FakeRedis())
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


@pytest.mark.parametrize("missing_header", ["x-timestamp", "x-nonce", "x-signature"])
def test_missing_hmac_headers_rejected(monkeypatch, missing_header):
    client = _make_app(monkeypatch, FakeRedis())
    body = b"{}"
    headers = _sign_headers("POST", "/internal/whoami", body)
    headers.pop(missing_header)

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Missing HMAC headers"


def test_non_integer_timestamp_rejected(monkeypatch):
    client = _make_app(monkeypatch, FakeRedis())
    body = b"{}"
    headers = _sign_headers("POST", "/internal/whoami", body, timestamp="not-a-number")

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid timestamp"


@pytest.mark.parametrize("delta", [-(MAX_SKEW_SECONDS + 1), MAX_SKEW_SECONDS + 1])
def test_stale_or_future_timestamp_rejected(monkeypatch, delta):
    fixed_now = 1_700_000_000
    monkeypatch.setattr("app.security.hmac_middleware.time.time", lambda: fixed_now)
    client = _make_app(monkeypatch, FakeRedis())
    body = b"{}"
    ts = str(fixed_now + delta)
    headers = _sign_headers("POST", "/internal/whoami", body, timestamp=ts)

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Request timestamp expired"


@pytest.mark.parametrize("field", ["tenant_id", "user_id", "role"])
def test_empty_tenant_context_rejected_403(monkeypatch, field):
    client = _make_app(monkeypatch, FakeRedis())
    body = b"{}"
    kwargs = {field: "   "}
    headers = _sign_headers("POST", "/internal/whoami", body, **kwargs)

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Invalid tenant context"


def test_invalid_signature_rejected(monkeypatch):
    client = _make_app(monkeypatch, FakeRedis())
    body = b'{"q":"ok"}'
    headers = _sign_headers("POST", "/internal/whoami", body, secret="wrong-secret")

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid HMAC signature"


def test_tampered_body_rejected(monkeypatch):
    client = _make_app(monkeypatch, FakeRedis())
    signed_body = b'{"q":"safe"}'
    sent_body = b'{"q":"tampered"}'
    headers = _sign_headers("POST", "/internal/whoami", signed_body)

    resp = client.post("/internal/whoami", content=sent_body, headers=headers)
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid HMAC signature"


def test_replayed_nonce_rejected(monkeypatch):
    fake_redis = FakeRedis()
    client = _make_app(monkeypatch, fake_redis)
    body = b"{}"
    headers = _sign_headers("POST", "/internal/whoami", body, nonce="replay-123")

    first = client.post("/internal/whoami", content=body, headers=headers)
    assert first.status_code == 200

    second = client.post("/internal/whoami", content=body, headers=headers)
    assert second.status_code == 401
    assert second.json()["detail"] == "Replayed nonce"
    assert fake_redis.calls[0] == ("hmac_nonce:replay-123", "1", True, NONCE_TTL_SECONDS)


def test_valid_request_populates_tenant_context(monkeypatch):
    fake_redis = FakeRedis()
    client = _make_app(monkeypatch, fake_redis)
    body = b'{"q":"hello"}'
    headers = _sign_headers(
        "POST",
        "/internal/whoami",
        body,
        nonce="valid-1",
        grant_ids=" doc-a , , doc-b ",
    )

    resp = client.post("/internal/whoami", content=body, headers=headers)
    assert resp.status_code == 200
    assert resp.json() == {
        "tenant_id": "tenant-1",
        "user_id": "user-1",
        "role": "ADMIN",
        "grant_ids": ["doc-a", "doc-b"],
    }


def test_tenant_context_from_headers_empty_grants():
    ctx = TenantContext.from_headers({
        "x-tenant-id": " t1 ",
        "x-user-id": " u1 ",
        "x-role": " USER ",
    })
    assert ctx == TenantContext(tenant_id="t1", user_id="u1", role="USER", grant_ids=())
