from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    user_id: str
    role: str
    grant_ids: Tuple[str, ...] = ()

    @classmethod
    def from_headers(cls, headers) -> "TenantContext":
        tenant_id = (headers.get("x-tenant-id") or "").strip()
        user_id = (headers.get("x-user-id") or "").strip()
        role = (headers.get("x-role") or "").strip()
        raw_grants = (headers.get("x-grant-ids") or "").strip()

        if not tenant_id or not user_id or not role:
            raise ValueError("Missing required tenant context headers")

        grant_ids = tuple(g.strip() for g in raw_grants.split(",") if g.strip())
        return cls(tenant_id=tenant_id, user_id=user_id, role=role, grant_ids=grant_ids)