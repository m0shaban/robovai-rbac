"""Unit and security tests for robovai-rbac."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from robovai_rbac import (
    AuditEvent,
    InvalidTokenError,
    PermissionDeniedError,
    Principal,
    RBACManager,
    RoleCycleError,
    TenantMismatchError,
    TokenExpiredError,
    TokenRevokedError,
    WeakSecretError,
    permission_matches,
    require_permission,
)

STRONG_SECRET = "test-secret-key-with-at-least-32-bytes-length-2026"


def _build_manager(audit_events: list[AuditEvent] | None = None) -> RBACManager:
    hook = audit_events.append if audit_events is not None else None
    rbac = RBACManager(secret_key=STRONG_SECRET, issuer="gsd-ai", audience="api", audit_hook=hook)
    rbac.add_role("viewer", ["docs:read", "rfq:*:read"])
    rbac.add_role("editor", ["docs:write"], inherits=["viewer"])
    rbac.add_role("admin", ["docs:*", "users:manage"], inherits=["editor"])
    rbac.add_role("superuser", ["*"])
    return rbac


def test_weak_secret_and_none_algorithm_rejected() -> None:
    with pytest.raises(WeakSecretError):
        RBACManager(secret_key="short-key")

    with pytest.raises(WeakSecretError):
        RBACManager(secret_key="")

    with pytest.raises(ValueError, match="none"):
        RBACManager(secret_key=STRONG_SECRET, algorithm="none")


def test_wildcard_permission_matching() -> None:
    assert permission_matches("docs:read", "docs:read") is True
    assert permission_matches("docs:read", "docs:write") is False
    assert permission_matches("*", "anything:at:all") is True
    assert permission_matches("docs:*", "docs:read") is True
    assert permission_matches("docs:*", "docs:pdf:upload") is True
    assert permission_matches("docs:*", "users:read") is False
    assert permission_matches("rfq:*:read", "rfq:pricing:read") is True
    assert permission_matches("rfq:*:read", "rfq:pricing:delete") is False
    assert permission_matches("", "docs:read") is False
    assert permission_matches("*", "") is False


def test_role_inheritance_dynamic_revocation_and_cycle_detection() -> None:
    rbac = _build_manager()
    assert rbac.check_permission("viewer", "docs:read") is True
    assert rbac.check_permission("viewer", "docs:write") is False
    assert rbac.check_permission("editor", "docs:read") is True  # inherited from viewer
    assert rbac.check_permission("editor", "rfq:quote:read") is True  # inherited wildcard
    assert rbac.check_permission("admin", "docs:pdf:delete") is True
    assert rbac.check_permission("superuser", "cluster:shutdown") is True

    # Dynamic revocation takes effect immediately
    rbac.revoke_permission("editor", "docs:write")
    assert rbac.check_permission("editor", "docs:write") is False

    # Direct & indirect cycle rejection
    with pytest.raises(RoleCycleError):
        rbac.add_role("self_loop", ["a:b"], inherits=["self_loop"])

    with pytest.raises(RoleCycleError):
        rbac.add_role("viewer", ["extra:read"], inherits=["admin"])


def test_jwt_lifecycle_expiry_tampering_and_revocation() -> None:
    rbac = _build_manager()
    token = rbac.create_token("user-42", ["editor"], tenant_id="tenant-cairo", expires_in=300)

    # Bearer prefix supported
    principal = rbac.authenticate(f"Bearer {token}")
    assert principal.sub == "user-42"
    assert principal.roles == ("editor",)
    assert principal.tenant_id == "tenant-cairo"
    assert principal.jti is not None

    # Revoking jti blocks further authentication
    rbac.revoke_token(principal.jti)
    with pytest.raises(TokenRevokedError):
        rbac.authenticate(token)

    # Tampered signature fails
    bad_token = jwt.encode(
        {"sub": "attacker", "roles": ["superuser"], "iss": "gsd-ai", "aud": "api"},
        "wrong-secret-key-with-at-least-32-bytes-length-9999",
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        rbac.authenticate(bad_token)

    # Expired token fails with TokenExpiredError
    expired_token = jwt.encode(
        {
            "sub": "user-old",
            "roles": ["viewer"],
            "iss": "gsd-ai",
            "aud": "api",
            "exp": int((datetime.now(timezone.utc) - timedelta(seconds=10)).timestamp()),
        },
        STRONG_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(TokenExpiredError):
        rbac.authenticate(expired_token)


def test_cross_tenant_isolation_and_audit_events() -> None:
    events: list[AuditEvent] = []
    rbac = _build_manager(audit_events=events)

    token_a = rbac.create_token("admin-a", ["admin"], tenant_id="tenant-a")
    principal_a = rbac.authenticate(token_a)

    # Same tenant succeeds
    assert rbac.authorize(principal_a, "docs:delete", tenant_id="tenant-a") is True

    # Cross-tenant access MUST be blocked even for an admin
    assert rbac.authorize(principal_a, "docs:delete", tenant_id="tenant-b") is False
    with pytest.raises(TenantMismatchError):
        rbac.assert_authorized(principal_a, "docs:delete", tenant_id="tenant-b")

    # Superuser is also blocked cross-tenant by default unless explicitly opted in
    super_token = rbac.create_token("ops-root", ["superuser"], tenant_id="platform")
    super_principal = rbac.authenticate(super_token)
    assert rbac.authorize(super_principal, "docs:delete", tenant_id="tenant-b") is False
    assert (
        rbac.authorize(
            super_principal,
            "docs:delete",
            tenant_id="tenant-b",
            allow_cross_tenant_superuser=True,
        )
        is True
    )

    assert len(events) == 5
    assert events[0].allowed is True
    assert events[1].allowed is False
    assert "cross-tenant" in events[1].reason


def test_require_permission_sync_decorator_enforces_security() -> None:
    rbac = _build_manager()
    executed = False

    @require_permission("docs:delete", rbac, tenant_arg="tenant_id")
    def delete_document(doc_id: str, tenant_id: str, token: str = "") -> str:
        nonlocal executed
        executed = True
        return f"deleted:{tenant_id}:{doc_id}"

    viewer_token = rbac.create_token("u-viewer", ["viewer"], tenant_id="acme")
    admin_token = rbac.create_token("u-admin", ["admin"], tenant_id="acme")

    # Missing token rejected without executing function
    with pytest.raises(InvalidTokenError):
        delete_document("doc-1", tenant_id="acme")
    assert executed is False

    # Viewer lacking docs:delete rejected without executing function
    with pytest.raises(PermissionDeniedError):
        delete_document("doc-1", tenant_id="acme", token=viewer_token)
    assert executed is False

    # Admin on wrong tenant rejected without executing function
    with pytest.raises(TenantMismatchError):
        delete_document("doc-1", tenant_id="other-corp", token=admin_token)
    assert executed is False

    # Authorized admin on matching tenant succeeds
    result = delete_document("doc-1", tenant_id="acme", token=admin_token)
    assert result == "deleted:acme:doc-1"
    assert executed is True


def test_require_permission_async_decorator_and_principal_injection() -> None:
    rbac = _build_manager()
    called = 0

    @require_permission("rfq:pricing:read", rbac, tenant_arg="tenant_id")
    async def fetch_rfq_quote(quote_id: str, tenant_id: str, principal: Principal) -> dict[str, str]:
        nonlocal called
        called += 1
        return {"quote_id": quote_id, "user": principal.sub, "tenant": tenant_id}

    async def _run() -> None:
        token = rbac.create_token("sales-1", ["viewer"], tenant_id="valence-eg")
        principal = rbac.authenticate(token)
        out = await fetch_rfq_quote("RFQ-99", tenant_id="valence-eg", principal=principal)
        assert out == {"quote_id": "RFQ-99", "user": "sales-1", "tenant": "valence-eg"}

        unauth_principal = Principal(sub="guest", roles=("guest",), tenant_id="valence-eg")
        with pytest.raises(PermissionDeniedError):
            await fetch_rfq_quote("RFQ-99", tenant_id="valence-eg", principal=unauth_principal)

    asyncio.run(_run())
    assert called == 1
