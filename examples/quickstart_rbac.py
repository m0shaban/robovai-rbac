"""Quickstart example: Multi-tenant RBAC + JWT enforcement with audit logging.

Demonstrates a realistic Valence / GSD-AI service boundary:
- Role hierarchy (viewer -> editor -> admin)
- Segment wildcards (`docs:*`, `rfq:*:read`)
- Cross-tenant isolation (`tenant_arg="tenant_id"`)
- Real `@require_permission` enforcement + structured audit trail

Usage:
    python examples/quickstart_rbac.py
"""

from __future__ import annotations

import secrets

from robovai_rbac import (
    AuditEvent,
    PermissionDeniedError,
    RBACManager,
    TenantMismatchError,
    require_permission,
)


def main() -> None:
    audit_log: list[AuditEvent] = []

    # Generate a 32-byte (256-bit) HMAC signing key (in production, load from env/secrets manager)
    secret_key = secrets.token_hex(32)
    rbac = RBACManager(
        secret_key=secret_key,
        issuer="gsd-ai-auth",
        audience="valence-api",
        audit_hook=audit_log.append,
    )

    # Define hierarchical roles
    rbac.add_role("viewer", ["docs:read", "rfq:*:read"])
    rbac.add_role("editor", ["docs:write"], inherits=["viewer"])
    rbac.add_role("admin", ["docs:*", "rfq:*"], inherits=["editor"])

    # Protect a multi-tenant endpoint
    @require_permission("docs:delete", rbac, tenant_arg="tenant_id")
    def delete_contract(doc_id: str, tenant_id: str, token: str) -> str:
        return f"Deleted {doc_id} in tenant {tenant_id}"

    # Issue tokens for two tenants
    cairo_admin_token = rbac.create_token("mohamed", ["admin"], tenant_id="cairo-industrial")
    cairo_viewer_token = rbac.create_token("analyst", ["viewer"], tenant_id="cairo-industrial")

    print("1. Authorized same-tenant admin call:")
    print("  ->", delete_contract("contract-2026.pdf", tenant_id="cairo-industrial", token=cairo_admin_token))

    print("\n2. Viewer attempting restricted delete:")
    try:
        delete_contract("contract-2026.pdf", tenant_id="cairo-industrial", token=cairo_viewer_token)
    except PermissionDeniedError as exc:
        print(f"  -> Blocked ({type(exc).__name__}): {exc}")

    print("\n3. Cross-tenant admin attempt (Tenant A admin -> Tenant B doc):")
    try:
        delete_contract("secret-rfq.pdf", tenant_id="alexandria-steel", token=cairo_admin_token)
    except TenantMismatchError as exc:
        print(f"  -> Blocked ({type(exc).__name__}): {exc}")

    print(f"\n4. Audit Trail ({len(audit_log)} events recorded):")
    for event in audit_log:
        status = "ALLOW" if event.allowed else "DENY "
        print(
            f"  [{status}] sub={event.subject} perm={event.permission} "
            f"tenant={event.tenant_id} target={event.required_tenant_id} ({event.reason})"
        )


if __name__ == "__main__":
    main()
