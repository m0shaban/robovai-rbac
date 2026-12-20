"""Core Role-Based Access Control (RBAC), hierarchical permissions, and JWT engine."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import jwt

from .exceptions import (
    InvalidTokenError,
    PermissionDeniedError,
    RoleCycleError,
    TenantMismatchError,
    TokenExpiredError,
    TokenRevokedError,
    WeakSecretError,
)
from .models import AuditEvent, Principal

_HMAC_MIN_BYTES: dict[str, int] = {
    "HS256": 32,
    "HS384": 48,
    "HS512": 64,
}


def permission_matches(granted: str, required: str) -> bool:
    """Return True if a granted permission pattern satisfies `required`.

    Supports:
    - Exact match: `"docs:read"` matches `"docs:read"`
    - Global wildcard: `"*"` matches any non-empty permission
    - Segment prefix wildcard: `"docs:*"` matches `"docs:read"` and `"docs:pdf:upload"`
    - Positional segment wildcard: `"rfq:*:read"` matches `"rfq:pricing:read"`
    """
    if not granted or not required:
        return False
    if granted == "*" or granted == required:
        return True

    g_parts = granted.split(":")
    r_parts = required.split(":")

    # Trailing ":*" acts as prefix wildcard over remaining segments (e.g. "docs:*")
    if g_parts[-1] == "*":
        prefix = g_parts[:-1]
        if len(r_parts) < len(prefix):
            return False
        return all(gp == "*" or gp == rp for gp, rp in zip(prefix, r_parts, strict=False))

    if len(g_parts) != len(r_parts):
        return False
    return all(gp == "*" or gp == rp for gp, rp in zip(g_parts, r_parts, strict=False))


class RBACManager:
    """Dynamic, multi-tenant Role-Based Access Control (RBAC) & JWT Manager."""

    def __init__(
        self,
        secret_key: str,
        *,
        algorithm: str = "HS256",
        issuer: str | None = None,
        audience: str | None = None,
        enforce_min_key_length: bool = True,
        audit_hook: Callable[[AuditEvent], None] | None = None,
    ) -> None:
        if not algorithm or algorithm.lower() == "none":
            raise ValueError("JWT algorithm 'none' is forbidden for security reasons.")
        if not secret_key:
            raise WeakSecretError("secret_key must be a non-empty string.")

        alg_upper = algorithm.upper()
        min_bytes = _HMAC_MIN_BYTES.get(alg_upper)
        if enforce_min_key_length and min_bytes is not None:
            key_len = len(secret_key.encode("utf-8"))
            if key_len < min_bytes:
                raise WeakSecretError(
                    f"{alg_upper} requires a secret_key of at least {min_bytes} bytes "
                    f"(RFC 7518 Section 3.2); got {key_len} bytes."
                )

        self.secret_key: str = secret_key
        self.algorithm: str = alg_upper
        self.issuer: str | None = issuer
        self.audience: str | None = audience
        self.audit_hook: Callable[[AuditEvent], None] | None = audit_hook

        self.role_permissions: dict[str, set[str]] = {}
        self.role_parents: dict[str, set[str]] = {}
        self._revoked_jtis: set[str] = set()

    # ------------------------------------------------------------------
    # Role & Permission Management
    # ------------------------------------------------------------------
    def _creates_cycle(self, role: str, candidate_parents: Iterable[str]) -> bool:
        """Check whether linking `role -> candidate_parents` creates a cycle."""
        stack = list(candidate_parents)
        visited: set[str] = set()
        while stack:
            current = stack.pop()
            if current == role:
                return True
            if current in visited:
                continue
            visited.add(current)
            stack.extend(self.role_parents.get(current, ()))
        return False

    def add_role(
        self,
        role: str,
        permissions: Iterable[str] = (),
        *,
        inherits: Iterable[str] = (),
    ) -> None:
        """Register or extend a role with permissions and optional parent roles."""
        if not role or not role.strip():
            raise ValueError("Role name must be non-empty.")

        parent_list = [p for p in inherits if p]
        if parent_list and self._creates_cycle(role, parent_list):
            raise RoleCycleError(
                f"Adding inheritance {role!r} -> {parent_list!r} introduces a circular dependency."
            )

        if role not in self.role_permissions:
            self.role_permissions[role] = set()
        self.role_permissions[role].update(p for p in permissions if p)

        if role not in self.role_parents:
            self.role_parents[role] = set()
        self.role_parents[role].update(parent_list)

    def revoke_permission(self, role: str, permission: str) -> None:
        """Remove a specific permission from a role (takes effect immediately)."""
        if role in self.role_permissions:
            self.role_permissions[role].discard(permission)

    def remove_role(self, role: str) -> None:
        """Delete a role and clean up any inheritance references to it."""
        self.role_permissions.pop(role, None)
        self.role_parents.pop(role, None)
        for parents in self.role_parents.values():
            parents.discard(role)

    def resolve_permissions(self, role: str) -> frozenset[str]:
        """Resolve all direct and inherited permissions for `role`."""
        resolved: set[str] = set()
        visited: set[str] = set()
        stack = [role]

        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            resolved.update(self.role_permissions.get(current, ()))
            stack.extend(self.role_parents.get(current, ()))

        return frozenset(resolved)

    def check_permission(self, role: str | Iterable[str], permission: str) -> bool:
        """Return True if a role (or any role in an iterable) grants `permission`."""
        if not permission:
            return False
        roles = (role,) if isinstance(role, str) else tuple(role)
        for r in roles:
            for granted in self.resolve_permissions(r):
                if permission_matches(granted, permission):
                    return True
        return False

    # ------------------------------------------------------------------
    # JWT Creation, Verification & Revocation
    # ------------------------------------------------------------------
    def create_token(
        self,
        sub: str,
        roles: str | Sequence[str],
        *,
        tenant_id: str | None = None,
        extra_permissions: Sequence[str] = (),
        expires_in: int = 3600,
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        """Issue a signed JWT embedding subject, roles, tenant scope, and expiry."""
        if not sub:
            raise ValueError("Token subject `sub` must be non-empty.")
        if expires_in <= 0:
            raise ValueError("`expires_in` must be positive seconds.")

        role_list = [roles] if isinstance(roles, str) else list(roles)
        now = datetime.now(timezone.utc)
        payload: dict[str, Any] = {
            "sub": sub,
            "roles": role_list,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
            "jti": uuid4().hex,
        }
        if role_list:
            payload["role"] = role_list[0]
        if tenant_id is not None:
            payload["tenant_id"] = tenant_id
        if extra_permissions:
            payload["permissions"] = list(extra_permissions)
        if self.issuer is not None:
            payload["iss"] = self.issuer
        if self.audience is not None:
            payload["aud"] = self.audience
        if extra_claims:
            for key, value in extra_claims.items():
                if key not in payload:
                    payload[key] = value

        return str(jwt.encode(payload, self.secret_key, algorithm=self.algorithm))

    def revoke_token(self, jti: str) -> None:
        """Add a token ID (`jti`) to the in-memory revocation denylist."""
        if jti:
            self._revoked_jtis.add(jti)

    def is_token_revoked(self, jti: str | None) -> bool:
        return bool(jti and jti in self._revoked_jtis)

    def decode_token(self, token: str) -> dict[str, Any]:
        """Verify and decode a JWT string (supports optional 'Bearer ' prefix)."""
        if not token or not token.strip():
            raise InvalidTokenError("Missing JWT token.")

        raw_token = token.strip()
        if raw_token.lower().startswith("bearer "):
            raw_token = raw_token[7:].strip()

        try:
            decoded: dict[str, Any] = jwt.decode(
                raw_token,
                self.secret_key,
                algorithms=[self.algorithm],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": self.issuer is not None,
                    "verify_aud": self.audience is not None,
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenExpiredError("JWT token has expired.") from exc
        except jwt.InvalidTokenError as exc:
            raise InvalidTokenError(f"Invalid JWT token: {exc}") from exc

        jti = decoded.get("jti")
        if isinstance(jti, str) and self.is_token_revoked(jti):
            raise TokenRevokedError(f"JWT token {jti!r} has been revoked.")

        return decoded

    def authenticate(self, token: str) -> Principal:
        """Verify a JWT and construct an immutable `Principal`."""
        claims = self.decode_token(token)
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise InvalidTokenError("JWT token missing valid 'sub' claim.")

        raw_roles = claims.get("roles")
        roles: tuple[str, ...]
        if isinstance(raw_roles, list):
            roles = tuple(str(r) for r in raw_roles if r)
        elif isinstance(claims.get("role"), str) and claims["role"]:
            roles = (claims["role"],)
        else:
            roles = ()

        raw_perms = claims.get("permissions")
        token_perms = (
            frozenset(str(p) for p in raw_perms if p)
            if isinstance(raw_perms, list)
            else frozenset()
        )

        tenant_raw = claims.get("tenant_id")
        tenant_id = str(tenant_raw) if tenant_raw is not None else None
        jti_raw = claims.get("jti")
        jti = str(jti_raw) if jti_raw is not None else None

        return Principal(
            sub=sub,
            roles=roles,
            permissions=token_perms,
            tenant_id=tenant_id,
            jti=jti,
            claims=claims,
        )

    # ------------------------------------------------------------------
    # Authorization, Multi-Tenant Isolation & Audit Logging
    # ------------------------------------------------------------------
    def _effective_permissions(self, principal: Principal) -> frozenset[str]:
        """Combine live role permissions from manager with token-scoped extra permissions."""
        perms: set[str] = set(principal.permissions)
        for role in principal.roles:
            perms.update(self.resolve_permissions(role))
        return frozenset(perms)

    def _emit_audit(
        self,
        principal: Principal,
        permission: str,
        allowed: bool,
        reason: str,
        required_tenant_id: str | None,
    ) -> None:
        if self.audit_hook is not None:
            self.audit_hook(
                AuditEvent(
                    subject=principal.sub,
                    permission=permission,
                    allowed=allowed,
                    reason=reason,
                    tenant_id=principal.tenant_id,
                    required_tenant_id=required_tenant_id,
                    roles=principal.roles,
                )
            )

    def authorize(
        self,
        principal: Principal,
        permission: str,
        *,
        tenant_id: str | None = None,
        allow_cross_tenant_superuser: bool = False,
    ) -> bool:
        """Check whether `principal` is authorized for `permission` (and optional `tenant_id`)."""
        effective = self._effective_permissions(principal)
        is_superuser = "*" in effective

        if tenant_id is not None and principal.tenant_id != tenant_id and not (
            allow_cross_tenant_superuser and is_superuser
        ):
            self._emit_audit(
                principal,
                permission,
                allowed=False,
                reason=f"cross-tenant denied ({principal.tenant_id!r} != {tenant_id!r})",
                required_tenant_id=tenant_id,
            )
            return False

        allowed = any(permission_matches(granted, permission) for granted in effective)
        self._emit_audit(
            principal,
            permission,
            allowed=allowed,
            reason="granted" if allowed else "missing required permission",
            required_tenant_id=tenant_id,
        )
        return allowed

    def assert_authorized(
        self,
        principal: Principal,
        permission: str,
        *,
        tenant_id: str | None = None,
        allow_cross_tenant_superuser: bool = False,
    ) -> None:
        """Enforce authorization, raising `TenantMismatchError` or `PermissionDeniedError`."""
        effective = self._effective_permissions(principal)
        is_superuser = "*" in effective

        if tenant_id is not None and principal.tenant_id != tenant_id and not (
            allow_cross_tenant_superuser and is_superuser
        ):
            self._emit_audit(
                principal,
                permission,
                allowed=False,
                reason=f"cross-tenant denied ({principal.tenant_id!r} != {tenant_id!r})",
                required_tenant_id=tenant_id,
            )
            raise TenantMismatchError(
                subject=principal.sub,
                permission=permission,
                principal_tenant=principal.tenant_id,
                required_tenant=tenant_id,
            )

        if not any(permission_matches(granted, permission) for granted in effective):
            self._emit_audit(
                principal,
                permission,
                allowed=False,
                reason="missing required permission",
                required_tenant_id=tenant_id,
            )
            raise PermissionDeniedError(subject=principal.sub, permission=permission)

        self._emit_audit(
            principal,
            permission,
            allowed=True,
            reason="granted",
            required_tenant_id=tenant_id,
        )
