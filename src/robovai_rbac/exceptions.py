"""Typed exception hierarchy for robovai-rbac."""

from __future__ import annotations


class RBACError(Exception):
    """Base exception for all robovai-rbac authentication and authorization errors."""


class WeakSecretError(RBACError, ValueError):
    """Raised when an HMAC secret key does not meet minimum cryptographic length."""


class RoleCycleError(RBACError, ValueError):
    """Raised when role inheritance introduces a circular dependency."""


class InvalidTokenError(RBACError):
    """Raised when a JWT is missing, malformed, or fails signature/claim verification."""


class TokenExpiredError(InvalidTokenError):
    """Raised when a JWT's `exp` claim has expired."""


class TokenRevokedError(InvalidTokenError):
    """Raised when a JWT's `jti` has been explicitly revoked."""


class PermissionDeniedError(RBACError):
    """Raised when an authenticated principal lacks the required permission."""

    def __init__(self, subject: str, permission: str, reason: str = "") -> None:
        self.subject = subject
        self.permission = permission
        self.reason = reason or f"Subject {subject!r} lacks permission {permission!r}"
        super().__init__(self.reason)


class TenantMismatchError(PermissionDeniedError):
    """Raised when a principal attempts cross-tenant resource access."""

    def __init__(
        self,
        subject: str,
        permission: str,
        principal_tenant: str | None,
        required_tenant: str,
    ) -> None:
        self.principal_tenant = principal_tenant
        self.required_tenant = required_tenant
        reason = (
            f"Cross-tenant access denied for {subject!r}: "
            f"token tenant {principal_tenant!r} != required tenant {required_tenant!r}"
        )
        super().__init__(subject=subject, permission=permission, reason=reason)
