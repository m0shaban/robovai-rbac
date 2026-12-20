"""robovai-rbac: Multi-Tenant Role-Based Access Control (RBAC) & JWT Authorization for Python."""

from .decorators import fastapi_require_permission, require_permission
from .exceptions import (
    InvalidTokenError,
    PermissionDeniedError,
    RBACError,
    RoleCycleError,
    TenantMismatchError,
    TokenExpiredError,
    TokenRevokedError,
    WeakSecretError,
)
from .models import AuditEvent, Principal
from .rbac import RBACManager, permission_matches

__version__ = "0.3.0"
__author__ = "Mohamed Shaban"
__all__ = [
    "AuditEvent",
    "InvalidTokenError",
    "PermissionDeniedError",
    "Principal",
    "RBACError",
    "RBACManager",
    "RoleCycleError",
    "TenantMismatchError",
    "TokenExpiredError",
    "TokenRevokedError",
    "WeakSecretError",
    "fastapi_require_permission",
    "permission_matches",
    "require_permission",
]
