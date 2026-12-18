"""Sync/Async authorization decorators and optional FastAPI dependency factory."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from .exceptions import InvalidTokenError, PermissionDeniedError
from .models import Principal
from .rbac import RBACManager

F = TypeVar("F", bound=Callable[..., Any])


def _extract_principal_and_tenant(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    rbac_instance: RBACManager,
    token_arg: str,
    principal_arg: str,
    tenant_arg: str | None,
    token_extractor: Callable[..., str | None] | None,
) -> tuple[Principal, str | None]:
    bound = sig.bind_partial(*args, **kwargs)
    bound_args = bound.arguments

    required_tenant: str | None = None
    if tenant_arg is not None:
        raw_tenant = kwargs.get(tenant_arg, bound_args.get(tenant_arg))
        if raw_tenant is not None:
            required_tenant = str(raw_tenant)

    candidate_principal = kwargs.get(principal_arg, bound_args.get(principal_arg))
    if isinstance(candidate_principal, Principal):
        return candidate_principal, required_tenant

    token: str | None = None
    if token_extractor is not None:
        token = token_extractor(*args, **kwargs)
    else:
        raw_token = kwargs.get(token_arg, bound_args.get(token_arg))
        if isinstance(raw_token, str):
            token = raw_token

    if not token:
        raise InvalidTokenError(
            f"Missing authentication credentials: expected {principal_arg!r} (Principal) "
            f"or {token_arg!r} (JWT string)."
        )

    return rbac_instance.authenticate(token), required_tenant


def require_permission(
    permission: str,
    rbac_instance: RBACManager,
    *,
    token_arg: str = "token",
    principal_arg: str = "principal",
    tenant_arg: str | None = None,
    token_extractor: Callable[..., str | None] | None = None,
    allow_cross_tenant_superuser: bool = False,
) -> Callable[[F], F]:
    """Enforce RBAC permission (and optional tenant isolation) on sync or async functions.

    Resolves the caller either from an already-authenticated `Principal` argument
    (`principal_arg`) or a JWT string (`token_arg` / `token_extractor`), verifies
    the permission against `rbac_instance`, and raises `InvalidTokenError`,
    `TenantMismatchError`, or `PermissionDeniedError` before invoking `fn`.
    """

    def decorator(fn: F) -> F:
        sig = inspect.signature(fn)

        if inspect.iscoroutinefunction(fn):

            @wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                principal, required_tenant = _extract_principal_and_tenant(
                    sig,
                    args,
                    kwargs,
                    rbac_instance=rbac_instance,
                    token_arg=token_arg,
                    principal_arg=principal_arg,
                    tenant_arg=tenant_arg,
                    token_extractor=token_extractor,
                )
                rbac_instance.assert_authorized(
                    principal,
                    permission,
                    tenant_id=required_tenant,
                    allow_cross_tenant_superuser=allow_cross_tenant_superuser,
                )
                return await fn(*args, **kwargs)

            return async_wrapper  # type: ignore[return-value]

        @wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            principal, required_tenant = _extract_principal_and_tenant(
                sig,
                args,
                kwargs,
                rbac_instance=rbac_instance,
                token_arg=token_arg,
                principal_arg=principal_arg,
                tenant_arg=tenant_arg,
                token_extractor=token_extractor,
            )
            rbac_instance.assert_authorized(
                principal,
                permission,
                tenant_id=required_tenant,
                allow_cross_tenant_superuser=allow_cross_tenant_superuser,
            )
            return fn(*args, **kwargs)

        return sync_wrapper  # type: ignore[return-value]

    return decorator


def fastapi_require_permission(
    permission: str,
    rbac_instance: RBACManager,
    *,
    allow_cross_tenant_superuser: bool = False,
) -> Callable[..., Principal]:
    """Build a FastAPI dependency that validates `Authorization: Bearer <jwt>` & RBAC.

    Requires `fastapi` at runtime only when this helper is called.
    """
    try:
        from fastapi import Header, HTTPException  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ImportError(
            "fastapi_require_permission requires 'fastapi'. Install with: pip install fastapi"
        ) from exc

    def _dependency(
        authorization: str | None = Header(default=None),
        x_tenant_id: str | None = Header(default=None),
    ) -> Principal:
        if not authorization:
            raise HTTPException(status_code=401, detail="Missing Authorization header")
        try:
            principal = rbac_instance.authenticate(authorization)
            rbac_instance.assert_authorized(
                principal,
                permission,
                tenant_id=x_tenant_id,
                allow_cross_tenant_superuser=allow_cross_tenant_superuser,
            )
            return principal
        except InvalidTokenError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except PermissionDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    return _dependency
