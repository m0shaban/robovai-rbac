"""Immutable domain models for authenticated principals and authorization audit logs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity extracted from a verified JWT or context."""

    sub: str
    roles: tuple[str, ...] = ()
    permissions: frozenset[str] = frozenset()
    tenant_id: str | None = None
    jti: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)

    @property
    def primary_role(self) -> str | None:
        return self.roles[0] if self.roles else None


@dataclass(frozen=True)
class AuditEvent:
    """Structured authorization decision emitted to an optional audit hook."""

    subject: str
    permission: str
    allowed: bool
    reason: str
    tenant_id: str | None = None
    required_tenant_id: str | None = None
    roles: tuple[str, ...] = ()
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
