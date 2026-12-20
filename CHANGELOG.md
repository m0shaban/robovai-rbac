# Changelog

All notable changes to `robovai-rbac` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-20

### Added
- Zero-dependency MCP (`stdio` JSON-RPC 2.0) server (`robovai_rbac.mcp_server`) and `robovai-rbac-mcp` CLI entry point exposing `check_permission`, `evaluate_access`, and `verify_jwt_token` (env-based secret lookup).
- End-to-end subprocess stdio MCP server test suite (`tests/test_mcp_server.py`).

## [0.2.0] - 2026-12-18

### Security & Fixes
- **Critical fix:** Replaced the no-op `require_permission` decorator with real JWT authentication, permission verification, and optional multi-tenant enforcement for both sync and `async def` functions.
- Enforced RFC 7518 minimum HMAC key lengths (`>=32` bytes for HS256, `>=48` for HS384, `>=64` for HS512) and explicitly forbade `alg="none"`.
- Removed insecure default `secret_key="secret-key"`.

### Added
- Cycle-safe hierarchical role inheritance (`add_role(..., inherits=[...])`), runtime `revoke_permission()`, and `remove_role()`.
- Segment-level wildcard permission matching (`*`, `docs:*`, `rfq:*:read`).
- Full JWT lifecycle: `create_token()`, `decode_token()` (with `Bearer ` stripping), `authenticate() -> Principal`, and `revoke_token(jti)`.
- Cross-tenant isolation (`tenant_id` scoping + `TenantMismatchError`) and structured `AuditEvent` hook.
- Optional FastAPI dependency helper (`fastapi_require_permission`).
- Typed exception hierarchy (`exceptions.py`), immutable `Principal`/`AuditEvent` models (`models.py`), quickstart example, micro-benchmark, and strict CI (`ruff`, `mypy`, `pytest`, `build`).

### Removed
- Redundant `setup.py` in favor of PEP 621/639 `pyproject.toml`.

## [0.1.0] - 2026-08-10

### Added
- Initial package scaffold with basic `RBACManager` dictionary lookup and `decode_token`.
