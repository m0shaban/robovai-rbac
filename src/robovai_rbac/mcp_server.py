"""Zero-dependency Model Context Protocol (MCP) stdio server for robovai-rbac.

Run directly:
    robovai-rbac-mcp
    python -m robovai_rbac.mcp_server
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

from . import __version__
from .models import Principal
from .rbac import RBACManager

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "check_permission",
        "description": (
            "Evaluate whether a role grants a required permission using an ephemeral RBAC matrix "
            "with optional inheritance and segment wildcards (*, docs:*, rfq:*:read)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "roles_matrix": {
                    "type": "object",
                    "description": (
                        "Map of role -> list of permission strings, OR role -> "
                        "{\"permissions\": [...], \"inherits\": [...]}."
                    ),
                },
                "role": {"type": "string"},
                "permission": {"type": "string"},
            },
            "required": ["roles_matrix", "role", "permission"],
        },
    },
    {
        "name": "evaluate_access",
        "description": (
            "Evaluate multi-tenant RBAC authorization for a principal (subject, roles, tenant) "
            "against a required permission and optional tenant_id."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "roles_matrix": {"type": "object"},
                "subject": {"type": "string"},
                "roles": {"type": "array", "items": {"type": "string"}},
                "permission": {"type": "string"},
                "principal_tenant": {"type": "string"},
                "required_tenant": {"type": "string"},
                "allow_cross_tenant_superuser": {"type": "boolean", "default": False},
            },
            "required": ["roles_matrix", "subject", "roles", "permission"],
        },
    },
    {
        "name": "verify_jwt_token",
        "description": (
            "Verify a signed JWT strictly using the signing secret stored in an environment variable "
            "(default: ROBOVAI_RBAC_SECRET) and return decoded Principal metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "secret_env_var": {"type": "string", "default": "ROBOVAI_RBAC_SECRET"},
                "algorithm": {"type": "string", "default": "HS256"},
                "issuer": {"type": "string"},
                "audience": {"type": "string"},
            },
            "required": ["token"],
        },
    },
]


def _build_ephemeral_manager(roles_matrix: dict[str, Any]) -> RBACManager:
    # Ephemeral non-JWT matrix evaluation: enforce_min_key_length=False only for dummy internal key
    rbac = RBACManager(secret_key="ephemeral-matrix-eval-no-jwt-issued", enforce_min_key_length=True)
    for role_name, definition in roles_matrix.items():
        if isinstance(definition, dict):
            perms = [str(p) for p in definition.get("permissions", ())]
            inherits = [str(p) for p in definition.get("inherits", ())]
            rbac.add_role(str(role_name), perms, inherits=inherits)
        elif isinstance(definition, list):
            rbac.add_role(str(role_name), [str(p) for p in definition])
        else:
            raise ValueError(f"Invalid role definition for {role_name!r}: expected list or dict.")
    return rbac


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "check_permission":
        rbac = _build_ephemeral_manager(arguments["roles_matrix"])
        role = str(arguments["role"])
        permission = str(arguments["permission"])
        allowed = rbac.check_permission(role, permission)
        return {
            "role": role,
            "permission": permission,
            "allowed": allowed,
            "resolved_permissions": sorted(rbac.resolve_permissions(role)),
        }

    if name == "evaluate_access":
        reasons: list[str] = []
        rbac = _build_ephemeral_manager(arguments["roles_matrix"])
        rbac.audit_hook = lambda ev: reasons.append(ev.reason)

        principal = Principal(
            sub=str(arguments["subject"]),
            roles=tuple(str(r) for r in arguments["roles"]),
            tenant_id=(
                str(arguments["principal_tenant"])
                if arguments.get("principal_tenant") is not None
                else None
            ),
        )
        required_tenant = (
            str(arguments["required_tenant"])
            if arguments.get("required_tenant") is not None
            else None
        )
        allowed = rbac.authorize(
            principal,
            str(arguments["permission"]),
            tenant_id=required_tenant,
            allow_cross_tenant_superuser=bool(arguments.get("allow_cross_tenant_superuser", False)),
        )
        effective: set[str] = set()
        for r in principal.roles:
            effective.update(rbac.resolve_permissions(r))
        return {
            "subject": principal.sub,
            "allowed": allowed,
            "reason": reasons[-1] if reasons else "",
            "effective_permissions": sorted(effective),
        }

    if name == "verify_jwt_token":
        env_var = str(arguments.get("secret_env_var", "ROBOVAI_RBAC_SECRET"))
        secret = os.environ.get(env_var)
        if not secret:
            raise ValueError(
                f"Environment variable {env_var!r} is not set. Configure it in your MCP server env "
                "instead of passing secrets in tool arguments."
            )
        rbac = RBACManager(
            secret_key=secret,
            algorithm=str(arguments.get("algorithm", "HS256")),
            issuer=arguments.get("issuer"),
            audience=arguments.get("audience"),
        )
        principal = rbac.authenticate(str(arguments["token"]))
        return {
            "valid": True,
            "sub": principal.sub,
            "roles": list(principal.roles),
            "tenant_id": principal.tenant_id,
            "jti": principal.jti,
            "token_permissions": sorted(principal.permissions),
        }

    raise ValueError(f"Unknown tool: {name!r}")


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    msg_id = message.get("id")
    params = message.get("params") or {}

    if msg_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "robovai-rbac", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            payload = _call_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}"},
    }


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        response = handle_jsonrpc_message(request)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def main() -> None:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    serve_stdio()


if __name__ == "__main__":
    main()
