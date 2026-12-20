"""End-to-end stdio JSON-RPC 2.0 MCP server tests for robovai-rbac."""

from __future__ import annotations

import json
import os
import subprocess
import sys

from robovai_rbac import RBACManager


def test_mcp_stdio_rbac_and_jwt_verification() -> None:
    secret = "mcp-test-secret-key-at-least-32-bytes-long-2026"
    manager = RBACManager(secret_key=secret, issuer="nisronix")
    token = manager.create_token("mohamed", ["admin"], tenant_id="tenant-a", expires_in=300)

    matrix = {
        "viewer": ["docs:read", "rfq:*:read"],
        "admin": {"permissions": ["docs:*"], "inherits": ["viewer"]},
    }
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "check_permission",
                "arguments": {"roles_matrix": matrix, "role": "admin", "permission": "rfq:pricing:read"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "evaluate_access",
                "arguments": {
                    "roles_matrix": matrix,
                    "subject": "mohamed",
                    "roles": ["admin"],
                    "permission": "docs:delete",
                    "principal_tenant": "tenant-a",
                    "required_tenant": "tenant-b",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "verify_jwt_token",
                "arguments": {"token": token, "issuer": "nisronix"},
            },
        },
    ]

    env = {**os.environ, "ROBOVAI_RBAC_SECRET": secret}
    stdin_payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "robovai_rbac.mcp_server"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
        timeout=20,
    )
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(responses) == 5
    assert responses[0]["result"]["serverInfo"]["name"] == "robovai-rbac"

    perm_data = json.loads(responses[2]["result"]["content"][0]["text"])
    assert perm_data["allowed"] is True

    cross_tenant = json.loads(responses[3]["result"]["content"][0]["text"])
    assert cross_tenant["allowed"] is False
    assert "cross-tenant" in cross_tenant["reason"]

    jwt_data = json.loads(responses[4]["result"]["content"][0]["text"])
    assert jwt_data["valid"] is True
    assert jwt_data["sub"] == "mohamed"
    assert jwt_data["tenant_id"] == "tenant-a"
