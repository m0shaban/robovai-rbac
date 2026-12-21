# `robovai-rbac`

<div align="center">

[![CI](https://github.com/m0shaban/robovai-rbac/actions/workflows/ci.yml/badge.svg)](https://github.com/m0shaban/robovai-rbac/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/robovai-rbac.svg?style=flat-square&color=blue)](https://pypi.org/project/robovai-rbac/)
[![Python Versions](https://img.shields.io/pypi/pyversions/robovai-rbac.svg?style=flat-square)](https://pypi.org/project/robovai-rbac/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json&style=flat-square)](https://github.com/astral-sh/ruff)
[![Typed](https://img.shields.io/badge/typing-mypy%20strict-blue.svg?style=flat-square)](https://mypy-lang.org/)
[![m0shaban/robovai-rbac MCP server](https://glama.ai/mcp/servers/m0shaban/robovai-rbac/badges/score.svg)](https://glama.ai/mcp/servers/m0shaban/robovai-rbac)

**Multi-Tenant Role-Based Access Control (RBAC), Hierarchical Permissions & JWT Authorization for Python APIs.**

Lightweight (`pyjwt`-only core), sync + async ready — built for multi-tenant AI backends (`Valence`) and air-gapped document portals (`GSD-AI`).

</div>

---

## Key Capabilities

- **Cycle-Safe Role Hierarchy:** Define role inheritance (`add_role("admin", [...], inherits=["editor"])`) with automatic circular dependency detection (`RoleCycleError`) and instant runtime `revoke_permission()`.
- **Segment Wildcard Matching:** Supports exact permissions (`docs:read`), global superuser (`*`), trailing prefix wildcards (`docs:*`), and positional segment wildcards (`rfq:*:read`).
- **Hardened JWT Lifecycle:** Enforces RFC 7518 minimum HMAC key length (`>=32` bytes for HS256), forbids `alg="none"`, handles `exp`/`iss`/`aud`, supports `Bearer ` prefix, and provides in-memory `jti` token revocation (`revoke_token`).
- **Multi-Tenant Isolation:** Blocks cross-tenant access (`TenantMismatchError`) even for tenant admins unless `allow_cross_tenant_superuser=True` is explicitly passed.
- **Real Sync & Async Enforcement:** `@require_permission` works on both `def` and `async def` functions, plus an optional FastAPI dependency (`fastapi_require_permission`).
- **Structured Audit Hook:** Emits an immutable `AuditEvent` on every allow/deny decision for compliance logging.

---

## Installation

```bash
pip install robovai-rbac

# Optional FastAPI dependency helper
pip install "robovai-rbac[fastapi]"

# Or with uv
uv add robovai-rbac
```

---

## Quickstart

```python
import secrets
from robovai_rbac import RBACManager, require_permission

rbac = RBACManager(
    secret_key=secrets.token_hex(32),  # Load from env/secrets manager in production
    issuer="gsd-ai-auth",
    audience="valence-api",
)

rbac.add_role("viewer", ["docs:read", "rfq:*:read"])
rbac.add_role("editor", ["docs:write"], inherits=["viewer"])
rbac.add_role("admin", ["docs:*", "rfq:*"], inherits=["editor"])

@require_permission("docs:delete", rbac, tenant_arg="tenant_id")
def delete_contract(doc_id: str, tenant_id: str, token: str) -> str:
    return f"Deleted {doc_id} for {tenant_id}"

token = rbac.create_token("mohamed", ["admin"], tenant_id="cairo-industrial")
print(delete_contract("rfq-2026.pdf", tenant_id="cairo-industrial", token=token))
```

### Run the Full Multi-Tenant & Audit Demo

```bash
python examples/quickstart_rbac.py
```

### FastAPI Integration

```python
from fastapi import Depends, FastAPI
from robovai_rbac import Principal, RBACManager, fastapi_require_permission

app = FastAPI()
rbac = RBACManager(secret_key="your-32+-byte-production-secret-key")
rbac.add_role("analyst", ["rfq:*:read"])

@app.get("/rfq/{quote_id}")
def get_quote(
    quote_id: str,
    principal: Principal = Depends(fastapi_require_permission("rfq:pricing:read", rbac)),
) -> dict[str, str]:
    return {"quote_id": quote_id, "user": principal.sub}
```

---

## Reproducible Micro-Benchmark

Measured locally on Python 3.12.10, Windows 11, `PyJWT 2.15.1` (`python benchmarks/run_benchmark.py`):

| Operation | Avg Latency (µs/op) | Throughput (ops/sec) |
|---|---:|---:|
| Role permission check (3-level inheritance + wildcard) | 6.62 µs | 151,085 |
| Principal authorize (multi-tenant + wildcard) | 5.11 µs | 195,754 |
| Full JWT authenticate + multi-tenant authorize (HS256) | 114.19 µs | 8,757 |

---

## Security Notes

- **Secret management:** Never hardcode signing keys in source control; inject `secret_key` from environment variables or a vault.
- **Distributed revocation:** `revoke_token(jti)` stores revoked JTIs in process memory. For multi-worker horizontal scaling, pair it with Redis or short-lived access tokens (`expires_in=900`).

---

## MCP Server (Claude Desktop / Cursor / Antigravity)

`robovai-rbac` ships a zero-dependency **Model Context Protocol (MCP)** stdio server exposing `check_permission`, `evaluate_access`, and `verify_jwt_token` (reads signing secret strictly from `ROBOVAI_RBAC_SECRET`):

```json
{
  "mcpServers": {
    "robovai-rbac": {
      "command": "robovai-rbac-mcp",
      "env": {
        "ROBOVAI_RBAC_SECRET": "replace-with-your-32+-byte-secret"
      }
    }
  }
}
```

Or invoke directly: `python -m robovai_rbac.mcp_server`.

---

## Development & Verification

```bash
git clone https://github.com/m0shaban/robovai-rbac.git
cd robovai-rbac
pip install -e ".[dev]"

pytest -v
ruff check src tests examples benchmarks
mypy src
```

---

## License & Author

Distributed under the **MIT License**. See [LICENSE](LICENSE).

- **Author:** [Mohamed Shaban](https://github.com/m0shaban) — Forward Deployed Engineer (FDE) / AI Solutions Engineer · [Nisronix](https://nisronix.com) (`m.shaban@nisronix.com` · `info@nisronix.com`)
