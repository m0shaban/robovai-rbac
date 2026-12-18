"""Reproducible micro-benchmark for robovai-rbac authorization & JWT verification.

Usage:
    python benchmarks/run_benchmark.py
"""

from __future__ import annotations

import platform
import secrets
import time

import jwt

from robovai_rbac import RBACManager


def _measure(label: str, iterations: int, fn: object) -> tuple[str, float, float]:
    assert callable(fn)
    # Warm-up
    for _ in range(min(500, iterations // 10)):
        fn()
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    elapsed_sec = time.perf_counter() - start
    us_per_op = (elapsed_sec / iterations) * 1_000_000.0
    ops_per_sec = iterations / elapsed_sec
    return label, us_per_op, ops_per_sec


def main() -> None:
    secret_key = secrets.token_hex(32)
    rbac = RBACManager(secret_key=secret_key, issuer="bench", audience="api")
    rbac.add_role("viewer", ["docs:read", "rfq:*:read"])
    rbac.add_role("editor", ["docs:write"], inherits=["viewer"])
    rbac.add_role("admin", ["docs:*", "users:manage"], inherits=["editor"])

    token = rbac.create_token("user-1", ["admin"], tenant_id="tenant-a", expires_in=3600)
    principal = rbac.authenticate(token)

    print(
        f"Environment: Python {platform.python_version()} | "
        f"OS: {platform.system()} {platform.release()} | "
        f"PyJWT {jwt.__version__}\n"
    )

    results = [
        _measure(
            "Role permission check (3-level inheritance + wildcard)",
            50_000,
            lambda: rbac.check_permission("admin", "rfq:pricing:read"),
        ),
        _measure(
            "Principal authorize (multi-tenant + wildcard)",
            50_000,
            lambda: rbac.authorize(principal, "docs:pdf:delete", tenant_id="tenant-a"),
        ),
        _measure(
            "Full JWT authenticate + multi-tenant authorize (HS256)",
            10_000,
            lambda: rbac.authorize(rbac.authenticate(token), "docs:pdf:delete", tenant_id="tenant-a"),
        ),
    ]

    print("| Operation | Avg Latency (µs/op) | Throughput (ops/sec) |")
    print("|---|---:|---:|")
    for label, us_op, ops_sec in results:
        print(f"| {label} | {us_op:.2f} µs | {ops_sec:,.0f} |")


if __name__ == "__main__":
    main()
