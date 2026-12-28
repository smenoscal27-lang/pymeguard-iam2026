"""Benchmark de concurrencia para PymeGuard IAM (20 peticiones simultáneas por endpoint).

Mide p50, p95, máximo (en milisegundos) y % de éxito sobre:
- GET /health
- POST /auth/login
- GET /portal/apps
- GET /audit/logs

Uso:
  python scripts/benchmark_api.py --base-url http://127.0.0.1:8000
"""

import argparse
import asyncio
import math
import statistics
import time
from typing import Any

import httpx


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = max(0, min(len(sorted_values) - 1, math.ceil(pct * len(sorted_values)) - 1))
    return sorted_values[idx]


async def _measure_one(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    **kwargs: Any,
) -> tuple[bool, float]:
    t0 = time.perf_counter()
    try:
        resp = await client.request(method, url, **kwargs)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status_code == 200, elapsed_ms
    except Exception:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return False, elapsed_ms


async def benchmark_endpoint(
    client: httpx.AsyncClient,
    label: str,
    concurrency: int,
    method: str,
    url: str,
    **kwargs: Any,
) -> dict[str, Any]:
    tasks = [_measure_one(client, method, url, **kwargs) for _ in range(concurrency)]
    results = await asyncio.gather(*tasks)

    success_count = sum(1 for ok, _ in results if ok)
    latencies = sorted(ms for _, ms in results)
    return {
        "endpoint": label,
        "concurrency": concurrency,
        "success_pct": round((success_count / concurrency) * 100.0, 1),
        "p50_ms": round(statistics.median(latencies), 2),
        "p95_ms": round(_percentile(latencies, 0.95), 2),
        "max_ms": round(max(latencies), 2),
    }


async def run_benchmark(base_url: str, concurrency: int) -> list[dict[str, Any]]:
    async with httpx.AsyncClient(base_url=base_url, timeout=15.0) as client:
        # Obtiene token de admin para endpoints autenticados
        login_resp = await client.post(
            "/auth/login",
            json={"email": "admin@pymeguard.com", "password": "Admin#Pyme2026!"},
        )
        login_resp.raise_for_status()
        admin_token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {admin_token}"}

        results = []
        results.append(
            await benchmark_endpoint(client, "GET /health", concurrency, "GET", "/health")
        )
        results.append(
            await benchmark_endpoint(
                client,
                "POST /auth/login",
                concurrency,
                "POST",
                "/auth/login",
                json={"email": "admin@pymeguard.com", "password": "Admin#Pyme2026!"},
            )
        )
        results.append(
            await benchmark_endpoint(
                client,
                "GET /portal/apps",
                concurrency,
                "GET",
                "/portal/apps",
                headers=headers,
            )
        )
        results.append(
            await benchmark_endpoint(
                client,
                "GET /audit/logs",
                concurrency,
                "GET",
                "/audit/logs?limit=50",
                headers=headers,
            )
        )
        return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark concurrente PymeGuard IAM")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--concurrency", type=int, default=20)
    args = parser.parse_args()

    rows = asyncio.run(run_benchmark(args.base_url, args.concurrency))
    print("=" * 78)
    print(f"PymeGuard IAM - Benchmark de Concurrencia ({args.concurrency} peticiones simultáneas)")
    print("=" * 78)
    print(f"{'Endpoint':<22} {'Éxito':>8} {'p50 (ms)':>12} {'p95 (ms)':>12} {'Máx (ms)':>12}")
    print("-" * 78)
    for r in rows:
        print(
            f"{r['endpoint']:<22} "
            f"{r['success_pct']:>7.1f}% "
            f"{r['p50_ms']:>12.2f} "
            f"{r['p95_ms']:>12.2f} "
            f"{r['max_ms']:>12.2f}"
        )
    print("=" * 78)


if __name__ == "__main__":
    main()
