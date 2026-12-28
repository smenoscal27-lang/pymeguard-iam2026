# Benchmark de Concurrencia — PymeGuard IAM

Resultado obtenido con [`scripts/benchmark_api.py`](../scripts/benchmark_api.py) ejecutando **20 peticiones simultáneas** (`asyncio` + `httpx.AsyncClient`) sobre Uvicorn + SQLite (`journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, índices en tablas clave).

| Endpoint | Éxito | p50 (ms) | p95 (ms) | Máximo (ms) | Cumplimiento (< 1000 ms) |
| --- | :---: | ---: | ---: | ---: | :---: |
| `GET /health` | 100.0% | 46.26 | 54.74 | 55.70 | Cumple |
| `POST /auth/login` | 100.0% | 254.75 | 316.89 | 332.86 | Cumple |
| `GET /portal/apps` | 100.0% | 33.79 | 47.10 | 47.21 | Cumple |
| `GET /audit/logs` | 100.0% | 34.11 | 50.52 | 51.52 | Cumple |
