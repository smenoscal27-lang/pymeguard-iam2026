# Scripts de Operación y Despliegue Local (`scripts/`)

| Script | Propósito | Cómo ejecutar |
| --- | --- | --- |
| `iniciar_todo.ps1` | Verifica `.venv`, `.env` y `pymeguard.db` (ejecuta `seed.py` si falta), levanta Backend (`:8000`) y Frontend (`:5500`) en dos ventanas y abre el navegador. | `.\scripts\iniciar_todo.ps1` |
| `generar_cert_tls.py` | Genera certificado autofirmado (`certs/localhost.pem` y `certs/localhost-key.pem`) con SAN para `localhost` y `127.0.0.1` usando `cryptography`. | `.\backend\.venv\Scripts\python.exe .\scripts\generar_cert_tls.py` |
| `iniciar_https.ps1` | Levanta FastAPI/Uvicorn sobre HTTPS (`https://127.0.0.1:8000`) usando los certificados generados. | `.\scripts\iniciar_https.ps1` |
| `benchmark_api.py` | Ejecuta 20 peticiones concurrentes por endpoint y reporta p50, p95, máximo y % éxito. | `.\backend\.venv\Scripts\python.exe .\scripts\benchmark_api.py` |
| `empaquetar_zip.ps1` | Genera `dist\PymeGuard-IAM-Entrega.zip` excluyendo `.venv`, `.env`, `certs/`, cachés y archivos temporales SQLite. | `.\scripts\empaquetar_zip.ps1` |

> Si PowerShell bloquea la ejecución de scripts locales en tu equipo, ejecuta primero en la sesión actual:
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
