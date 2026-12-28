# PymeGuard IAM

![Python 3.12](https://img.shields.io/badge/Python-3.12-0a0a0a?style=flat-square)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-0a0a0a?style=flat-square)
![SQLite WAL](https://img.shields.io/badge/SQLite-WAL%20%2B%20SQLAlchemy%202.0-0a0a0a?style=flat-square)
![Argon2id](https://img.shields.io/badge/Hashing-Argon2id-0a0a0a?style=flat-square)
![2FA TOTP](https://img.shields.io/badge/2FA-TOTP%20RFC%206238-0a0a0a?style=flat-square)
![Auditoria SHA-256](https://img.shields.io/badge/Auditor%C3%ADa-SHA--256%20Inmutable-0a0a0a?style=flat-square)

**PymeGuard IAM** es un Gestor de Identidad y Accesos (IAM) ligero diseñado para pequeñas y medianas empresas (Pymes). Resuelve problemas críticos de ciberseguridad cotidiana —contraseñas débiles o compartidas, exceso de privilegios, ausencia de segundo factor, demoras al revocar cuentas en bajas laborales y falta de trazabilidad— mediante una arquitectura modular en **FastAPI + SQLite** y un **frontend web desacoplado** de alto contraste en blanco y negro.

---

## Funcionalidades implementadas

- **Control de Acceso Basado en Roles (RBAC):** 5 roles jerárquicos bajo principio de mínimo privilegio (`admin` = 100, `gerente` = 80, `contador` = 60, `auditor` = 50, `empleado` = 20).
- **Autenticación segura y endurecida:**
  - Hashing **Argon2id** (`argon2-cffi`) con política robusta de contraseñas y verificación en tiempo constante con hash ficticio anti-enumeración.
  - **JWT HS256** de corta duración (15 min) con `token_version` (`tv`) verificado en base de datos en cada petición.
  - **Refresh tokens** (7 días) almacenados como digest HMAC-SHA256 con rotación obligatoria y detección de reutilización.
  - **Rate limiter en memoria** para `/auth/login` y `/auth/login/2fa` (HTTP `429` + `Retry-After` tras 5 intentos fallidos consecutivos en 60 s) y cabeceras defensivas (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy: no-referrer`, `HSTS` en HTTPS).
- **Segundo Factor 2FA TOTP (RFC 6238):**
  - Compatible con Google Authenticator mediante QR PNG (`base64`) y clave manual.
  - Secreto `totp_secret` cifrado en reposo con **Fernet** y clave derivada por **HKDF-SHA256**.
  - 8 códigos de respaldo de un solo uso almacenados con HMAC-SHA256 y política `totp_required` administrable (incluyendo restablecimiento por pérdida de dispositivo).
- **Portal de Servicios y SSO básico:**
  - Muestra únicamente aplicaciones autorizadas al rol del usuario (`role_apps`).
  - Emisión de tickets SSO firmados (`type="sso_ticket"`, TTL 60 s, audiencia `aud` vinculada a `app_slug`, `jti` de un solo uso en `sso_tickets`) con validación en `POST /sso/exchange` y simulador interactivo `app-viewer.html` con prueba anti-replay.
- **Offboarding Express en un clic (`POST /users/{id}/offboard`):**
  - En una única transacción atómica desactiva la cuenta (`is_active=false`), incrementa `token_version`, revoca todos los `refresh_tokens` activos, invalida `sso_tickets` pendientes y registra `user.offboarded`.
- **Bitácora de Auditoría Inmutable SHA-256:**
  - API estrictamente de solo lectura (`GET /audit/logs`, `/audit/verify`, `/audit/export`), sin endpoints `PUT/PATCH/DELETE`.
  - Cadena criptográfica `prev_hash` -> `current_hash` desde `GENESIS_HASH`, detección de alteraciones indicando `broken_at_id`, redacción automática de secretos y exportación descargable en CSV y JSON.
- **Frontend web desacoplado y soporte TLS 1.3:**
  - Interfaz minimalista en blanco y negro (HTML5 + CSS3 + JS vanilla modular, sin paso de compilación) con modo claro/oscuro, *debounce* de búsqueda y cierre de modales con `Escape`.
  - Scripts para certificado TLS local (`cryptography`) y guías de producción TLS 1.3 + HSTS con Caddy y Nginx.

---

## Estructura del proyecto

```text
pymeguard-iam/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py              # Entrada FastAPI, CORS, cabeceras seguras y /health
│   │   ├── config.py            # Configuración validada (.env, TTLs, rate limit, CORS)
│   │   ├── database.py          # Conexión SQLite (WAL, foreign_keys=ON) e índices
│   │   ├── models.py            # Modelos ORM (Role, User, RefreshToken, App, SSOTicket, TotpBackupCode, AuditLog)
│   │   ├── schemas.py           # Esquemas Pydantic v2 y política de contraseñas
│   │   ├── security.py          # Argon2id, Fernet/HKDF, HMAC-SHA256 y JWT HS256
│   │   ├── rate_limiter.py      # Limitador en memoria contra fuerza bruta
│   │   ├── audit.py             # Servicio inmutable de cadena SHA-256 y verificación
│   │   ├── dependencies.py      # get_current_user (token_version) y require_roles RBAC
│   │   └── routers/
│   │       ├── __init__.py
│   │       ├── auth.py          # Login, refresh rotation, logout, /me y change-password
│   │       ├── totp.py          # Setup QR, verify, login/2fa y disable 2FA
│   │       ├── portal.py        # /portal/apps, /sso/launch, /sso/exchange y /apps
│   │       ├── audit.py         # /audit/logs, /audit/verify y /audit/export (CSV/JSON)
│   │       └── users.py         # CRUD, cambio de rol, política 2FA, /offboard y /reactivate
│   ├── tests/
│   │   └── test_phase1.py       # Pruebas de autenticación base, JWT y RBAC
│   ├── test_phase2.py           # Pruebas de 2FA TOTP, códigos de respaldo y reset
│   ├── test_phase3.py           # Pruebas de Portal SSO, audiencia y anti-replay
│   ├── test_phase4.py           # Pruebas de Offboarding Express y auditoría SHA-256
│   ├── test_hardening.py        # Pruebas de rate limiting 429 y cabeceras HTTP
│   ├── pytest.ini               # Configuración de pytest (0 warnings)
│   ├── seed.py                  # Script idempotente con roles, apps y usuarios demo
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── index.html               # SPA principal (Login, 2FA y Workspace)
│   ├── app-viewer.html          # Simulador de app corporativa destino para SSO
│   ├── css/
│   │   └── styles.css           # Sistema de diseño B&N de alto contraste (light/dark)
│   └── js/
│       ├── config.js            # API_BASE_URL configurable en un solo lugar
│       ├── api.js               # Cliente fetch con Bearer, refresh mutex y manejo 401
│       ├── ui.js                # Toasts, modales, debounce, escapeHtml y tema
│       └── app.js               # Controlador de vistas y eventos
├── docs/
│   ├── BENCHMARK_CONCURRENCIA.md
│   ├── CREDENCIALES_DE_PRUEBA.md
│   ├── GUION_DEFENSA_TECNICA.md
│   ├── LOGS_AUDITORIA_MUESTRA.csv
│   ├── LOGS_AUDITORIA_MUESTRA.json
│   ├── MANUAL_DE_USO.md
│   └── TLS_1_3.md
├── scripts/
│   ├── README_SCRIPTS.md
│   ├── benchmark_api.py         # Benchmark concurrente (asyncio + httpx)
│   ├── empaquetar_zip.ps1       # Empaquetado limpio en dist/PymeGuard-IAM-Entrega.zip
│   ├── generar_cert_tls.py      # Certificado TLS autofirmado local con cryptography
│   ├── iniciar_https.ps1        # Arranque del backend con HTTPS local
│   └── iniciar_todo.ps1         # Arranque en 1 clic (Backend + Frontend + navegador)
├── .gitignore
└── README.md
```

---

## Inicio rápido en 1 clic (Windows PowerShell)

### 1. Preparación única del entorno virtual

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..
```

### 2. Arranque automático (`iniciar_todo.ps1`)

```powershell
.\scripts\iniciar_todo.ps1
```

Este script verifica `.venv`, crea `backend\.env` con un secreto aleatorio si no existe, siembra `backend\pymeguard.db` ejecutando `seed.py` si hace falta, abre dos ventanas PowerShell (Backend en `http://127.0.0.1:8000` y Frontend en `http://127.0.0.1:5500`) y abre el navegador automáticamente en `http://127.0.0.1:5500/index.html`.

### Opción manual (2 terminales PowerShell)

**Terminal 1 — Backend FastAPI:**
```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — Frontend estático:**
```powershell
cd frontend
..\backend\.venv\Scripts\python.exe -m http.server 5500 --bind 127.0.0.1
```

### Opción HTTPS local (TLS)

```powershell
.\scripts\iniciar_https.ps1
```
Al usar HTTPS local, cambia `API_BASE_URL` a `"https://127.0.0.1:8000"` en [frontend/js/config.js](frontend/js/config.js). Consulta el detalle completo y la configuración recomendada de producción (Caddy / Nginx forzando `TLSv1.3` + HSTS) en [docs/TLS_1_3.md](docs/TLS_1_3.md).

---

## Credenciales de prueba (solo entorno local/demo)

> **Advertencia:** Estas cuentas existen únicamente para pruebas locales y demostración. En producción deben rotarse en el primer ingreso. Ver matriz completa de permisos y apps en [docs/CREDENCIALES_DE_PRUEBA.md](docs/CREDENCIALES_DE_PRUEBA.md).

| Rol | Nivel | Correo | Contraseña |
| --- | :---: | --- | --- |
| `admin` | 100 | `admin@pymeguard.com` | `Admin#Pyme2026!` |
| `gerente` | 80 | `gerente@pymeguard.com` | `Gerente$Pyme2026!` |
| `contador` | 60 | `contador@pymeguard.com` | `Contador%Pyme2026!` |
| `auditor` | 50 | `auditor@pymeguard.com` | `Auditor&Pyme2026!` |
| `empleado` | 20 | `empleado@pymeguard.com` | `Empleado*Pyme2026!` |

---

## Pruebas y rendimiento

### Suite automatizada (`pytest`)

Desde `backend/`:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Resultado verificado: **`30 passed in 9.53s`** (**0 fallos y 0 warnings**) cubriendo `tests/test_phase1.py`, `test_phase2.py`, `test_phase3.py`, `test_phase4.py` y `test_hardening.py`.

### Benchmark de concurrencia (20 peticiones simultáneas)

Ejecutado con [scripts/benchmark_api.py](scripts/benchmark_api.py) sobre Uvicorn + SQLite WAL (reporte completo en [docs/BENCHMARK_CONCURRENCIA.md](docs/BENCHMARK_CONCURRENCIA.md)):

| Endpoint | Éxito | p50 (ms) | p95 (ms) | Máximo (ms) |
| --- | :---: | ---: | ---: | ---: |
| `GET /health` | 100.0% | 46.26 | 54.74 | 55.70 |
| `POST /auth/login` | 100.0% | 254.75 | 316.89 | 332.86 |
| `GET /portal/apps` | 100.0% | 33.79 | 47.10 | 47.21 |
| `GET /audit/logs` | 100.0% | 34.11 | 50.52 | 51.52 |

---

## Entregables y documentación

- [Manual de Uso](docs/MANUAL_DE_USO.md)
- [Guion de Defensa Técnica](docs/GUION_DEFENSA_TECNICA.md)
- [Credenciales de Prueba](docs/CREDENCIALES_DE_PRUEBA.md)
- [Arquitectura TLS 1.3](docs/TLS_1_3.md)
- [Benchmark de Concurrencia](docs/BENCHMARK_CONCURRENCIA.md)
- Evidencias reales de auditoría SHA-256: [CSV](docs/LOGS_AUDITORIA_MUESTRA.csv) | [JSON](docs/LOGS_AUDITORIA_MUESTRA.json)
- Guía de scripts operativos: [scripts/README_SCRIPTS.md](scripts/README_SCRIPTS.md)

Para generar un paquete limpio de entrega (`dist/PymeGuard-IAM-Entrega.zip`, excluyendo `.venv/`, `.env`, `certs/`, cachés y archivos temporales SQLite):

```powershell
.\scripts\empaquetar_zip.ps1
```

---

## Nota sobre GitHub Pages

GitHub Pages únicamente sirve contenido estático (`frontend/`) y **no puede ejecutar Python ni el servidor FastAPI**. Para utilizar la aplicación completa (autenticación, 2FA, SSO, Offboarding y auditoría SHA-256), es necesario ejecutar el backend en local o desplegarlo en un servidor Python compatible.
