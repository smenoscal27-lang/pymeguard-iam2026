# PymeGuard IAM

Gestor de Identidad y Accesos (IAM) ligero para Pymes, diseñado con enfoque de ciberseguridad defensiva, arquitectura modular en FastAPI + SQLAlchemy 2.0 + SQLite, hashing Argon2id, tokens JWT con rotación y control de acceso basado en roles (RBAC).

---

## Estructura del Proyecto (Fase 1)

```text
pymeguard-iam/
├── backend/
│   ├── app/
│   │   ├── main.py              # Entrada FastAPI, CORS, cabeceras seguras y healthcheck
│   │   ├── config.py            # Variables de entorno (.env), secretos, TTLs de tokens
│   │   ├── database.py          # Conexión SQLite (SQLAlchemy 2.0) y creación de tablas
│   │   ├── models.py            # Modelos ORM completos (listos para Fases 1-5)
│   │   ├── schemas.py           # Esquemas Pydantic v2 y política de contraseñas
│   │   ├── security.py          # Argon2id, HMAC-SHA256 y JWT access/refresh
│   │   ├── dependencies.py      # get_current_user (token_version) y require_roles RBAC
│   │   ├── audit.py             # Servicio de auditoría inmutable con cadena SHA-256
│   │   ├── routers/
│   │   │   ├── auth.py          # /auth/login, /auth/refresh, /auth/logout, /auth/me, /auth/change-password
│   │   │   ├── totp.py          # /auth/2fa/setup, /auth/2fa/verify, /auth/login/2fa, /auth/2fa/disable
│   │   │   ├── portal.py        # /portal/apps, /sso/launch/{app_slug}, /sso/exchange, /apps
│   │   │   ├── audit.py         # /audit/logs, /audit/verify, /audit/export (solo lectura)
│   │   │   └── users.py         # /users (CRUD, rol, 2FA, /offboard y /reactivate)
│   ├── tests/
│   │   └── test_phase1.py       # Suite automatizada de verificación de Fase 1
│   ├── test_phase2.py           # Suite automatizada de verificación de Fase 2 (2FA TOTP)
│   ├── test_phase3.py           # Suite automatizada de verificación de Fase 3 (Portal y SSO)
│   ├── test_phase4.py           # Suite automatizada de verificación de Fase 4 (Offboarding y SHA-256)
│   ├── seed.py                  # Script idempotente con roles, apps demo y usuarios
│   ├── requirements.txt
│   └── .env.example
├── frontend/                    # Frontend web desacoplado (HTML5 + CSS3 + JS Vanilla)
│   ├── index.html               # SPA principal (Login, 2FA y Panel corporativo)
│   ├── app-viewer.html          # Simulador de app destino para pruebas SSO
│   ├── css/styles.css           # Sistema de diseño minimalista light/dark
│   └── js/                      # config.js, api.js, ui.js, app.js
├── docs/                        # Documentación, manual de uso, guion de defensa y evidencias
│   ├── CREDENCIALES_DE_PRUEBA.md
│   ├── GUION_DEFENSA_TECNICA.md
│   ├── LOGS_AUDITORIA_MUESTRA.csv
│   ├── LOGS_AUDITORIA_MUESTRA.json
│   ├── MANUAL_DE_USO.md
│   └── TLS_1_3.md
└── scripts/                     # Scripts de arranque, TLS local y empaquetado
    ├── README_SCRIPTS.md
    ├── empaquetar_zip.ps1
    ├── generar_cert_tls.py
    ├── iniciar_https.ps1
    └── iniciar_todo.ps1
```

---

## Instalación y Configuración

### 1. Crear entorno virtual e instalar dependencias

Desde PowerShell en `pymeguard-iam/backend`:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configurar variables de entorno (`.env`)

Copia la plantilla `.env.example` a `.env` y genera un secreto criptográfico robusto para `JWT_SECRET_KEY`:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

Pega el valor generado en `JWT_SECRET_KEY=` dentro de `backend\.env`.

### 3. Sembrar la base de datos SQLite

Ejecuta el script idempotente `seed.py`:

```powershell
python seed.py
```

Esto crea `pymeguard.db` e inserta los 5 roles (`admin`, `gerente`, `contador`, `auditor`, `empleado`), 4 aplicaciones demo bajo principio de mínimo privilegio y 5 usuarios de prueba.

### 4. Ejecutar el servidor FastAPI

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Documentación interactiva Swagger UI: `http://127.0.0.1:8000/docs`
- Healthcheck: `http://127.0.0.1:8000/health`

---

## Credenciales de Prueba (Desarrollo Local)

> **Advertencia de seguridad:** Estas cuentas y contraseñas son únicamente para entorno de desarrollo y pruebas locales. Cámbialas o desactívalas antes de cualquier despliegue real.

| Rol | Nivel | Correo | Contraseña |
| --- | :---: | --- | --- |
| `admin` | 100 | `admin@pymeguard.com` | `Admin#Pyme2026!` |
| `gerente` | 80 | `gerente@pymeguard.com` | `Gerente$Pyme2026!` |
| `contador` | 60 | `contador@pymeguard.com` | `Contador%Pyme2026!` |
| `auditor` | 50 | `auditor@pymeguard.com` | `Auditor&Pyme2026!` |
| `empleado` | 20 | `empleado@pymeguard.com` | `Empleado*Pyme2026!` |

---

## Verificación Automatizada

Con el entorno virtual activado en `backend/`:

```powershell
pytest -v
```

---

## Guía Rápida de 2FA (TOTP - Fase 2)

Los usuarios creados por `seed.py` inician con `totp_enabled=false` para facilitar pruebas directas, y pueden activar su segundo factor en cualquier momento:

1. **Enrolamiento opcional (usuario autenticado):**
   - Inicia sesión en `POST /auth/login` para obtener tu `access_token`.
   - Llama a `POST /auth/2fa/setup` con `Authorization: Bearer <access_token>` para recibir la imagen QR (`qr_code_data_url`), la URI `otpauth://` y los 8 códigos de respaldo de un solo uso.
   - Escanea el QR con Google Authenticator (u otra app TOTP RFC 6238) y confirma el primer código de 6 dígitos en `POST /auth/2fa/verify`.
2. **Inicio de sesión con 2FA:**
   - `POST /auth/login` devolverá `requires_2fa: true` y un `challenge_token` (válido por 5 minutos).
   - Completa la sesión enviando `{ "challenge_token": "...", "code": "123456" }` (o uno de tus códigos de respaldo) a `POST /auth/login/2fa`.
3. **Política obligatoria y recuperación (solo `admin`):**
   - Exigir 2FA a un usuario: `PATCH /users/{user_id}/2fa-policy` con `{ "totp_required": true }`. En su próximo login recibirá `requires_2fa_setup: true` y un `setup_token` (10 min) para completar `/auth/2fa/setup` y `/auth/2fa/verify`.
   - Restablecer dispositivo perdido: `PATCH /users/{user_id}/2fa-policy` con `{ "reset_2fa": true }`.

---

## Portal de Aplicaciones y SSO (Fase 3)

- `GET /portal/apps`: lista únicamente las aplicaciones activas autorizadas para el rol del usuario autenticado.
- `POST /sso/launch/{app_slug}`: genera un ticket JWT de un solo uso (`sso_token`, TTL 60 segundos, audiencia `aud=app_slug`) y devuelve `redirect_url`.
- `POST /sso/exchange`: consume el ticket SSO verificando firma, audiencia, vigencia, un solo uso (`sso_tickets.used`) y estado activo del usuario/rol.
- `GET /apps` y `PUT /apps/{app_id}/roles`: permiten consultar y administrar la matriz de acceso en `role_apps`.

---

## Offboarding Express y Auditoría Inmutable (Fase 4)

- `POST /users/{user_id}/offboard` (solo `admin`): revoca de forma atómica cuenta (`is_active=false`), access tokens (`token_version += 1`), refresh tokens activos y tickets SSO pendientes.
- `POST /users/{user_id}/reactivate` (solo `admin`): reactiva la cuenta y registra `user.reactivated`.
- `GET /audit/logs` (`admin`, `auditor`): consulta paginada y filtrada de eventos encadenados con SHA-256.
- `GET /audit/verify` (`admin`, `auditor`): verifica la integridad criptográfica de toda la cadena en `audit_logs`.
- `GET /audit/export?format=csv|json` (`admin`, `auditor`): descarga evidencias en CSV o JSON.

---

## Frontend Web Desacoplado (Fase 5)

En una segunda terminal PowerShell desde `pymeguard-iam\frontend`:

```powershell
cd frontend
python -m http.server 5500
```

Luego abre `http://127.0.0.1:5500/index.html` en tu navegador (con el backend ejecutándose en `http://127.0.0.1:8000`).




