# Guion de Defensa Técnica — PymeGuard IAM (5–7 minutos)

**Objetivo:** Demostrar en vivo que PymeGuard IAM resuelve la gestión de identidades, control de accesos y trazabilidad en Pymes cumpliendo principios de ciberseguridad defensiva.

---

## Estructura cronometrada

### 0:00 – 1:00 | El problema y la propuesta de valor
- **Problema real en Pymes:** Contraseñas compartidas por WhatsApp/Excel, empleados con acceso a software que no les corresponde, ausencia de 2FA, y cuando alguien renuncia o es despedido sus sesiones siguen abiertas en correo o apps durante días.
- **Solución — PymeGuard IAM:** Gestor de Identidad y Accesos ligero (FastAPI + SQLite + Frontend desacoplado) con 5 pilares:
  1. Contraseñas robustas con Argon2id y JWT cortos (15 min) con rotación de *refresh tokens*.
  2. RBAC de mínimo privilegio con 5 roles jerárquicos.
  3. Segundo factor 2FA TOTP (RFC 6238) con secreto cifrado en reposo y códigos de respaldo.
  4. Portal SSO básico con tickets de un solo uso (60s) y validación de audiencia.
  5. **Offboarding Express en 1 clic** + **Bitácora Inmutable encadenada con SHA-256**.

### 1:00 – 2:15 | Arquitectura y decisiones de seguridad
- **Capas desacopladas:** Frontend estático (`HTML/CSS/JS vanilla` sin dependencias npm) comunicándose por REST + CORS restringido con FastAPI.
- **Hashing y Cifrado:** Argon2id (`argon2-cffi`, respuesta ~0.19s con hash ficticio anti-enumeración por tiempo); secretos TOTP cifrados con **Fernet** y clave derivada vía **HKDF-SHA256** desde `.env`.
- **Control de sesión en tiempo real (`token_version`):** `get_current_user` no confía solo en la firma del JWT; valida `is_active` y `tv == users.token_version` en SQLite, logrando revocación instantánea.
- **Inmutabilidad de auditoría:** No existen endpoints `PUT/PATCH/DELETE` en `/audit/*`; cada evento encadena `prev_hash` -> `current_hash` con `SHA-256` canónico.

### 2:15 – 5:30 | Demostración en vivo (guion paso a paso)

1. **RBAC y Mínimo Privilegio (0:40):**
   - Abrir `http://127.0.0.1:5500/index.html` e ingresar con **Empleado** desde el acordeón demo.
   - Mostrar que en el menú lateral no ve *Usuarios* ni *Auditoría*, y en **Portal de Servicios** solo aparece `Nube Corporativa`.
2. **SSO y Protección contra Replay (0:50):**
   - En el portal, pulsar **Abrir aplicación** en `Nube Corporativa`.
   - En `app-viewer.html`, mostrar la identidad SSO verificada y pulsar **"Probar ataque replay (reusar ticket)"** -> resaltar el bloqueo inmediato `HTTP 401: Ticket SSO ya utilizado`.
3. **2FA TOTP en Mi Seguridad (0:45):**
   - Ir a **Mi Seguridad** -> **Activar 2FA (TOTP)** (mostrar el QR generado dinámicamente, clave manual y 8 códigos de respaldo de un solo uso; o mostrar login con un usuario que ya tenga 2FA/política obligatoria).
4. **Offboarding Express en 2 ventanas (0:50):**
   - Dejar abierta la sesión del empleado en una pestaña/ventana incógnito.
   - En la ventana principal entrar como **Admin**, ir a **Usuarios y RBAC** y pulsar el botón rojo **Offboarding Express** sobre el empleado.
   - Mostrar el resumen atómico (`refresh_tokens_revoked`, `sso_tickets_revoked`, `token_version`).
   - Volver a la ventana del empleado y hacer clic en cualquier opción -> aparece al instante: *"Tu sesión fue revocada o expiró. Inicia sesión nuevamente."*
5. **Auditoría Inmutable SHA-256 (0:45):**
   - Como **Admin** o **Auditor**, entrar a **Auditoría Inmutable**.
   - Mostrar los eventos recién generados (`sso.launched`, `sso.exchanged`, `user.offboarded`).
   - Pulsar **"Verificar integridad SHA-256"** -> banner verde confirmando cadena íntegra.
   - Exportar evidencias en **CSV** / **JSON**. *(Opcional si el jurado lo pide: ejecutar un `UPDATE` manual en SQLite y volver a verificar para mostrar el banner rojo señalando el `broken_at_id` exacto).*

### 5:30 – 6:30 | Cierre
- Resaltar que la solución está respaldada por **26 pruebas automatizadas (`pytest`)** cubriendo RBAC, rotación de tokens, replay 2FA/SSO, offboarding atómico y detección de manipulación SHA-256.

---

## 5 Preguntas típicas del tribunal y respuestas directas

1. **¿Por qué usar SQLite en vez de PostgreSQL y qué pasa si PymeGuard escala?**
   - Para una Pyme (10–200 empleados), SQLite en modo `WAL` y `PRAGMA foreign_keys=ON` ofrece cero costo de infraestructura, respaldos simples en un solo archivo y latencia sub-milisegundo. Como usamos **SQLAlchemy 2.0 ORM**, migrar a PostgreSQL solo requiere cambiar `DATABASE_URL` en `.env` sin reescribir la lógica de negocio.

2. **Si un JWT es *stateless*, ¿cómo logran revocar el acceso al instante en Offboarding Express sin esperar 15 minutos?**
   - Usamos un enfoque híbrido ligero: el `access_token` dura solo 15 minutos e incluye el claim `tv` (*token version*). La dependencia `get_current_user` verifica `tv == users.token_version` e `is_active == True` en base de datos. Al pulsar Offboarding Express incrementamos `token_version`, revocamos los *refresh tokens* y anulamos tickets SSO pendientes en una sola transacción atómica.

3. **¿Cómo protegen los secretos TOTP y los *refresh tokens* si alguien roba una copia de la base de datos SQLite?**
   - Las contraseñas usan **Argon2id** con salt aleatorio; los *refresh tokens* y códigos de respaldo se almacenan como digests **HMAC-SHA256** (verificados con `hmac.compare_digest`); y `users.totp_secret` se cifra en reposo con **Fernet** cuya clave se deriva mediante **HKDF-SHA256** desde el secreto del servidor en `.env`, nunca en texto plano.

4. **¿Qué impide que un atacante capture el `sso_token` de la URL y lo reutilice o lo use en otra app?**
   - Tres controles combinados: (1) TTL muy corto de 60 segundos; (2) validación estricta de audiencia (`aud == app_slug`); y (3) registro de cada `jti` en `sso_tickets`, que se marca `used=True` tras el primer canje en `/sso/exchange`, devolviendo `401` ante cualquier intento de replay.

5. **¿Qué ocurre si un administrador malicioso modifica directamente la tabla `audit_logs` en SQLite?**
   - Aunque no existen endpoints de edición o borrado en la API, si alguien altera cualquier campo (`action`, `actor_id`, `timestamp`, `details`) directamente en SQLite, su hash `SHA-256` canónico deja de coincidir con `current_hash` y con el `prev_hash` de la fila siguiente. Al ejecutar `GET /audit/verify`, `verify_audit_chain` detecta la discrepancia y reporta exactamente el `broken_at_id`.
