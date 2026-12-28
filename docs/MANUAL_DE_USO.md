# Manual de Uso — PymeGuard IAM

**Sistema Ligero de Gestión de Identidades y Accesos para Pymes**

---

## 1. Introducción y requisitos de instalación

**PymeGuard IAM** permite a una pequeña o mediana empresa centralizar quién entra a sus aplicaciones, proteger las cuentas con verificación en dos pasos (2FA), dar de baja a un colaborador en un clic (*Offboarding Express*) y conservar un registro verificable de todo lo que ocurre en el sistema.

### Requisitos mínimos
- Computador con Windows 10/11 (o Linux/macOS).
- Python 3.12 instalado.
- Navegador web moderno (Chrome, Edge o Firefox) y opcionalmente la app **Google Authenticator** en el teléfono para probar el 2FA.

### Instalación y arranque en 3 pasos sencillos

1. **Preparar el entorno (solo la primera vez):**
   Abre PowerShell en la carpeta `backend/` y ejecuta:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. **Arrancar todo en un paso:**
   Desde la carpeta raíz del proyecto ejecuta:
   ```powershell
   .\scripts\iniciar_todo.ps1
   ```
   Este script crea automáticamente la configuración `.env`, siembra los usuarios iniciales si aún no existen, abre el servidor y lanza el portal en tu navegador (`http://127.0.0.1:5500/index.html`).
3. **Ingresar al sistema:**
   Usa tu correo y contraseña corporativa o despliega la sección **"Credenciales de prueba (demo)"** en la pantalla de inicio para rellenar un usuario de prueba.

`[INSERTAR CAPTURA: Pantalla de inicio de sesión con acordeón de credenciales demo y toggle de modo oscuro]`

---

## 2. Manual del Empleado

### 2.1 Iniciar sesión y acceder al Portal de Servicios (SSO)
1. Ingresa tu correo y contraseña y haz clic en **Iniciar sesión**.
2. En el menú izquierdo verás **Portal de Servicios**. Allí solo aparecerán las aplicaciones autorizadas para tu cargo (por ejemplo, un empleado verá únicamente *Nube Corporativa*).
3. Haz clic en **Abrir aplicación**. Se abrirá una nueva pestaña conectada automáticamente mediante un pase temporal único (ticket SSO) sin pedir tu contraseña otra vez.

`[INSERTAR CAPTURA: Portal de Servicios mostrando únicamente las aplicaciones autorizadas para el rol]`

### 2.2 Activar el segundo factor de seguridad (2FA con Google Authenticator)
1. En el menú izquierdo, entra a **Mi Seguridad**.
2. Haz clic en **Activar 2FA (TOTP)**.
3. Abre **Google Authenticator** en tu celular, elige *Escanear un código QR* y apunta al código que aparece en pantalla.
4. **Muy importante:** Haz clic en **Copiar** para guardar tus **8 códigos de respaldo** en un lugar seguro. Cada código sirve una sola vez si llegas a perder tu teléfono.
5. Escribe el código de 6 dígitos que muestra tu celular y pulsa **Verificar y activar**.

`[INSERTAR CAPTURA: Ventana modal de configuración 2FA con código QR y los 8 códigos de respaldo]`

> Si tu administrador marcó tu cuenta como **"2FA obligatorio"**, el sistema te guiará automáticamente por este mismo asistente la próxima vez que inicies sesión.

### 2.3 Cambiar tu contraseña
1. Ve a **Mi Seguridad** -> tarjeta **Cambiar contraseña**.
2. Escribe tu contraseña actual y tu nueva contraseña. Verás un listado con indicadores verdes que confirman en tiempo real que cumple los requisitos (mínimo 8 caracteres, mayúscula, minúscula, número, símbolo y sin espacios).
3. Al guardar, el sistema cerrará tu sesión actual por seguridad para que ingreses con la nueva clave.

---

## 3. Manual del Administrador y del Auditor

### 3.1 Gestión de Usuarios y Roles (RBAC)
1. Entra en **Usuarios y RBAC** en el menú lateral.
2. Usa la barra superior para buscar por nombre/correo o filtrar por rol y estado (*Activos* / *Desactivados*).
3. *(Solo Administrador)* Haz clic en **+ Nuevo usuario** para crear cuentas o en **Editar** para cambiar el nombre, correo o rol de un colaborador.
   - Al cambiar el rol de un usuario, sus sesiones anteriores caducan al instante para que adopte los nuevos permisos sin demoras.

`[INSERTAR CAPTURA: Tabla de Usuarios y RBAC con filtros y botones de acción]`

### 3.2 Política 2FA obligatoria y recuperación de teléfono perdido
- En la columna **2FA** de la tabla de usuarios, el administrador puede activar la casilla **Obligatorio** para exigir 2FA a roles críticos (como *Contador* o *Gerente*).
- Si un colaborador pierde su teléfono, el administrador hace clic en **Resetear 2FA** y confirma la acción. Esto elimina la vinculación anterior, cierra sus sesiones activas y le permite volver a configurar su nuevo celular.

### 3.3 Offboarding Express (baja de emergencia en 1 clic)
Cuando un colaborador sale de la empresa o se detecta compromiso de cuenta:
1. Localiza al usuario en **Usuarios y RBAC** y pulsa el botón rojo **Offboarding Express**.
2. Lee la confirmación y pulsa **Ejecutar Offboarding Express**.
3. En una sola operación atómica, el sistema desactiva la cuenta e invalida todos sus tokens de acceso, *refresh tokens* y tickets SSO pendientes, mostrando el resumen exacto de accesos revocados.
4. Si fuera un error o un reingreso, el administrador puede restaurar la cuenta con el botón **Reactivar**.

`[INSERTAR CAPTURA: Modal de confirmación y resumen de Offboarding Express con tokens revocados]`

### 3.4 Matriz de Aplicaciones
En **Matriz de Aplicaciones**, el administrador marca o desmarca los roles que pueden ver y abrir cada aplicación corporativa y pulsa **Guardar permisos**. El cambio surte efecto inmediato en el Portal de Servicios. (Los roles *Gerente* y *Auditor* ven esta matriz en modo solo lectura).

### 3.5 Auditoría Inmutable y verificación SHA-256 (*Admin y Auditor*)
1. Entra en **Auditoría Inmutable**.
2. En la parte superior verás indicadores clave y los filtros por tipo de evento, objetivo y rango de fechas.
3. Haz clic en **Verificar integridad SHA-256**:
   - **Banner verde:** Todos los registros están intactos y su cadena criptográfica coincide sin alteraciones.
   - **Banner rojo:** Indica que algún registro fue modificado directamente en la base de datos y señala el **ID exacto** donde se rompió la cadena.
4. Para descargar evidencias oficiales, pulsa **Exportar CSV** o **Exportar JSON**.
5. Haz clic en **Ver detalle** en cualquier fila para inspeccionar el JSON completo y los hashes `prev_hash` y `current_hash`.

`[INSERTAR CAPTURA: Vista de Auditoría Inmutable mostrando banner verde de integridad SHA-256]`

---

## 4. Guía de solución de problemas frecuentes

| Situación | Causa probable | Solución recomendada |
| --- | --- | --- |
| El navegador muestra *"Error de conexión"* al iniciar sesión | El backend en el puerto `8000` no está encendido. | Ejecuta `.\scripts\iniciar_todo.ps1` o levanta Uvicorn manualmente en `backend/`. |
| Aparece el aviso *"Tu sesión fue revocada o expiró"* | Tu cuenta recibió un *Offboarding Express*, cambió de rol o cambió de contraseña. | Vuelve a iniciar sesión; si tu cuenta fue desactivada, solicita al administrador reactivarla. |
| El código de 6 dígitos de Google Authenticator es rechazado | La hora del celular o del PC está desfasada. | Activa la sincronización automática de fecha/hora en ambos dispositivos e intenta con el siguiente código. |
| No puedo desactivar mi 2FA en *Mi Seguridad* | El administrador configuró `totp_required=true` en tu cuenta. | Es una restricción intencional por política corporativa; contacta al administrador si cambiaste de teléfono. |
| Al abrir una app SSO y recargar la pestaña falla el ticket | Los tickets SSO son de un solo uso y duran 60 segundos. | Vuelve al Portal de Servicios y abre nuevamente la aplicación con el botón **Abrir aplicación**. |
