# Credenciales de Prueba Operativas — PymeGuard IAM

> **Aviso de Seguridad:** Las siguientes credenciales corresponden únicamente a los datos de prueba sembrados por `backend/seed.py` para evaluación y demostración local. **En un entorno de producción, todas las contraseñas iniciales deben cambiarse obligatoriamente en el primer ingreso y debe activarse 2FA.**

| Rol | Nivel Jerárquico | Nombre en Sistema | Correo | Contraseña de Prueba | Aplicaciones SSO Autorizadas |
| --- | :---: | --- | --- | --- | --- |
| `admin` | 100 | Carlos Mendoza (Admin) | `admin@pymeguard.com` | `Admin#Pyme2026!` | `Software Contable`, `Nube Corporativa`, `Panel Administrativo`, `Reportes de Auditoría` |
| `gerente` | 80 | Laura Gómez (Gerente) | `gerente@pymeguard.com` | `Gerente$Pyme2026!` | `Nube Corporativa`, `Reportes de Auditoría`, `Software Contable` |
| `contador` | 60 | Javier Ruiz (Contador) | `contador@pymeguard.com` | `Contador%Pyme2026!` | `Software Contable`, `Nube Corporativa` |
| `auditor` | 50 | Sofía Herrera (Auditora) | `auditor@pymeguard.com` | `Auditor&Pyme2026!` | `Reportes de Auditoría`, `Nube Corporativa` |
| `empleado` | 20 | Diego Torres (Empleado) | `empleado@pymeguard.com` | `Empleado*Pyme2026!` | `Nube Corporativa` |

---

## Matriz de permisos en la plataforma

- **`admin`:** Acceso total a Portal SSO, Mi Seguridad, CRUD de Usuarios, Offboarding Express, Política 2FA, Matriz de Aplicaciones y Auditoría Inmutable.
- **`gerente`:** Acceso a Portal SSO, Mi Seguridad, lectura de Usuarios y Matriz de Aplicaciones.
- **`contador`:** Acceso a Portal SSO (`software-contable`, `nube-corporativa`) y Mi Seguridad.
- **`auditor`:** Acceso a Portal SSO, Mi Seguridad, lectura de Usuarios, lectura de Matriz de Aplicaciones y consulta/verificación/exportación de Auditoría Inmutable.
- **`empleado`:** Acceso mínimo a Portal SSO (`nube-corporativa`) y Mi Seguridad.
