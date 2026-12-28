/**
 * Configuración centralizada del frontend desacoplado PymeGuard IAM.
 * Modifica `API_BASE_URL` en este único archivo si despliegas el backend en otro host/puerto.
 */

export const API_BASE_URL = "http://127.0.0.1:8000"; // Al usar TLS local (iniciar_https.ps1), cambiar a "https://127.0.0.1:8000"
export const APP_VIEWER_URL = "./app-viewer.html";

export const ALL_ROLES = ["admin", "gerente", "contador", "auditor", "empleado"];

export const ROLE_DESCRIPTIONS = {
  admin: "Administrador total",
  gerente: "Gerente operativo",
  contador: "Contador",
  auditor: "Auditor (solo lectura)",
  empleado: "Empleado estándar",
};

/**
 * Credenciales de demostración exclusivamente para pruebas locales (coinciden con seed.py).
 */
export const DEMO_ACCOUNTS = {
  admin: { email: "admin@pymeguard.com", password: "Admin#Pyme2026!" },
  gerente: { email: "gerente@pymeguard.com", password: "Gerente$Pyme2026!" },
  contador: { email: "contador@pymeguard.com", password: "Contador%Pyme2026!" },
  auditor: { email: "auditor@pymeguard.com", password: "Auditor&Pyme2026!" },
  empleado: { email: "empleado@pymeguard.com", password: "Empleado*Pyme2026!" },
};
