/**
 * Cliente HTTP centralizado para PymeGuard IAM.
 * - Inyecta automáticamente `Authorization: Bearer <access_token>`.
 * - Maneja rotación transparente de `refresh_token` ante HTTP 401 usando un mutex
 *   (`refreshPromise`) para evitar condiciones de carrera que disparen detección de replay.
 * - Detecta sesiones revocadas (ej. Offboarding Express) y notifica al controlador principal.
 */

import { API_BASE_URL } from "./config.js";

const ACCESS_KEY = "pymeguard_access_token";
const REFRESH_KEY = "pymeguard_refresh_token";

export const GITHUB_PAGES_BACKEND_NOTICE =
  "La interfaz está en línea en GitHub Pages. Para iniciar sesión, ejecuta el backend local (`scripts/iniciar_todo.ps1`) o conecta una URL pública en `frontend/js/config.js`.";

export function isGitHubPages() {
  return typeof window !== "undefined" && window.location.hostname.endsWith("github.io");
}

export async function checkBackendReachable(timeoutMs = 1500) {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${API_BASE_URL}/health`, {
      method: "GET",
      signal: controller.signal,
    });
    return resp.ok;
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
  }
}

let refreshPromise = null;
let onSessionRevoked = null;

export class ApiError extends Error {
  constructor(status, detail, errors = null) {
    super(detail || `Error HTTP ${status}`);
    this.status = status;
    this.detail = detail;
    this.errors = errors;
  }
}

export function setSessionRevokedHandler(handler) {
  onSessionRevoked = handler;
}

export function getAccessToken() {
  return localStorage.getItem(ACCESS_KEY);
}

export function getRefreshToken() {
  return localStorage.getItem(REFRESH_KEY);
}

export function setTokens(accessToken, refreshToken) {
  if (accessToken) localStorage.setItem(ACCESS_KEY, accessToken);
  if (refreshToken) localStorage.setItem(REFRESH_KEY, refreshToken);
}

export function clearTokens() {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

async function parseErrorPayload(response) {
  try {
    const data = await response.json();
    const detail =
      data.detail ||
      (Array.isArray(data.errors) && data.errors[0]?.message) ||
      `Error HTTP ${response.status}`;
    return { detail, errors: data.errors || null };
  } catch {
    return { detail: `Error HTTP ${response.status}`, errors: null };
  }
}

async function refreshSession() {
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    const refreshToken = getRefreshToken();
    if (!refreshToken) return false;

    try {
      const resp = await fetch(`${API_BASE_URL}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });

      if (!resp.ok) {
        clearTokens();
        return false;
      }

      const data = await resp.json();
      setTokens(data.access_token, data.refresh_token);
      return true;
    } catch {
      return false;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

function handleRevokedSession() {
  clearTokens();
  if (typeof onSessionRevoked === "function") {
    onSessionRevoked("Tu sesión fue revocada o expiró. Inicia sesión nuevamente.");
  }
}

export async function apiRequest(path, options = {}) {
  const {
    method = "GET",
    body = undefined,
    auth = true,
    customToken = null,
    retryOn401 = true,
  } = options;

  const headers = {};
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const tokenToUse = customToken || (auth ? getAccessToken() : null);
  if (tokenToUse) {
    headers["Authorization"] = `Bearer ${tokenToUse}`;
  }

  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    const msg = isGitHubPages()
      ? GITHUB_PAGES_BACKEND_NOTICE
      : "No se pudo conectar con el servidor backend. Verifica que FastAPI esté encendido.";
    throw new ApiError(0, msg);
  }

  if (response.status === 401 && auth && !customToken && retryOn401) {
    const refreshed = await refreshSession();
    if (refreshed) {
      return apiRequest(path, { ...options, retryOn401: false });
    }
    handleRevokedSession();
    const err = await parseErrorPayload(response);
    throw new ApiError(401, err.detail, err.errors);
  }

  if (response.status === 401 && auth && !customToken) {
    handleRevokedSession();
  }

  if (!response.ok) {
    const err = await parseErrorPayload(response);
    throw new ApiError(response.status, err.detail, err.errors);
  }

  if (response.status === 204) return null;
  return response.json();
}

export async function downloadAuthenticatedFile(path, filename) {
  let token = getAccessToken();
  let response = await fetch(`${API_BASE_URL}${path}`, {
    method: "GET",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });

  if (response.status === 401) {
    const refreshed = await refreshSession();
    if (refreshed) {
      token = getAccessToken();
      response = await fetch(`${API_BASE_URL}${path}`, {
        method: "GET",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
    } else {
      handleRevokedSession();
      throw new ApiError(401, "Sesión revocada o expirada.");
    }
  }

  if (!response.ok) {
    const err = await parseErrorPayload(response);
    throw new ApiError(response.status, err.detail, err.errors);
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}
