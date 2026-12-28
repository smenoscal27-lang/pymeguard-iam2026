/**
 * Utilidades de interfaz para PymeGuard IAM:
 * - Sanitización XSS (`escapeHtml`)
 * - Notificaciones Toast
 * - Modales accesibles y de confirmación
 * - Formateo de fechas, validación visual de contraseñas y tema claro/oscuro
 */

const THEME_STORAGE_KEY = "pymeguard_theme";

/**
 * Escapa caracteres HTML peligrosos antes de interpolar datos provenientes del API.
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatDateTime(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return escapeHtml(isoString);
  return new Intl.DateTimeFormat("es-ES", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

export function truncateHash(hash, length = 14) {
  if (!hash) return "—";
  if (hash.length <= length) return hash;
  return `${hash.slice(0, length)}…`;
}

export function showToast(message, type = "info", durationMs = 4200) {
  const root = document.getElementById("toast-root");
  if (!root) return;

  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  root.appendChild(toast);

  window.setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(6px)";
    window.setTimeout(() => toast.remove(), 180);
  }, durationMs);
}

let activeModalEscapeHandler = null;

export function debounce(fn, delayMs = 250) {
  let timer = null;
  return (...args) => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => fn(...args), delayMs);
  };
}

export function closeModal() {
  const root = document.getElementById("modal-root");
  if (!root) return;
  if (activeModalEscapeHandler) {
    document.removeEventListener("keydown", activeModalEscapeHandler);
    activeModalEscapeHandler = null;
  }
  root.classList.add("hidden");
  root.innerHTML = "";
}

export function showModal({ title, bodyHtml, footerHtml = "", onMount = null }) {
  const root = document.getElementById("modal-root");
  if (!root) return;

  if (activeModalEscapeHandler) {
    document.removeEventListener("keydown", activeModalEscapeHandler);
  }

  root.innerHTML = `
    <div class="modal-panel">
      <div class="modal-header">
        <h3 class="modal-title">${escapeHtml(title)}</h3>
        <button id="modal-close-x" class="btn btn-ghost btn-sm" type="button" aria-label="Cerrar">✕</button>
      </div>
      <div class="modal-body">${bodyHtml}</div>
      ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ""}
    </div>
  `;

  root.classList.remove("hidden");

  const closeBtn = document.getElementById("modal-close-x");
  if (closeBtn) closeBtn.addEventListener("click", closeModal);

  root.onclick = (event) => {
    if (event.target === root) closeModal();
  };

  activeModalEscapeHandler = (event) => {
    if (event.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", activeModalEscapeHandler);

  if (typeof onMount === "function") {
    onMount(root);
  }
}

export function showConfirmModal({
  title,
  message,
  detailsHtml = "",
  confirmText = "Confirmar",
  confirmVariant = "primary",
  onConfirm,
}) {
  showModal({
    title,
    bodyHtml: `
      <p style="margin:0 0 10px; color: var(--text-secondary);">${escapeHtml(message)}</p>
      ${detailsHtml}
    `,
    footerHtml: `
      <button id="confirm-cancel-btn" class="btn btn-secondary" type="button">Cancelar</button>
      <button id="confirm-ok-btn" class="btn btn-${confirmVariant}" type="button">${escapeHtml(confirmText)}</button>
    `,
    onMount: () => {
      document.getElementById("confirm-cancel-btn").addEventListener("click", closeModal);
      const okBtn = document.getElementById("confirm-ok-btn");
      okBtn.addEventListener("click", async () => {
        okBtn.disabled = true;
        try {
          await onConfirm();
        } finally {
          okBtn.disabled = false;
        }
      });
    },
  });
}

export function applyThemeButtons(buttonIds = []) {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const nextLabel = current === "dark" ? "Modo claro" : "Modo oscuro";
  for (const id of buttonIds) {
    const btn = document.getElementById(id);
    if (btn) btn.textContent = nextLabel;
  }
}

export function initTheme(buttonIds = []) {
  const saved = localStorage.getItem(THEME_STORAGE_KEY);
  const theme = saved === "dark" || saved === "light" ? saved : "light";
  document.documentElement.setAttribute("data-theme", theme);
  applyThemeButtons(buttonIds);
}

export function toggleTheme(buttonIds = []) {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem(THEME_STORAGE_KEY, next);
  applyThemeButtons(buttonIds);
}

/**
 * Evalúa localmente la política de contraseñas para retroalimentación visual inmediata.
 */
export function evaluatePasswordPolicy(password) {
  const pwd = password || "";
  const minLength = pwd.length >= 8 && pwd.length <= 128;
  const upper = /[A-Z]/.test(pwd);
  const lower = /[a-z]/.test(pwd);
  const digit = /\d/.test(pwd);
  const special = /[^A-Za-z0-9\s]/.test(pwd);
  const noSpaces = pwd.length > 0 && !/\s/.test(pwd);

  return {
    minLength,
    upper,
    lower,
    digit,
    special,
    noSpaces,
    valid: minLength && upper && lower && digit && special && noSpaces,
  };
}
