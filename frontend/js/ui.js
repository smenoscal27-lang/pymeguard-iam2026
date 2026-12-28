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

const SVG_ICONS = {
  sun: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`,
  moon: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  eye: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
  "eye-off": `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/></svg>`,
  info: `<svg class="icon alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`,
  portal: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>`,
  security: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  users: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  apps: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/></svg>`,
  audit: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>`,
  calculator: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="2" width="16" height="20" rx="2"/><line x1="8" y1="6" x2="16" y2="6"/><line x1="8" y1="10" x2="8" y2="10.01"/><line x1="12" y1="10" x2="12" y2="10.01"/><line x1="16" y1="10" x2="16" y2="10.01"/><line x1="8" y1="14" x2="8" y2="14.01"/><line x1="12" y1="14" x2="12" y2="14.01"/><line x1="16" y1="14" x2="16" y2="14.01"/><line x1="8" y1="18" x2="16" y2="18"/></svg>`,
  cloud: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/></svg>`,
  shield: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  "file-search": `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="M13.25 16.25 15 18"/></svg>`,
  external: `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`,
};

export function getSvgIcon(name) {
  return SVG_ICONS[name] || SVG_ICONS.portal;
}

export function applyThemeButtons(buttonIds = []) {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const nextLabel = current === "dark" ? "Modo claro" : "Modo oscuro";
  const iconHtml = current === "dark" ? SVG_ICONS.sun : SVG_ICONS.moon;
  for (const id of buttonIds) {
    const btn = document.getElementById(id);
    if (btn) {
      btn.innerHTML = `${iconHtml}<span>${escapeHtml(nextLabel)}</span>`;
    }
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
