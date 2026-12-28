/**
 * Controlador principal de PymeGuard IAM (SPA Vanilla JS modular).
 * Implementa las vistas de Login/2FA, Portal SSO, Mi Seguridad,
 * Usuarios/RBAC/Offboarding Express, Matriz de Aplicaciones y Auditoría SHA-256.
 */

import {
  ALL_ROLES,
  APP_VIEWER_URL,
  DEMO_ACCOUNTS,
  ROLE_DESCRIPTIONS,
} from "./config.js";
import {
  GITHUB_PAGES_BACKEND_NOTICE,
  apiRequest,
  checkBackendReachable,
  clearTokens,
  downloadAuthenticatedFile,
  getAccessToken,
  isGitHubPages,
  setSessionRevokedHandler,
  setTokens,
} from "./api.js";
import { bindSpotlightCards, initInteractiveEffects } from "./effects.js";
import {
  bindGlobalInteractiveSounds,
  playError,
  playOffboardAlert,
  playSuccess,
  toggleSound,
  updateSoundButtons,
} from "./sound.js";
import {
  closeModal,
  debounce,
  escapeHtml,
  evaluatePasswordPolicy,
  formatDateTime,
  getSvgIcon,
  initTheme,
  showConfirmModal,
  showModal,
  showToast,
  toggleTheme,
  truncateHash,
} from "./ui.js";

const THEME_BUTTON_IDS = [
  "landing-theme-toggle",
  "auth-theme-toggle",
  "workspace-theme-toggle",
  "mobile-theme-toggle",
];

const state = {
  user: null,
  activeView: "portal",
  challengeToken: null,
  setupToken: null,
  auditVerifyResult: null,
  auditFilters: {
    action: "",
    target: "",
    date_from: "",
    date_to: "",
    skip: 0,
    limit: 20,
  },
  userFilters: {
    search: "",
    role: "",
    status: "all",
  },
  cachedUsers: [],
};

/* ==========================================================================
   Inicialización y Autenticación
   ========================================================================== */

function showAuthBanner(message, variant = "red") {
  const banner = document.getElementById("auth-banner");
  if (!banner) return;
  if (!message) {
    banner.className = "alert hidden";
    banner.innerHTML = "";
    return;
  }
  banner.className = `alert alert-${variant}`;
  const safeHtml = escapeHtml(message).replace(/`([^`]+)`/g, "<code>$1</code>");
  banner.innerHTML = `${getSvgIcon("info")}<div>${safeHtml}</div>`;
}

function switchAuthStep(step) {
  document.getElementById("login-form").classList.toggle("hidden", step !== "login");
  document.getElementById("challenge-2fa-form").classList.toggle("hidden", step !== "challenge");
  document.getElementById("setup-2fa-wizard").classList.toggle("hidden", step !== "setup");
}

function clearLoginFieldErrors() {
  const emailInput = document.getElementById("login-email");
  const pwdInput = document.getElementById("login-password");
  const emailErr = document.getElementById("login-email-error");
  const pwdErr = document.getElementById("login-password-error");
  if (emailInput) emailInput.classList.remove("input-invalid");
  if (pwdInput) pwdInput.classList.remove("input-invalid");
  if (emailErr) {
    emailErr.textContent = "";
    emailErr.classList.add("hidden");
  }
  if (pwdErr) {
    pwdErr.textContent = "";
    pwdErr.classList.add("hidden");
  }
}

function setFieldError(inputId, errorId, message) {
  const input = document.getElementById(inputId);
  const errEl = document.getElementById(errorId);
  if (input) input.classList.add("input-invalid");
  if (errEl) {
    errEl.textContent = message;
    errEl.classList.remove("hidden");
  }
}

function showLandingView() {
  state.user = null;
  document.getElementById("workspace-view").classList.add("hidden");
  document.getElementById("auth-view").classList.add("hidden");
  document.getElementById("landing-view").classList.remove("hidden");
}

function closeLoginModal() {
  document.getElementById("auth-view").classList.add("hidden");
  clearLoginFieldErrors();
  showAuthBanner("");
}

function showAuthView(bannerMessage = "", bannerVariant = "red") {
  state.user = null;
  document.getElementById("workspace-view").classList.add("hidden");
  document.getElementById("landing-view").classList.remove("hidden");
  document.getElementById("auth-view").classList.remove("hidden");
  switchAuthStep("login");
  clearLoginFieldErrors();
  showAuthBanner(bannerMessage, bannerVariant);

  const emailEl = document.getElementById("login-email");
  if (emailEl) window.setTimeout(() => emailEl.focus(), 60);

  if (!bannerMessage && isGitHubPages()) {
    checkBackendReachable().then((reachable) => {
      if (!reachable && !state.user) {
        const banner = document.getElementById("auth-banner");
        if (banner && banner.classList.contains("hidden")) {
          showAuthBanner(GITHUB_PAGES_BACKEND_NOTICE, "amber");
        }
      }
    });
  }
}

async function enterWorkspace() {
  try {
    const me = await apiRequest("/auth/me");
    state.user = me;
    state.challengeToken = null;
    state.setupToken = null;
    showAuthBanner("");

    document.getElementById("landing-view").classList.add("hidden");
    document.getElementById("auth-view").classList.add("hidden");
    document.getElementById("workspace-view").classList.remove("hidden");

    renderSidebar();
    navigateTo(state.activeView || "portal");
  } catch (err) {
    clearTokens();
    const variant = err.status === 0 && isGitHubPages() ? "amber" : "red";
    showAuthView(err.detail || "No se pudo validar tu sesión.", variant);
  }
}

function renderSidebar() {
  const user = state.user;
  if (!user) return;
  const roleName = user.role?.name || "empleado";

  document.getElementById("sidebar-user-name").textContent = user.full_name;
  document.getElementById("sidebar-user-email").textContent = user.email;
  document.getElementById("sidebar-user-role").textContent = roleName;

  const navItems = [
    { id: "portal", label: "Portal de Servicios", icon: "portal", roles: ALL_ROLES },
    { id: "security", label: "Mi Seguridad", icon: "security", roles: ALL_ROLES },
    { id: "users", label: "Usuarios y RBAC", icon: "users", roles: ["admin", "gerente", "auditor"] },
    { id: "apps", label: "Matriz de Aplicaciones", icon: "apps", roles: ["admin", "gerente", "auditor"] },
    { id: "audit", label: "Auditoría Inmutable", icon: "audit", roles: ["admin", "auditor"] },
  ].filter((item) => item.roles.includes(roleName));

  if (!navItems.some((item) => item.id === state.activeView)) {
    state.activeView = "portal";
  }

  const nav = document.getElementById("sidebar-nav");
  nav.innerHTML = navItems
    .map(
      (item) => `
      <button
        type="button"
        class="nav-item ${state.activeView === item.id ? "active" : ""}"
        data-view="${item.id}"
      >
        ${getSvgIcon(item.icon)}
        <span>${escapeHtml(item.label)}</span>
      </button>
    `
    )
    .join("");

  nav.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeMobileDrawer();
      navigateTo(btn.getAttribute("data-view"));
    });
  });
}

function navigateTo(viewId) {
  state.activeView = viewId;
  renderSidebar();

  const viewTitles = {
    portal: "Portal de Servicios",
    security: "Mi Seguridad",
    users: "Usuarios y RBAC",
    apps: "Matriz de Aplicaciones",
    audit: "Auditoría Inmutable",
  };
  const bc = document.getElementById("workspace-breadcrumb");
  if (bc) {
    bc.innerHTML = `<span>Bastion IAM</span><span>/</span><strong>${escapeHtml(
      viewTitles[viewId] || "Portal de Servicios"
    )}</strong>`;
  }

  switch (viewId) {
    case "portal":
      renderPortalView();
      break;
    case "security":
      renderSecurityView();
      break;
    case "users":
      renderUsersView();
      break;
    case "apps":
      renderAppsMatrixView();
      break;
    case "audit":
      renderAuditView();
      break;
    default:
      renderPortalView();
  }
}

function closeMobileDrawer() {
  document.getElementById("sidebar").classList.remove("open");
  document.getElementById("sidebar-overlay").classList.remove("open");
}

function bindAuthEvents() {
  const openHeaderBtn = document.getElementById("open-login-header");
  const openHeroBtn = document.getElementById("open-login-hero");
  const openCtaBtn = document.getElementById("open-login-cta");
  const closeModalBtn = document.getElementById("close-login-modal");
  const authBackdrop = document.getElementById("auth-view");

  if (openHeaderBtn) openHeaderBtn.addEventListener("click", () => showAuthView());
  if (openHeroBtn) openHeroBtn.addEventListener("click", () => showAuthView());
  if (openCtaBtn) openCtaBtn.addEventListener("click", () => showAuthView());
  if (closeModalBtn) closeModalBtn.addEventListener("click", closeLoginModal);
  if (authBackdrop) {
    authBackdrop.addEventListener("click", (e) => {
      if (e.target === authBackdrop) closeLoginModal();
    });
  }
  document.addEventListener("keydown", (e) => {
    if (
      e.key === "Escape" &&
      authBackdrop &&
      !authBackdrop.classList.contains("hidden")
    ) {
      closeLoginModal();
    }
  });

  const togglePwdBtn = document.getElementById("toggle-login-password");
  const loginPwdInput = document.getElementById("login-password");
  if (togglePwdBtn && loginPwdInput) {
    togglePwdBtn.innerHTML = getSvgIcon("eye");
    togglePwdBtn.addEventListener("click", () => {
      const showing = loginPwdInput.type === "text";
      loginPwdInput.type = showing ? "password" : "text";
      togglePwdBtn.innerHTML = getSvgIcon(showing ? "eye" : "eye-off");
      togglePwdBtn.setAttribute(
        "aria-label",
        showing ? "Mostrar contraseña" : "Ocultar contraseña"
      );
    });
  }

  document.querySelectorAll(".demo-fill").forEach((btn) => {
    btn.addEventListener("click", () => {
      const role = btn.getAttribute("data-role");
      const creds = DEMO_ACCOUNTS[role];
      if (!creds) return;
      document.getElementById("login-email").value = creds.email;
      document.getElementById("login-password").value = creds.password;
      clearLoginFieldErrors();
      showAuthBanner("");
    });
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearLoginFieldErrors();
    showAuthBanner("");

    const submitBtn = document.getElementById("login-submit");
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;

    let validInput = true;
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setFieldError(
        "login-email",
        "login-email-error",
        "Ingresa un correo corporativo válido (ej. usuario@pymeguard.com)."
      );
      validInput = false;
    }
    if (!password) {
      setFieldError(
        "login-password",
        "login-password-error",
        "Ingresa tu contraseña."
      );
      validInput = false;
    }
    if (!validInput) return;

    submitBtn.disabled = true;
    submitBtn.classList.add("btn-loading");
    submitBtn.textContent = "Validando...";

    try {
      const data = await apiRequest("/auth/login", {
        method: "POST",
        body: { email, password },
        auth: false,
      });

      if (data.requires_2fa) {
        state.challengeToken = data.challenge_token;
        document.getElementById("challenge-code").value = "";
        switchAuthStep("challenge");
        return;
      }

      if (data.requires_2fa_setup) {
        state.setupToken = data.setup_token;
        await startMandatory2FAWizard();
        return;
      }

      setTokens(data.access_token, data.refresh_token);
      state.activeView = "portal";
      playSuccess();
      showToast("Inicio de sesión exitoso.", "success");
      await enterWorkspace();
    } catch (err) {
      playError();
      showAuthBanner(
        err.detail || "No fue posible iniciar sesión.",
        err.status === 0 && isGitHubPages() ? "amber" : "red"
      );
    } finally {
      submitBtn.disabled = false;
      submitBtn.classList.remove("btn-loading");
      submitBtn.textContent = "Validar y entrar al dashboard";
    }
  });

  document.getElementById("challenge-2fa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("challenge-submit");
    const code = document.getElementById("challenge-code").value.trim();
    btn.disabled = true;
    showAuthBanner("");

    try {
      const data = await apiRequest("/auth/login/2fa", {
        method: "POST",
        body: { challenge_token: state.challengeToken, code },
        auth: false,
      });
      setTokens(data.access_token, data.refresh_token);
      state.activeView = "portal";
      await enterWorkspace();
    } catch (err) {
      showAuthBanner(err.detail || "Código 2FA inválido.", "red");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("challenge-back").addEventListener("click", () => {
    state.challengeToken = null;
    switchAuthStep("login");
    showAuthBanner("");
  });

  document.getElementById("wizard-back").addEventListener("click", () => {
    state.setupToken = null;
    switchAuthStep("login");
    showAuthBanner("");
  });

  document.getElementById("wizard-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = document.getElementById("wizard-verify-code").value.trim();
    showAuthBanner("");

    try {
      const data = await apiRequest("/auth/2fa/verify", {
        method: "POST",
        body: { code },
        customToken: state.setupToken,
      });
      setTokens(data.access_token, data.refresh_token);
      state.activeView = "portal";
      showToast("2FA activado correctamente.", "success");
      await enterWorkspace();
    } catch (err) {
      showAuthBanner(err.detail || "Código TOTP inválido.", "red");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    const refreshToken = localStorage.getItem("pymeguard_refresh_token");
    try {
      if (refreshToken) {
        await apiRequest("/auth/logout", {
          method: "POST",
          body: { refresh_token: refreshToken },
          auth: false,
        });
      }
    } catch {
      // Ignora fallo de red al cerrar sesión localmente
    } finally {
      clearTokens();
      showLandingView();
      showToast("Sesión cerrada correctamente.", "success");
    }
  });
}

async function startMandatory2FAWizard() {
  try {
    const setupData = await apiRequest("/auth/2fa/setup", {
      method: "POST",
      customToken: state.setupToken,
    });

    document.getElementById("wizard-qr-img").src = setupData.qr_code_data_url;
    document.getElementById("wizard-secret").value = setupData.secret;
    document.getElementById("wizard-verify-code").value = "";

    const codesContainer = document.getElementById("wizard-backup-codes");
    codesContainer.innerHTML = setupData.backup_codes
      .map((code) => `<div class="backup-code">${escapeHtml(code)}</div>`)
      .join("");

    document.getElementById("wizard-copy-codes").onclick = async () => {
      try {
        await navigator.clipboard.writeText(setupData.backup_codes.join("\n"));
        showToast("Códigos de respaldo copiados al portapapeles.", "success");
      } catch {
        showToast("Copia manualmente los códigos mostrados.", "warning");
      }
    };

    switchAuthStep("setup");
  } catch (err) {
    showAuthBanner(err.detail || "No se pudo iniciar la configuración 2FA.", "red");
  }
}

/* ==========================================================================
   Vista 1: Portal de Servicios (SSO)
   ========================================================================== */

async function renderPortalView() {
  const main = document.getElementById("main-content");
  const u = state.user;
  const roleName = u.role?.name || "empleado";
  const canManageUsers = ["admin", "gerente", "auditor"].includes(roleName);
  const canAudit = ["admin", "auditor"].includes(roleName);

  main.innerHTML = `
    <div class="exec-banner">
      <div>
        <h3>Bienvenido, ${escapeHtml(u.full_name)}</h3>
        <p>Sesión activa como <strong>${escapeHtml(roleName)}</strong> · Nivel jerárquico ${Number(u.role?.level || 0)} · Token v${Number(u.token_version || 1)}</p>
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        ${
          !u.totp_enabled
            ? `<button id="portal-goto-2fa" class="btn btn-primary btn-sm" style="background:#ffffff; color:#0a0a0a; border-color:#ffffff;" type="button">Activar 2FA</button>`
            : ""
        }
        ${
          canManageUsers
            ? `<button id="portal-goto-users" class="btn btn-secondary btn-sm" style="background:transparent; color:#ffffff; border-color:rgba(255,255,255,0.3);" type="button">Gestionar usuarios</button>`
            : ""
        }
        ${
          canAudit
            ? `<button id="portal-goto-audit" class="btn btn-secondary btn-sm" style="background:transparent; color:#ffffff; border-color:rgba(255,255,255,0.3);" type="button">Auditoría SHA-256</button>`
            : ""
        }
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Aplicaciones SSO</div>
        <div id="portal-kpi-apps" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Nivel RBAC</div>
        <div class="kpi-value">${Number(u.role?.level || 0)} <span style="font-size:13px; font-weight:500; color:var(--text-muted);">(${escapeHtml(roleName)})</span></div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Protección 2FA</div>
        <div class="kpi-value" style="font-size:18px;">${u.totp_enabled ? "TOTP Activo" : "No activado"}</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Versión de Sesión</div>
        <div class="kpi-value" style="font-family:var(--font-mono);">v${Number(u.token_version || 1)}</div>
      </div>
    </div>

    <div class="page-header">
      <div>
        <h2 class="page-title">Portal de Servicios SSO</h2>
        <p class="page-subtitle">Accede con un clic a las aplicaciones corporativas autorizadas para tu rol.</p>
      </div>
      <span class="badge badge-slate">Tickets efímeros 60s</span>
    </div>
    <div id="portal-apps-grid" class="grid-cards">
      <div class="card">Cargando aplicaciones autorizadas...</div>
    </div>
  `;

  const goto2fa = document.getElementById("portal-goto-2fa");
  if (goto2fa) goto2fa.addEventListener("click", () => navigateTo("security"));
  const gotoUsers = document.getElementById("portal-goto-users");
  if (gotoUsers) gotoUsers.addEventListener("click", () => navigateTo("users"));
  const gotoAudit = document.getElementById("portal-goto-audit");
  if (gotoAudit) gotoAudit.addEventListener("click", () => navigateTo("audit"));
  bindSpotlightCards(main);

  try {
    const apps = await apiRequest("/portal/apps");
    const kpiApps = document.getElementById("portal-kpi-apps");
    if (kpiApps) kpiApps.textContent = String(apps.length);
    const grid = document.getElementById("portal-apps-grid");

    if (!apps.length) {
      grid.innerHTML = `
        <div class="card">
          <h3 class="card-title">Sin aplicaciones asignadas</h3>
          <p class="card-subtitle">Tu rol actual no tiene aplicaciones habilitadas en la matriz SSO.</p>
        </div>
      `;
      return;
    }

    grid.innerHTML = apps
      .map(
        (app) => `
        <article class="card spotlight-card card-interactive" style="display:flex; flex-direction:column; justify-content:space-between; gap:16px;">
          <div>
            <div class="card-header" style="margin-bottom:10px;">
              <div style="display:flex; align-items:center; gap:12px;">
                <span class="app-icon-box" aria-hidden="true">${getSvgIcon(app.icon)}</span>
                <div>
                  <h3 class="card-title">${escapeHtml(app.name)}</h3>
                  <p class="card-subtitle">${escapeHtml(app.slug)}</p>
                </div>
              </div>
              <span class="badge badge-green">Autorizada</span>
            </div>
            <p style="margin:0; color:var(--text-secondary); font-size:13.5px;">
              ${escapeHtml(app.description)}
            </p>
          </div>
          <div>
            <div class="mono-truncate" style="margin-bottom:12px;">${escapeHtml(app.url)}</div>
            <button
              type="button"
              class="btn btn-primary btn-block launch-sso-btn"
              data-slug="${escapeHtml(app.slug)}"
            >
              <span>Abrir aplicación</span>
              ${getSvgIcon("external")}
            </button>
          </div>
        </article>
      `
      )
      .join("");
    bindSpotlightCards(grid);

    grid.querySelectorAll(".launch-sso-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const slug = btn.getAttribute("data-slug");
        btn.disabled = true;
        try {
          const res = await apiRequest(`/sso/launch/${encodeURIComponent(slug)}`, {
            method: "POST",
          });
          const viewerUrl = `${APP_VIEWER_URL}?app=${encodeURIComponent(slug)}&sso_token=${encodeURIComponent(res.sso_token)}`;
          window.open(viewerUrl, "_blank", "noopener");
          playSuccess();
          showToast(`Ticket SSO emitido para ${res.app.name} (TTL ${res.expires_in}s).`, "success");
        } catch (err) {
          playError();
          showToast(err.detail || "No se pudo abrir la aplicación.", "error");
        } finally {
          btn.disabled = false;
        }
      });
    });
  } catch (err) {
    playError();
    showToast(err.detail || "Error al cargar el portal.", "error");
  }
}

/* ==========================================================================
   Vista 2: Mi Seguridad (2FA + Cambio de Contraseña)
   ========================================================================== */

async function renderSecurityView() {
  const me = await apiRequest("/auth/me");
  state.user = me;

  const main = document.getElementById("main-content");
  const statusBadge = me.totp_enabled
    ? `<span class="badge badge-green">2FA Activado</span>`
    : `<span class="badge badge-amber">2FA Inactivo</span>`;

  const policyBadge = me.totp_required
    ? `<span class="badge badge-amber">Obligatorio por política</span>`
    : `<span class="badge">Opcional</span>`;

  let twoFaActionHtml = "";
  if (!me.totp_enabled) {
    twoFaActionHtml = `
      <button id="sec-enable-2fa-btn" class="btn btn-primary" type="button">
        Activar 2FA (TOTP)
      </button>
    `;
  } else if (me.totp_required) {
    twoFaActionHtml = `
      <div class="alert alert-amber" style="margin-bottom:0;">
        <span>Tu cuenta exige 2FA por política corporativa y no puede desactivarse manualmente.</span>
      </div>
    `;
  } else {
    twoFaActionHtml = `
      <button id="sec-disable-2fa-btn" class="btn btn-danger-outline" type="button">
        Desactivar 2FA
      </button>
    `;
  }

  main.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">Mi Seguridad</h2>
        <p class="page-subtitle">Administra tu segundo factor de autenticación (TOTP) y tu contraseña.</p>
      </div>
    </div>

    <div class="grid-2">
      <section class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Autenticación en dos pasos (2FA)</h3>
            <p class="card-subtitle">Protege tu acceso con Google Authenticator y códigos de respaldo.</p>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            ${statusBadge}
            ${policyBadge}
          </div>
        </div>
        <p style="color:var(--text-secondary); margin-top:0;">
          Al activar TOTP necesitarás un código temporal de 6 dígitos cada vez que inicies sesión.
        </p>
        ${twoFaActionHtml}
      </section>

      <section class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Cambiar contraseña</h3>
            <p class="card-subtitle">Al actualizar tu clave se cerrarán tus sesiones activas.</p>
          </div>
        </div>

        <form id="change-password-form">
          <div class="form-group">
            <label class="form-label" for="cp-current">Contraseña actual</label>
            <input id="cp-current" class="input" type="password" required />
          </div>
          <div class="form-group">
            <label class="form-label" for="cp-new">Nueva contraseña</label>
            <input id="cp-new" class="input" type="password" required />
            <div class="pwd-meter"><div id="cp-meter-fill" class="pwd-meter-fill"></div></div>
          </div>
          <ul id="cp-rules" class="pwd-rules">
            <li class="pwd-rule" data-rule="minLength"><span class="pwd-dot"></span>Mínimo 8 caracteres</li>
            <li class="pwd-rule" data-rule="upper"><span class="pwd-dot"></span>Una letra mayúscula</li>
            <li class="pwd-rule" data-rule="lower"><span class="pwd-dot"></span>Una letra minúscula</li>
            <li class="pwd-rule" data-rule="digit"><span class="pwd-dot"></span>Un número</li>
            <li class="pwd-rule" data-rule="special"><span class="pwd-dot"></span>Un carácter especial</li>
            <li class="pwd-rule" data-rule="noSpaces"><span class="pwd-dot"></span>Sin espacios</li>
          </ul>
          <div class="form-group">
            <label class="form-label" for="cp-confirm">Confirmar nueva contraseña</label>
            <input id="cp-confirm" class="input" type="password" required />
          </div>
          <button id="cp-submit" class="btn btn-primary" type="submit">Actualizar contraseña</button>
        </form>
      </section>
    </div>
  `;

  if (!me.totp_enabled) {
    document.getElementById("sec-enable-2fa-btn").addEventListener("click", openEnable2FAModal);
  } else if (!me.totp_required) {
    document.getElementById("sec-disable-2fa-btn").addEventListener("click", openDisable2FAModal);
  }

  const newPwdInput = document.getElementById("cp-new");
  const meterFill = document.getElementById("cp-meter-fill");
  newPwdInput.addEventListener("input", () => {
    const res = evaluatePasswordPolicy(newPwdInput.value);
    const checks = ["minLength", "upper", "lower", "digit", "special", "noSpaces"];
    const passed = checks.filter((k) => Boolean(res[k])).length;
    if (meterFill) meterFill.style.width = `${Math.round((passed / checks.length) * 100)}%`;

    document.querySelectorAll("#cp-rules .pwd-rule").forEach((li) => {
      const key = li.getAttribute("data-rule");
      li.classList.toggle("ok", Boolean(res[key]));
    });
  });

  document.getElementById("change-password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const current_password = document.getElementById("cp-current").value;
    const new_password = document.getElementById("cp-new").value;
    const confirm = document.getElementById("cp-confirm").value;

    if (!evaluatePasswordPolicy(new_password).valid) {
      showToast("La nueva contraseña no cumple con todos los requisitos.", "warning");
      return;
    }
    if (new_password !== confirm) {
      showToast("La confirmación de contraseña no coincide.", "warning");
      return;
    }

    const btn = document.getElementById("cp-submit");
    btn.disabled = true;
    try {
      await apiRequest("/auth/change-password", {
        method: "POST",
        body: { current_password, new_password },
      });
      clearTokens();
      showAuthView("Contraseña actualizada correctamente. Inicia sesión con tu nueva clave.", "green");
    } catch (err) {
      showToast(err.detail || "No se pudo cambiar la contraseña.", "error");
    } finally {
      btn.disabled = false;
    }
  });
}

async function openEnable2FAModal() {
  try {
    const setupData = await apiRequest("/auth/2fa/setup", { method: "POST" });
    const codesHtml = setupData.backup_codes
      .map((c) => `<div class="backup-code">${escapeHtml(c)}</div>`)
      .join("");

    showModal({
      title: "Activar 2FA (Google Authenticator)",
      bodyHtml: `
        <p class="card-subtitle" style="margin-bottom:8px;">
          1. Escanea el código QR y guarda tus 8 códigos de respaldo en un lugar seguro.
        </p>
        <div class="qr-box">
          <img src="${escapeHtml(setupData.qr_code_data_url)}" alt="QR TOTP" />
        </div>
        <div class="form-group">
          <label class="form-label">Clave manual</label>
          <input class="input input-mono" type="text" readonly value="${escapeHtml(setupData.secret)}" />
        </div>
        <div style="display:flex; align-items:center; justify-content:space-between;">
          <span class="form-label">Códigos de respaldo (un solo uso)</span>
          <button id="modal-copy-backup" class="btn btn-secondary btn-sm" type="button">Copiar</button>
        </div>
        <div class="backup-grid">${codesHtml}</div>
        <form id="modal-verify-2fa-form">
          <div class="form-group">
            <label class="form-label" for="modal-totp-code">2. Código de 6 dígitos para confirmar</label>
            <input id="modal-totp-code" class="input input-mono" type="text" maxlength="6" placeholder="000000" required />
          </div>
          <div class="modal-footer" style="margin-top:12px;">
            <button id="modal-cancel-2fa" class="btn btn-secondary" type="button">Cancelar</button>
            <button class="btn btn-primary" type="submit">Verificar y activar</button>
          </div>
        </form>
      `,
      onMount: () => {
        document.getElementById("modal-cancel-2fa").addEventListener("click", closeModal);
        document.getElementById("modal-copy-backup").addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(setupData.backup_codes.join("\n"));
            showToast("Códigos copiados al portapapeles.", "success");
          } catch {
            showToast("Copia manualmente los códigos.", "warning");
          }
        });
        document.getElementById("modal-verify-2fa-form").addEventListener("submit", async (e) => {
          e.preventDefault();
          const code = document.getElementById("modal-totp-code").value.trim();
          try {
            await apiRequest("/auth/2fa/verify", { method: "POST", body: { code } });
            closeModal();
            showToast("2FA activado correctamente.", "success");
            renderSecurityView();
          } catch (err) {
            showToast(err.detail || "Código TOTP inválido.", "error");
          }
        });
      },
    });
  } catch (err) {
    showToast(err.detail || "No se pudo iniciar el setup 2FA.", "error");
  }
}

function openDisable2FAModal() {
  showModal({
    title: "Desactivar autenticación 2FA",
    bodyHtml: `
      <p class="card-subtitle" style="margin-bottom:14px;">
        Confirma tu contraseña actual y un código TOTP vigente. Se cerrarán tus sesiones activas.
      </p>
      <form id="modal-disable-2fa-form">
        <div class="form-group">
          <label class="form-label" for="dis-pwd">Contraseña actual</label>
          <input id="dis-pwd" class="input" type="password" required />
        </div>
        <div class="form-group">
          <label class="form-label" for="dis-code">Código TOTP de 6 dígitos</label>
          <input id="dis-code" class="input input-mono" type="text" maxlength="6" placeholder="000000" required />
        </div>
        <div class="modal-footer">
          <button id="dis-cancel" class="btn btn-secondary" type="button">Cancelar</button>
          <button class="btn btn-danger" type="submit">Desactivar 2FA</button>
        </div>
      </form>
    `,
    onMount: () => {
      document.getElementById("dis-cancel").addEventListener("click", closeModal);
      document.getElementById("modal-disable-2fa-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const current_password = document.getElementById("dis-pwd").value;
        const code = document.getElementById("dis-code").value.trim();
        try {
          await apiRequest("/auth/2fa/disable", {
            method: "POST",
            body: { current_password, code },
          });
          closeModal();
          clearTokens();
          showAuthView("2FA desactivado correctamente. Inicia sesión nuevamente.", "green");
        } catch (err) {
          showToast(err.detail || "No se pudo desactivar 2FA.", "error");
        }
      });
    },
  });
}

/* ==========================================================================
   Vista 3: Gestión de Usuarios, RBAC y Offboarding Express
   ========================================================================== */

async function renderUsersView() {
  const isAdmin = state.user.role?.name === "admin";
  const main = document.getElementById("main-content");

  main.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">Usuarios y Control RBAC</h2>
        <p class="page-subtitle">
          ${isAdmin ? "Gestiona identidades, roles, políticas 2FA y bajas de emergencia." : "Vista de supervisión de solo lectura."}
        </p>
      </div>
      ${
        isAdmin
          ? `<button id="new-user-btn" class="btn btn-primary" type="button">+ Nuevo usuario</button>`
          : `<span class="badge">Solo lectura</span>`
      }
    </div>

    <div class="kpi-grid">
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Total usuarios</div>
        <div id="usr-kpi-total" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Cuentas activas</div>
        <div id="usr-kpi-active" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Con 2FA TOTP</div>
        <div id="usr-kpi-2fa" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Desactivados</div>
        <div id="usr-kpi-inactive" class="kpi-value">—</div>
      </div>
    </div>

    <div class="toolbar">
      <input
        id="usr-search"
        class="input toolbar-grow"
        type="search"
        placeholder="Buscar por nombre o correo..."
        value="${escapeHtml(state.userFilters.search)}"
      />
      <select id="usr-role-filter" class="select">
        <option value="">Todos los roles</option>
        ${ALL_ROLES.map(
          (r) => `<option value="${r}" ${state.userFilters.role === r ? "selected" : ""}>${r}</option>`
        ).join("")}
      </select>
      <select id="usr-status-filter" class="select">
        <option value="all" ${state.userFilters.status === "all" ? "selected" : ""}>Todos los estados</option>
        <option value="active" ${state.userFilters.status === "active" ? "selected" : ""}>Activos</option>
        <option value="inactive" ${state.userFilters.status === "inactive" ? "selected" : ""}>Desactivados</option>
      </select>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Usuario</th>
            <th>Rol</th>
            <th>Estado</th>
            <th>2FA</th>
            <th>Acciones</th>
          </tr>
        </thead>
        <tbody id="users-tbody">
          <tr><td colspan="5">Cargando usuarios...</td></tr>
        </tbody>
      </table>
    </div>
  `;

  if (isAdmin) {
    document.getElementById("new-user-btn").addEventListener("click", openCreateUserModal);
  }

  const debouncedUserSearch = debounce((value) => {
    state.userFilters.search = value;
    paintUsersTable();
  }, 250);

  document.getElementById("usr-search").addEventListener("input", (e) => {
    debouncedUserSearch(e.target.value);
  });
  document.getElementById("usr-role-filter").addEventListener("change", (e) => {
    state.userFilters.role = e.target.value;
    loadUsersFromApi();
  });
  document.getElementById("usr-status-filter").addEventListener("change", (e) => {
    state.userFilters.status = e.target.value;
    loadUsersFromApi();
  });

  await loadUsersFromApi();
  bindSpotlightCards(main);
}

async function loadUsersFromApi() {
  const params = new URLSearchParams({ limit: "200" });
  if (state.userFilters.role) params.set("role", state.userFilters.role);
  if (state.userFilters.status === "active") params.set("is_active", "true");
  if (state.userFilters.status === "inactive") params.set("is_active", "false");

  try {
    state.cachedUsers = await apiRequest(`/users?${params.toString()}`);
    paintUsersTable();
  } catch (err) {
    showToast(err.detail || "No se pudo cargar la lista de usuarios.", "error");
  }
}

function paintUsersTable() {
  const tbody = document.getElementById("users-tbody");
  if (!tbody) return;
  const isAdmin = state.user.role?.name === "admin";
  const q = state.userFilters.search.trim().toLowerCase();

  const totalEl = document.getElementById("usr-kpi-total");
  const activeEl = document.getElementById("usr-kpi-active");
  const tfaEl = document.getElementById("usr-kpi-2fa");
  const inactiveEl = document.getElementById("usr-kpi-inactive");
  if (totalEl) totalEl.textContent = String(state.cachedUsers.length);
  if (activeEl) activeEl.textContent = String(state.cachedUsers.filter((x) => x.is_active).length);
  if (tfaEl) tfaEl.textContent = String(state.cachedUsers.filter((x) => x.totp_enabled).length);
  if (inactiveEl) inactiveEl.textContent = String(state.cachedUsers.filter((x) => !x.is_active).length);

  const filtered = state.cachedUsers.filter((u) => {
    if (!q) return true;
    return (
      u.full_name.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q)
    );
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--text-muted);">No hay usuarios que coincidan con el filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((u) => {
      const isSelf = u.id === state.user.id;
      const statusBadge = u.is_active
        ? `<span class="badge badge-green">Activo</span>`
        : `<span class="badge badge-red">Desactivado</span>`;

      const twoFaBadges = `
        <div style="display:flex; flex-direction:column; gap:4px; align-items:flex-start;">
          <span class="badge ${u.totp_enabled ? "badge-green" : ""}">
            ${u.totp_enabled ? "TOTP activo" : "Sin TOTP"}
          </span>
          ${
            isAdmin
              ? `<label class="switch-inline">
                  <input type="checkbox" class="toggle-totp-req" data-id="${u.id}" ${u.totp_required ? "checked" : ""} />
                  <span>Obligatorio</span>
                </label>`
              : u.totp_required
                ? `<span class="badge badge-amber">Obligatorio</span>`
                : ""
          }
        </div>
      `;

      let actionsHtml = `<span style="color:var(--text-muted); font-size:12px;">Sin permisos de edición</span>`;
      if (isAdmin) {
        actionsHtml = `
          <div class="actions-cell">
            <button type="button" class="btn btn-secondary btn-sm edit-user-btn" data-id="${u.id}">Editar</button>
            ${
              u.totp_enabled
                ? `<button type="button" class="btn btn-secondary btn-sm reset-2fa-btn" data-id="${u.id}">Resetear 2FA</button>`
                : ""
            }
            ${
              !isSelf && u.is_active
                ? `<button type="button" class="btn btn-danger btn-sm offboard-btn" data-id="${u.id}">Offboarding Express</button>`
                : ""
            }
            ${
              !u.is_active
                ? `<button type="button" class="btn btn-secondary btn-sm reactivate-btn" data-id="${u.id}">Reactivar</button>`
                : ""
            }
            ${isSelf ? `<span class="badge badge-slate">Tu cuenta</span>` : ""}
          </div>
        `;
      }

      const initials = u.full_name
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((part) => part[0].toUpperCase())
        .join("") || "U";

      return `
        <tr>
          <td>
            <div class="user-row-cell">
              <span class="user-avatar" aria-hidden="true">${escapeHtml(initials)}</span>
              <div>
                <div style="font-weight:600;">${escapeHtml(u.full_name)}</div>
                <div style="font-size:12px; color:var(--text-muted);">${escapeHtml(u.email)}</div>
              </div>
            </div>
          </td>
          <td><span class="badge badge-slate">${escapeHtml(u.role.name)}</span></td>
          <td>${statusBadge}</td>
          <td>${twoFaBadges}</td>
          <td>${actionsHtml}</td>
        </tr>
      `;
    })
    .join("");

  if (!isAdmin) return;

  tbody.querySelectorAll(".edit-user-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const user = state.cachedUsers.find((x) => x.id === Number(btn.getAttribute("data-id")));
      if (user) openEditUserModal(user);
    });
  });

  tbody.querySelectorAll(".toggle-totp-req").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const userId = Number(chk.getAttribute("data-id"));
      const totp_required = chk.checked;
      try {
        await apiRequest(`/users/${userId}/2fa-policy`, {
          method: "PATCH",
          body: { totp_required },
        });
        showToast("Política 2FA actualizada.", "success");
        await loadUsersFromApi();
      } catch (err) {
        chk.checked = !totp_required;
        showToast(err.detail || "No se pudo actualizar la política 2FA.", "error");
      }
    });
  });

  tbody.querySelectorAll(".reset-2fa-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const user = state.cachedUsers.find((x) => x.id === Number(btn.getAttribute("data-id")));
      if (!user) return;
      showConfirmModal({
        title: "Resetear 2FA del usuario",
        message: `Se eliminará el secreto TOTP y los códigos de respaldo de ${user.full_name}. También se invalidarán sus sesiones actuales.`,
        confirmText: "Resetear 2FA",
        confirmVariant: "danger",
        onConfirm: async () => {
          try {
            await apiRequest(`/users/${user.id}/2fa-policy`, {
              method: "PATCH",
              body: { reset_2fa: true },
            });
            closeModal();
            showToast(`2FA restablecido para ${user.email}.`, "success");
            await loadUsersFromApi();
          } catch (err) {
            showToast(err.detail || "Error al resetear 2FA.", "error");
          }
        },
      });
    });
  });

  tbody.querySelectorAll(".offboard-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const user = state.cachedUsers.find((x) => x.id === Number(btn.getAttribute("data-id")));
      if (!user) return;
      showConfirmModal({
        title: "Confirmar Offboarding Express",
        message: `¿Ejecutar baja de emergencia inmediata para ${user.full_name} (${user.email})?`,
        detailsHtml: `
          <div class="alert alert-red" style="margin-top:10px; margin-bottom:0;">
            <span>Esta acción desactivará la cuenta e invalidará al instante todos sus JWT de acceso, refresh tokens activos y tickets SSO pendientes.</span>
          </div>
        `,
        confirmText: "Ejecutar Offboarding Express",
        confirmVariant: "danger",
        onConfirm: async () => {
          try {
            const res = await apiRequest(`/users/${user.id}/offboard`, { method: "POST" });
            closeModal();
            playOffboardAlert();
            showModal({
              title: "Offboarding Express completado",
              bodyHtml: `
                <div class="alert alert-green">
                  <span>Acceso revocado atómicamente para <strong>${escapeHtml(res.email)}</strong>.</span>
                </div>
                <ul style="margin:0; padding-left:18px; color:var(--text-secondary);">
                  <li>Estado de cuenta: <strong>Desactivada</strong></li>
                  <li>Nueva versión de token: <strong>${res.token_version}</strong></li>
                  <li>Refresh tokens revocados: <strong>${res.refresh_tokens_revoked}</strong></li>
                  <li>Tickets SSO invalidados: <strong>${res.sso_tickets_revoked}</strong></li>
                </ul>
              `,
              footerHtml: `<button id="off-done-btn" class="btn btn-primary" type="button">Entendido</button>`,
              onMount: () => {
                document.getElementById("off-done-btn").addEventListener("click", closeModal);
              },
            });
            await loadUsersFromApi();
          } catch (err) {
            showToast(err.detail || "No se pudo ejecutar el offboarding.", "error");
          }
        },
      });
    });
  });

  tbody.querySelectorAll(".reactivate-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const userId = Number(btn.getAttribute("data-id"));
      try {
        await apiRequest(`/users/${userId}/reactivate`, { method: "POST" });
        showToast("Cuenta reactivada correctamente.", "success");
        await loadUsersFromApi();
      } catch (err) {
        showToast(err.detail || "Error al reactivar la cuenta.", "error");
      }
    });
  });
}

function openCreateUserModal() {
  showModal({
    title: "Nuevo usuario corporativo",
    bodyHtml: `
      <form id="create-user-form">
        <div class="form-group">
          <label class="form-label" for="cu-name">Nombre completo</label>
          <input id="cu-name" class="input" type="text" required minlength="2" />
        </div>
        <div class="form-group">
          <label class="form-label" for="cu-email">Correo corporativo</label>
          <input id="cu-email" class="input" type="email" required />
        </div>
        <div class="form-group">
          <label class="form-label" for="cu-role">Rol RBAC</label>
          <select id="cu-role" class="select">
            ${ALL_ROLES.map(
              (r) => `<option value="${r}" ${r === "empleado" ? "selected" : ""}>${r} — ${ROLE_DESCRIPTIONS[r]}</option>`
            ).join("")}
          </select>
        </div>
        <div class="form-group">
          <label class="form-label" for="cu-pwd">Contraseña inicial</label>
          <input id="cu-pwd" class="input" type="password" required />
          <small style="color:var(--text-muted);">Mínimo 8 caracteres, mayúscula, minúscula, número y símbolo.</small>
        </div>
        <div class="modal-footer">
          <button id="cu-cancel" class="btn btn-secondary" type="button">Cancelar</button>
          <button class="btn btn-primary" type="submit">Crear usuario</button>
        </div>
      </form>
    `,
    onMount: () => {
      document.getElementById("cu-cancel").addEventListener("click", closeModal);
      document.getElementById("create-user-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const full_name = document.getElementById("cu-name").value.trim();
        const email = document.getElementById("cu-email").value.trim();
        const role = document.getElementById("cu-role").value;
        const password = document.getElementById("cu-pwd").value;

        if (!evaluatePasswordPolicy(password).valid) {
          showToast("La contraseña no cumple con la política de complejidad.", "warning");
          return;
        }

        try {
          await apiRequest("/users", {
            method: "POST",
            body: { full_name, email, role, password },
          });
          closeModal();
          showToast("Usuario creado correctamente.", "success");
          await loadUsersFromApi();
        } catch (err) {
          showToast(err.detail || "No se pudo crear el usuario.", "error");
        }
      });
    },
  });
}

function openEditUserModal(user) {
  showModal({
    title: `Editar usuario #${user.id}`,
    bodyHtml: `
      <form id="edit-user-form">
        <div class="form-group">
          <label class="form-label" for="eu-name">Nombre completo</label>
          <input id="eu-name" class="input" type="text" value="${escapeHtml(user.full_name)}" required minlength="2" />
        </div>
        <div class="form-group">
          <label class="form-label" for="eu-email">Correo corporativo</label>
          <input id="eu-email" class="input" type="email" value="${escapeHtml(user.email)}" required />
        </div>
        <div class="form-group">
          <label class="form-label" for="eu-role">Rol RBAC (cambiar rol revoca tokens previos)</label>
          <select id="eu-role" class="select">
            ${ALL_ROLES.map(
              (r) => `<option value="${r}" ${user.role.name === r ? "selected" : ""}>${r} — ${ROLE_DESCRIPTIONS[r]}</option>`
            ).join("")}
          </select>
        </div>
        <div class="modal-footer">
          <button id="eu-cancel" class="btn btn-secondary" type="button">Cancelar</button>
          <button class="btn btn-primary" type="submit">Guardar cambios</button>
        </div>
      </form>
    `,
    onMount: () => {
      document.getElementById("eu-cancel").addEventListener("click", closeModal);
      document.getElementById("edit-user-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const full_name = document.getElementById("eu-name").value.trim();
        const email = document.getElementById("eu-email").value.trim();
        const role = document.getElementById("eu-role").value;

        try {
          if (full_name !== user.full_name || email !== user.email) {
            await apiRequest(`/users/${user.id}`, {
              method: "PUT",
              body: { full_name, email },
            });
          }
          if (role !== user.role.name) {
            await apiRequest(`/users/${user.id}/role`, {
              method: "PATCH",
              body: { role },
            });
          }
          closeModal();
          showToast("Usuario actualizado correctamente.", "success");
          await loadUsersFromApi();
        } catch (err) {
          showToast(err.detail || "No se pudo actualizar el usuario.", "error");
        }
      });
    },
  });
}

/* ==========================================================================
   Vista 4: Matriz de Aplicaciones
   ========================================================================== */

async function renderAppsMatrixView() {
  const isAdmin = state.user.role?.name === "admin";
  const main = document.getElementById("main-content");

  main.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">Matriz de Aplicaciones</h2>
        <p class="page-subtitle">Define qué roles tienen acceso SSO a cada aplicación corporativa.</p>
      </div>
      ${isAdmin ? "" : `<span class="badge">Solo lectura</span>`}
    </div>
    <div id="apps-matrix-list" class="grid-2">
      <div class="card">Cargando matriz de permisos...</div>
    </div>
  `;

  try {
    const apps = await apiRequest("/apps");
    const container = document.getElementById("apps-matrix-list");

    container.innerHTML = apps
      .map(
        (app) => `
        <section class="card" data-app-id="${app.id}">
          <div class="card-header">
            <div>
              <h3 class="card-title">${escapeHtml(app.name)}</h3>
              <p class="card-subtitle">${escapeHtml(app.slug)} · ${escapeHtml(app.url)}</p>
            </div>
            <span class="badge ${app.is_active ? "badge-green" : "badge-red"}">
              ${app.is_active ? "Activa" : "Inactiva"}
            </span>
          </div>
          <p style="margin:0 0 12px; color:var(--text-secondary); font-size:13px;">
            ${escapeHtml(app.description)}
          </p>
          <div style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px;">
            ${ALL_ROLES.map(
              (r) => `
              <label class="checkbox-chip">
                <input
                  type="checkbox"
                  class="app-role-chk"
                  value="${r}"
                  ${app.roles.includes(r) ? "checked" : ""}
                  ${isAdmin ? "" : "disabled"}
                />
                <span>${r}</span>
              </label>
            `
            ).join("")}
          </div>
          ${
            isAdmin
              ? `<button type="button" class="btn btn-primary btn-sm save-app-roles-btn" data-app-id="${app.id}">
                   Guardar permisos
                 </button>`
              : ""
          }
        </section>
      `
      )
      .join("");

    if (!isAdmin) return;

    container.querySelectorAll(".save-app-roles-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const appId = Number(btn.getAttribute("data-app-id"));
        const card = container.querySelector(`section[data-app-id="${appId}"]`);
        const roles = Array.from(card.querySelectorAll(".app-role-chk:checked")).map(
          (chk) => chk.value
        );

        btn.disabled = true;
        try {
          await apiRequest(`/apps/${appId}/roles`, {
            method: "PUT",
            body: { roles },
          });
          showToast("Permisos de aplicación actualizados.", "success");
        } catch (err) {
          showToast(err.detail || "No se pudieron guardar los permisos.", "error");
        } finally {
          btn.disabled = false;
        }
      });
    });
  } catch (err) {
    showToast(err.detail || "Error al cargar aplicaciones.", "error");
  }
}

/* ==========================================================================
   Vista 5: Auditoría Inmutable SHA-256
   ========================================================================== */

async function renderAuditView() {
  const main = document.getElementById("main-content");
  main.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">Auditoría Inmutable</h2>
        <p class="page-subtitle">Bitácora encadenada con SHA-256 verificable y exportación de evidencias.</p>
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <button id="audit-verify-btn" class="btn btn-primary" type="button">Verificar integridad SHA-256</button>
        <button id="audit-export-csv" class="btn btn-secondary" type="button">Exportar CSV</button>
        <button id="audit-export-json" class="btn btn-secondary" type="button">Exportar JSON</button>
      </div>
    </div>

    <div id="audit-verify-banner" class="alert hidden"></div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Registros cargados</div>
        <div id="kpi-total" class="kpi-value">—</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Estado SHA-256</div>
        <div id="kpi-chain-status" class="kpi-value" style="font-size:18px;">Sin verificar</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Eventos hoy / Bajas express</div>
        <div id="kpi-today-offboard" class="kpi-value">—</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Total usuarios</div>
        <div id="usr-kpi-total" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Cuentas activas</div>
        <div id="usr-kpi-active" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Con 2FA TOTP</div>
        <div id="usr-kpi-2fa" class="kpi-value">—</div>
      </div>
      <div class="kpi-card spotlight-card">
        <div class="kpi-label">Desactivados</div>
        <div id="usr-kpi-inactive" class="kpi-value">—</div>
      </div>
    </div>

    <div class="toolbar">
      <input id="aud-action" class="input" type="text" placeholder="Acción (ej. user.offboarded)" value="${escapeHtml(state.auditFilters.action)}" />
      <input id="aud-target" class="input" type="text" placeholder="Objetivo (ej. nube-corporativa)" value="${escapeHtml(state.auditFilters.target)}" />
      <input id="aud-from" class="input" type="datetime-local" value="${escapeHtml(state.auditFilters.date_from)}" title="Desde" />
      <input id="aud-to" class="input" type="datetime-local" value="${escapeHtml(state.auditFilters.date_to)}" title="Hasta" />
      <button id="aud-apply" class="btn btn-secondary" type="button">Filtrar</button>
      <button id="aud-clear" class="btn btn-ghost" type="button">Limpiar</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Fecha (UTC/Local)</th>
            <th>Evento</th>
            <th>Actor</th>
            <th>Objetivo</th>
            <th>IP</th>
            <th>Hash SHA-256</th>
            <th>Detalle</th>
          </tr>
        </thead>
        <tbody id="audit-tbody">
          <tr><td colspan="8">Cargando bitácora...</td></tr>
        </tbody>
      </table>
    </div>

    <div style="display:flex; justify-content:space-between; align-items:center; margin-top:14px;">
      <span id="audit-page-info" style="font-size:13px; color:var(--text-muted);"></span>
      <div style="display:flex; gap:8px;">
        <button id="audit-prev" class="btn btn-secondary btn-sm" type="button">Anterior</button>
        <button id="audit-next" class="btn btn-secondary btn-sm" type="button">Siguiente</button>
      </div>
    </div>
  `;

  document.getElementById("audit-verify-btn").addEventListener("click", verifyAuditIntegrity);
  document.getElementById("audit-export-csv").addEventListener("click", async () => {
    try {
      await downloadAuthenticatedFile("/audit/export?format=csv", "pymeguard_audit_logs.csv");
      showToast("Exportación CSV descargada.", "success");
    } catch (err) {
      showToast(err.detail || "No se pudo exportar el CSV.", "error");
    }
  });
  document.getElementById("audit-export-json").addEventListener("click", async () => {
    try {
      await downloadAuthenticatedFile("/audit/export?format=json", "pymeguard_audit_logs.json");
      showToast("Exportación JSON descargada.", "success");
    } catch (err) {
      showToast(err.detail || "No se pudo exportar el JSON.", "error");
    }
  });

  const applyAuditFilters = () => {
    state.auditFilters.action = document.getElementById("aud-action").value.trim();
    state.auditFilters.target = document.getElementById("aud-target").value.trim();
    state.auditFilters.date_from = document.getElementById("aud-from").value;
    state.auditFilters.date_to = document.getElementById("aud-to").value;
    state.auditFilters.skip = 0;
    loadAuditLogs();
  };

  const debouncedAuditFilters = debounce(applyAuditFilters, 250);
  document.getElementById("aud-action").addEventListener("input", debouncedAuditFilters);
  document.getElementById("aud-target").addEventListener("input", debouncedAuditFilters);
  document.getElementById("aud-apply").addEventListener("click", applyAuditFilters);

  document.getElementById("aud-clear").addEventListener("click", () => {
    state.auditFilters = { action: "", target: "", date_from: "", date_to: "", skip: 0, limit: 20 };
    renderAuditView();
  });

  document.getElementById("audit-prev").addEventListener("click", () => {
    if (state.auditFilters.skip >= state.auditFilters.limit) {
      state.auditFilters.skip -= state.auditFilters.limit;
      loadAuditLogs();
    }
  });
  document.getElementById("audit-next").addEventListener("click", () => {
    state.auditFilters.skip += state.auditFilters.limit;
    loadAuditLogs();
  });

  await Promise.all([loadAuditLogs(), loadAuditKpis()]);
}

async function loadAuditKpis() {
  try {
    const sample = await apiRequest("/audit/logs?limit=200");
    const todayStr = new Date().toISOString().slice(0, 10);
    const todayCount = sample.filter((e) => (e.timestamp || "").startsWith(todayStr)).length;
    const offboardCount = sample.filter((e) => e.action === "user.offboarded").length;

    const totalEl = document.getElementById("kpi-total");
    const todayEl = document.getElementById("kpi-today-offboard");
    if (totalEl) totalEl.textContent = sample.length === 200 ? "200+" : String(sample.length);
    if (todayEl) todayEl.textContent = `${todayCount} hoy / ${offboardCount} bajas`;
  } catch {
    // Silencioso si falla carga secundaria de KPIs
  }
}

async function verifyAuditIntegrity() {
  const btn = document.getElementById("audit-verify-btn");
  const banner = document.getElementById("audit-verify-banner");
  const statusKpi = document.getElementById("kpi-chain-status");
  const totalEl = document.getElementById("kpi-total");

  btn.disabled = true;
  try {
    const res = await apiRequest("/audit/verify");
    state.auditVerifyResult = res;
    if (totalEl) totalEl.textContent = String(res.total_records);

    if (res.valid) {
      banner.className = "alert alert-green";
      banner.textContent = `Cadena SHA-256 íntegra: ${res.total_records} registros verificados sin alteraciones (${formatDateTime(res.checked_at)}).`;
      if (statusKpi) {
        statusKpi.textContent = "Cadena íntegra";
        statusKpi.style.color = "var(--green)";
      }
      playSuccess();
      showToast("Integridad criptográfica verificada.", "success");
    } else {
      banner.className = "alert alert-red";
      banner.textContent = `ALERTA DE INTEGRIDAD: Alteración detectada en el registro ID #${res.broken_at_id}. Motivo: ${res.reason}`;
      if (statusKpi) {
        statusKpi.textContent = `Rota en ID #${res.broken_at_id}`;
        statusKpi.style.color = "var(--red)";
      }
      playError();
      showToast(`Integridad comprometida en registro #${res.broken_at_id}.`, "error");
    }
  } catch (err) {
    showToast(err.detail || "No se pudo verificar la cadena.", "error");
  } finally {
    btn.disabled = false;
  }
}

function getActionBadgeClass(action) {
  if (action.includes("offboarded") || action.includes("failed") || action.includes("denied") || action.includes("reuse_detected")) {
    return "badge-red";
  }
  if (action.includes("2fa") || action.includes("role_changed") || action.includes("password")) {
    return "badge-amber";
  }
  if (action.includes("success") || action.includes("exchanged") || action.includes("created") || action.includes("reactivated")) {
    return "badge-green";
  }
  return "badge-slate";
}

async function loadAuditLogs() {
  const f = state.auditFilters;
  const params = new URLSearchParams({
    skip: String(f.skip),
    limit: String(f.limit),
  });
  if (f.action) params.set("action", f.action);
  if (f.target) params.set("target", f.target);
  if (f.date_from) params.set("date_from", new Date(f.date_from).toISOString());
  if (f.date_to) params.set("date_to", new Date(f.date_to).toISOString());

  try {
    const logs = await apiRequest(`/audit/logs?${params.toString()}`);
    const tbody = document.getElementById("audit-tbody");
    const pageInfo = document.getElementById("audit-page-info");
    const prevBtn = document.getElementById("audit-prev");
    const nextBtn = document.getElementById("audit-next");

    if (prevBtn) prevBtn.disabled = f.skip === 0;
    if (nextBtn) nextBtn.disabled = logs.length < f.limit;
    if (pageInfo) {
      pageInfo.textContent = `Mostrando registros ${f.skip + 1} - ${f.skip + logs.length}`;
    }

    if (!logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:var(--text-muted);">No hay registros de auditoría para estos filtros.</td></tr>`;
      return;
    }

    tbody.innerHTML = logs
      .map(
        (entry) => `
        <tr>
          <td><strong>#${entry.id}</strong></td>
          <td style="white-space:nowrap;">${escapeHtml(formatDateTime(entry.timestamp))}</td>
          <td><span class="badge ${getActionBadgeClass(entry.action)}">${escapeHtml(entry.action)}</span></td>
          <td>${entry.actor_id !== null ? `user:${entry.actor_id}` : "Sistema"}</td>
          <td>${escapeHtml(entry.target || "—")}</td>
          <td class="mono-truncate">${escapeHtml(entry.ip_address || "—")}</td>
          <td class="mono-truncate">${escapeHtml(truncateHash(entry.current_hash))}</td>
          <td>
            <button type="button" class="btn btn-secondary btn-sm audit-detail-btn" data-id="${entry.id}">
              Ver detalle
            </button>
          </td>
        </tr>
      `
      )
      .join("");

    tbody.querySelectorAll(".audit-detail-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const entry = logs.find((x) => x.id === Number(btn.getAttribute("data-id")));
        if (!entry) return;
        let formattedDetails = entry.details || "(sin detalles)";
        try {
          if (entry.details) {
            formattedDetails = JSON.stringify(JSON.parse(entry.details), null, 2);
          }
        } catch {
          // Deja texto plano si no es JSON
        }

        showModal({
          title: `Registro de Auditoría #${entry.id}`,
          bodyHtml: `
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:12px;">
              <div><span class="form-label">Evento</span><div><strong>${escapeHtml(entry.action)}</strong></div></div>
              <div><span class="form-label">Fecha</span><div>${escapeHtml(formatDateTime(entry.timestamp))}</div></div>
              <div><span class="form-label">Actor</span><div>${entry.actor_id !== null ? `user:${entry.actor_id}` : "Sistema"}</div></div>
              <div><span class="form-label">Objetivo / IP</span><div>${escapeHtml(entry.target || "—")} · ${escapeHtml(entry.ip_address || "—")}</div></div>
            </div>
            <span class="form-label">Detalles (JSON)</span>
            <pre class="pre-json">${escapeHtml(formattedDetails)}</pre>
            <span class="form-label">prev_hash</span>
            <pre class="pre-json">${escapeHtml(entry.prev_hash || "—")}</pre>
            <span class="form-label">current_hash (SHA-256)</span>
            <pre class="pre-json">${escapeHtml(entry.current_hash || "—")}</pre>
          `,
          footerHtml: `<button id="aud-det-close" class="btn btn-primary" type="button">Cerrar</button>`,
          onMount: () => {
            document.getElementById("aud-det-close").addEventListener("click", closeModal);
          },
        });
      });
    });
  } catch (err) {
    showToast(err.detail || "No se pudo cargar la bitácora de auditoría.", "error");
  }
}

/* ==========================================================================
   Arranque de la aplicación
   ========================================================================== */

function init() {
  initTheme(THEME_BUTTON_IDS);
  THEME_BUTTON_IDS.forEach((id) => {
    const btn = document.getElementById(id);
    if (btn) btn.addEventListener("click", () => toggleTheme(THEME_BUTTON_IDS));
  });

  updateSoundButtons();
  ["landing-sound-toggle", "auth-sound-toggle", "workspace-sound-toggle"].forEach((id) => {
    const btn = document.getElementById(id);
    if (btn) btn.addEventListener("click", () => toggleSound());
  });
  bindGlobalInteractiveSounds();

  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.add("open");
    document.getElementById("sidebar-overlay").classList.add("open");
  });
  document.getElementById("sidebar-overlay").addEventListener("click", closeMobileDrawer);

  setSessionRevokedHandler((msg) => {
    playError();
    showAuthView(msg, "red");
    showToast(msg, "error");
  });

  bindAuthEvents();
  initInteractiveEffects();

  if (getAccessToken()) {
    enterWorkspace();
  } else {
    showLandingView();
  }
}

init();
