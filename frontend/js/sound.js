/**
 * Motor de sonidos táctiles UI mediante Web Audio API (cero archivos externos).
 * - Respeta las políticas de reproducción automática de navegadores.
 * - Permite activar/silenciar desde la interfaz (persistido en localStorage).
 */

const SOUND_KEY = "pymeguard_sound";

let audioCtx = null;
let lastHoverTime = 0;

export function isSoundEnabled() {
  const saved = localStorage.getItem(SOUND_KEY);
  return saved === null ? true : saved === "on";
}

export function setSoundEnabled(enabled) {
  localStorage.setItem(SOUND_KEY, enabled ? "on" : "off");
  updateSoundButtons();
}

export function toggleSound() {
  const next = !isSoundEnabled();
  setSoundEnabled(next);
  if (next) playClick();
  return next;
}

export function updateSoundButtons() {
  const enabled = isSoundEnabled();
  const label = enabled ? "Sonido: ON" : "Sonido: OFF";
  const icon = enabled
    ? `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>`
    : `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>`;

  ["landing-sound-toggle", "auth-sound-toggle", "workspace-sound-toggle"].forEach(
    (id) => {
      const btn = document.getElementById(id);
      if (btn) {
        btn.innerHTML = `${icon}<span>${label}</span>`;
        btn.setAttribute("aria-pressed", String(enabled));
      }
    }
  );
}

function getContext() {
  if (!isSoundEnabled()) return null;
  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) return null;
  if (!audioCtx) {
    try {
      audioCtx = new Ctx();
    } catch {
      return null;
    }
  }
  if (audioCtx.state === "suspended") {
    audioCtx.resume().catch(() => {});
  }
  return audioCtx;
}

function playTone({
  startFreq,
  endFreq,
  duration = 0.05,
  type = "sine",
  gainPeak = 0.03,
  delay = 0,
}) {
  const ctx = getContext();
  if (!ctx) return;

  try {
    const now = ctx.currentTime + delay;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();

    osc.type = type;
    osc.frequency.setValueAtTime(startFreq, now);
    if (endFreq !== undefined && endFreq !== startFreq) {
      osc.frequency.exponentialRampToValueAtTime(Math.max(20, endFreq), now + duration);
    }

    gain.gain.setValueAtTime(0.0001, now);
    gain.gain.linearRampToValueAtTime(gainPeak, now + 0.006);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + duration);

    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + duration + 0.01);
  } catch {
    // Silencioso si el navegador aún bloquea AudioContext antes del primer gesto
  }
}

export function playHoverTick() {
  const now = performance.now();
  if (now - lastHoverTime < 85) return;
  lastHoverTime = now;
  playTone({ startFreq: 1320, endFreq: 980, duration: 0.022, type: "sine", gainPeak: 0.012 });
}

export function playClick() {
  playTone({ startFreq: 680, endFreq: 310, duration: 0.038, type: "triangle", gainPeak: 0.032 });
}

export function playSuccess() {
  playTone({ startFreq: 523.25, endFreq: 523.25, duration: 0.09, type: "sine", gainPeak: 0.038, delay: 0 });
  playTone({ startFreq: 783.99, endFreq: 783.99, duration: 0.14, type: "sine", gainPeak: 0.04, delay: 0.075 });
}

export function playError() {
  playTone({ startFreq: 240, endFreq: 170, duration: 0.11, type: "triangle", gainPeak: 0.045, delay: 0 });
  playTone({ startFreq: 185, endFreq: 140, duration: 0.13, type: "triangle", gainPeak: 0.04, delay: 0.09 });
}

export function playOffboardAlert() {
  playTone({ startFreq: 587.33, endFreq: 392.0, duration: 0.12, type: "triangle", gainPeak: 0.045, delay: 0 });
  playTone({ startFreq: 392.0, endFreq: 261.63, duration: 0.18, type: "triangle", gainPeak: 0.045, delay: 0.11 });
}

export function bindGlobalInteractiveSounds() {
  document.addEventListener("pointerenter", (e) => {
    const target = e.target instanceof Element
      ? e.target.closest(".spotlight-card, .nav-item, .demo-chip, .arch-tab")
      : null;
    if (target) playHoverTick();
  }, true);

  document.addEventListener("click", (e) => {
    const target = e.target instanceof Element
      ? e.target.closest("button:not(:disabled), .demo-chip, .arch-tab, .faq-item summary")
      : null;
    if (target && !target.id.includes("sound-toggle")) {
      playClick();
    }
  });
}
