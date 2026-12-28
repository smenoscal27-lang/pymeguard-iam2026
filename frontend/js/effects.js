/**
 * Efectos visuales dinámicos e interacción con el mouse para Bastion IAM:
 * 1. Malla interactiva en Canvas (activa en Inicio y sutil en el Dashboard).
 * 2. Halo magnético que sigue al puntero en tiempo real.
 * 3. Inclinación 3D (tilt parallax multicapa) sobre la imagen de referencia y badges flotantes.
 * 4. Iluminación focal (spotlight) en tarjetas y KPIs.
 * 5. Scroll reveal progresivo y pestañas interactivas de arquitectura.
 */

import { playClick } from "./sound.js";

function isReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function initInteractiveCanvas(canvasId, visibilityCheck, options = {}) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || isReducedMotion()) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const nodeCount = options.nodeCount || 52;
  const linkDist = options.linkDist || 150;
  const mouseDist = options.mouseDist || 195;
  const opacityScale = options.opacityScale || 1;

  let width = 0;
  let height = 0;
  const mouse = { x: -9999, y: -9999, active: false };
  const nodes = [];

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function seedNodes() {
    nodes.length = 0;
    for (let i = 0; i < nodeCount; i += 1) {
      nodes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.48,
        vy: (Math.random() - 0.5) * 0.48,
        r: Math.random() * 1.5 + 1.1,
      });
    }
  }

  resize();
  seedNodes();

  window.addEventListener("resize", () => {
    resize();
    seedNodes();
  });

  window.addEventListener("mousemove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
    mouse.active = true;
  });

  window.addEventListener("mouseleave", () => {
    mouse.active = false;
  });

  function renderFrame() {
    if (visibilityCheck()) {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      const baseRgb = isDark ? "255, 255, 255" : "10, 10, 10";

      ctx.clearRect(0, 0, width, height);

      // Halo sutil centrado en el puntero
      if (mouse.active) {
        const grad = ctx.createRadialGradient(mouse.x, mouse.y, 0, mouse.x, mouse.y, mouseDist);
        grad.addColorStop(0, `rgba(${baseRgb}, ${(isDark ? 0.08 : 0.045) * opacityScale})`);
        grad.addColorStop(1, `rgba(${baseRgb}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(mouse.x, mouse.y, mouseDist, 0, Math.PI * 2);
        ctx.fill();
      }

      for (let i = 0; i < nodes.length; i += 1) {
        const n = nodes[i];
        n.x += n.vx;
        n.y += n.vy;

        if (n.x < 0 || n.x > width) n.vx *= -1;
        if (n.y < 0 || n.y > height) n.vy *= -1;

        if (mouse.active) {
          const dx = mouse.x - n.x;
          const dy = mouse.y - n.y;
          const dist = Math.hypot(dx, dy);
          if (dist < mouseDist && dist > 1) {
            const force = (mouseDist - dist) / mouseDist;
            n.x -= (dx / dist) * force * 0.7;
            n.y -= (dy / dist) * force * 0.7;
          }
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${baseRgb}, ${(isDark ? 0.34 : 0.24) * opacityScale})`;
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j += 1) {
          const m = nodes[j];
          const dx = n.x - m.x;
          const dy = n.y - m.y;
          const dist = Math.hypot(dx, dy);
          if (dist < linkDist) {
            const alpha = (1 - dist / linkDist) * (isDark ? 0.16 : 0.11) * opacityScale;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(m.x, m.y);
            ctx.strokeStyle = `rgba(${baseRgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }

        if (mouse.active) {
          const dx = n.x - mouse.x;
          const dy = n.y - mouse.y;
          const dist = Math.hypot(dx, dy);
          if (dist < mouseDist) {
            const alpha = (1 - dist / mouseDist) * (isDark ? 0.32 : 0.22) * opacityScale;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(mouse.x, mouse.y);
            ctx.strokeStyle = `rgba(${baseRgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }
    }

    window.requestAnimationFrame(renderFrame);
  }

  window.requestAnimationFrame(renderFrame);
}

function initHeroMouseTilt() {
  const card = document.getElementById("hero-tilt-card");
  if (!card || isReducedMotion()) return;

  const floaters = card.querySelectorAll(".hero-float-badge");

  card.addEventListener("mousemove", (e) => {
    const rect = card.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / rect.width - 0.5;
    const relY = (e.clientY - rect.top) / rect.height - 0.5;
    const rotateY = relX * 10;
    const rotateX = -relY * 10;
    card.style.transform = `perspective(1000px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateY(-2px)`;
    card.style.setProperty("--mx", `${((relX + 0.5) * 100).toFixed(1)}%`);
    card.style.setProperty("--my", `${((relY + 0.5) * 100).toFixed(1)}%`);

    floaters.forEach((badge, idx) => {
      const depth = idx === 0 ? 18 : -16;
      badge.style.transform = `translate3d(${(relX * depth).toFixed(1)}px, ${(relY * depth).toFixed(1)}px, 28px)`;
    });
  });

  card.addEventListener("mouseleave", () => {
    card.style.transform = "perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)";
    floaters.forEach((badge) => {
      badge.style.transform = "translate3d(0px, 0px, 0px)";
    });
  });
}

export function bindSpotlightCards(root = document) {
  if (isReducedMotion()) return;
  root.querySelectorAll(".spotlight-card").forEach((el) => {
    if (el.dataset.spotlightBound === "1") return;
    el.dataset.spotlightBound = "1";
    el.addEventListener("mousemove", (e) => {
      const rect = el.getBoundingClientRect();
      const x = ((e.clientX - rect.left) / rect.width) * 100;
      const y = ((e.clientY - rect.top) / rect.height) * 100;
      el.style.setProperty("--mx", `${x.toFixed(1)}%`);
      el.style.setProperty("--my", `${y.toFixed(1)}%`);
    });
  });
}

function initScrollReveal() {
  const items = document.querySelectorAll(".reveal");
  if (!items.length) return;

  if (isReducedMotion() || typeof IntersectionObserver === "undefined") {
    items.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.08 }
  );

  items.forEach((el) => observer.observe(el));
}

function initArchitectureTabs() {
  const tabs = document.querySelectorAll(".arch-tab");
  const panels = document.querySelectorAll(".arch-panel");
  if (!tabs.length || !panels.length) return;

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-arch-tab");
      tabs.forEach((t) => t.classList.toggle("active", t === tab));
      panels.forEach((p) => {
        p.classList.toggle("hidden", p.getAttribute("data-arch-panel") !== target);
      });
      playClick();
    });
  });
}

export function initInteractiveEffects() {
  const landingEl = document.getElementById("landing-view");
  const workspaceEl = document.getElementById("workspace-view");

  initInteractiveCanvas(
    "landing-bg-canvas",
    () => Boolean(landingEl && !landingEl.classList.contains("hidden")),
    { nodeCount: 54, linkDist: 155, mouseDist: 195, opacityScale: 1 }
  );

  initInteractiveCanvas(
    "workspace-bg-canvas",
    () => Boolean(workspaceEl && !workspaceEl.classList.contains("hidden")),
    { nodeCount: 34, linkDist: 135, mouseDist: 165, opacityScale: 0.58 }
  );

  initHeroMouseTilt();
  bindSpotlightCards(document);
  initScrollReveal();
  initArchitectureTabs();
}
