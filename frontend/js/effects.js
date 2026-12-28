/**
 * Efectos visuales dinámicos en Blanco y Negro para Bastion IAM:
 * 1. Fondo animado con malla/constelación de nodos en Canvas que reacciona al cursor.
 * 2. Inclinación 3D (tilt parallax) suave con el mouse sobre la imagen de referencia.
 * 3. Iluminación focal (spotlight) sutil siguiendo el puntero en tarjetas.
 * 4. Aparición progresiva al hacer scroll (IntersectionObserver).
 */

function isReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function initBackgroundCanvas() {
  const canvas = document.getElementById("landing-bg-canvas");
  const landing = document.getElementById("landing-view");
  if (!canvas || !landing || isReducedMotion()) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  const mouse = { x: -9999, y: -9999, active: false };
  const nodes = [];
  const NODE_COUNT = 46;
  const LINK_DIST = 145;
  const MOUSE_DIST = 180;

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function seedNodes() {
    nodes.length = 0;
    for (let i = 0; i < NODE_COUNT; i += 1) {
      nodes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.42,
        vy: (Math.random() - 0.5) * 0.42,
        r: Math.random() * 1.4 + 1.1,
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
    if (!landing.classList.contains("hidden")) {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      const baseRgb = isDark ? "255, 255, 255" : "10, 10, 10";

      ctx.clearRect(0, 0, width, height);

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
          if (dist < MOUSE_DIST && dist > 1) {
            // Atracción/repulsión sutil y orgánica hacia el puntero
            const force = (MOUSE_DIST - dist) / MOUSE_DIST;
            n.x -= (dx / dist) * force * 0.55;
            n.y -= (dy / dist) * force * 0.55;
          }
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${baseRgb}, ${isDark ? 0.28 : 0.2})`;
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j += 1) {
          const m = nodes[j];
          const dx = n.x - m.x;
          const dy = n.y - m.y;
          const dist = Math.hypot(dx, dy);
          if (dist < LINK_DIST) {
            const alpha = (1 - dist / LINK_DIST) * (isDark ? 0.14 : 0.1);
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
          if (dist < MOUSE_DIST) {
            const alpha = (1 - dist / MOUSE_DIST) * (isDark ? 0.26 : 0.18);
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

  card.addEventListener("mousemove", (e) => {
    const rect = card.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / rect.width - 0.5;
    const relY = (e.clientY - rect.top) / rect.height - 0.5;
    const rotateY = relX * 8;
    const rotateX = -relY * 8;
    card.style.transform = `perspective(1000px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateY(-2px)`;
    card.style.setProperty("--mx", `${((relX + 0.5) * 100).toFixed(1)}%`);
    card.style.setProperty("--my", `${((relY + 0.5) * 100).toFixed(1)}%`);
  });

  card.addEventListener("mouseleave", () => {
    card.style.transform = "perspective(1000px) rotateX(0deg) rotateY(0deg) translateY(0px)";
  });
}

function initCardSpotlights() {
  if (isReducedMotion()) return;
  document.querySelectorAll(".spotlight-card").forEach((el) => {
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
    { threshold: 0.1 }
  );

  items.forEach((el) => observer.observe(el));
}

export function initInteractiveEffects() {
  initBackgroundCanvas();
  initHeroMouseTilt();
  initCardSpotlights();
  initScrollReveal();
}
