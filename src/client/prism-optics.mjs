/**
 * Smoothly damped Golden Gate optical rim controller.
 * Tilts edge-only specular key light (--lg-angle) gently across glass bevels
 * without moving harsh radial spotlights over card interiors.
 */

function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

export function initPrismOptics() {
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    return;
  }

  const root = document.documentElement;
  const frame = document.querySelector('.app-frame');
  if (!frame) return;

  let currentAngle = 132;
  let targetAngle = 132;
  let rafId = 0;

  const tick = () => {
    rafId = 0;
    const diff = targetAngle - currentAngle;
    if (Math.abs(diff) < 0.08) {
      currentAngle = targetAngle;
      root.style.setProperty('--lg-angle', `${currentAngle.toFixed(1)}deg`);
      return;
    }
    currentAngle += diff * 0.16;
    root.style.setProperty('--lg-angle', `${currentAngle.toFixed(1)}deg`);
    rafId = requestAnimationFrame(tick);
  };

  frame.addEventListener(
    'pointermove',
    (ev) => {
      const rect = frame.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const fx = clamp((ev.clientX - rect.left) / rect.width, 0, 1);
      const fy = clamp((ev.clientY - rect.top) / rect.height, 0, 1);
      // Gentle ±14deg edge catchlight swing with smooth easing
      targetAngle = 132 + (fx - 0.5) * 20 - (fy - 0.5) * 12;
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
    },
    { passive: true },
  );

  frame.addEventListener(
    'pointerleave',
    () => {
      targetAngle = 132;
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
    },
    { passive: true },
  );
}
