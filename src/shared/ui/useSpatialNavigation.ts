import { useEffect } from "react";

const FOCUSABLE_SELECTOR = [
  "button:not(:disabled)",
  "a[href]",
  "input:not(:disabled)",
  "select:not(:disabled)",
  "textarea:not(:disabled)",
  '[tabindex]:not([tabindex="-1"])',
].join(",");

function isVisible(el: HTMLElement): boolean {
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return false;
  const style = window.getComputedStyle(el);
  return style.visibility !== "hidden" && style.display !== "none";
}

function findNextFocusable(
  current: HTMLElement,
  direction: "ArrowUp" | "ArrowDown" | "ArrowLeft" | "ArrowRight",
): HTMLElement | null {
  const all = Array.from(
    document.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
  ).filter((el) => el !== current && isVisible(el));

  const curRect = current.getBoundingClientRect();
  const cx = curRect.left + curRect.width / 2;
  const cy = curRect.top + curRect.height / 2;

  let best: HTMLElement | null = null;
  let bestScore = Number.POSITIVE_INFINITY;

  for (const el of all) {
    const r = el.getBoundingClientRect();
    const tx = r.left + r.width / 2;
    const ty = r.top + r.height / 2;
    const dx = tx - cx;
    const dy = ty - cy;

    let primary = 0;
    let secondary = 0;

    switch (direction) {
      case "ArrowRight":
        if (dx <= 4) continue;
        primary = dx;
        secondary = Math.abs(dy);
        break;
      case "ArrowLeft":
        if (dx >= -4) continue;
        primary = -dx;
        secondary = Math.abs(dy);
        break;
      case "ArrowDown":
        if (dy <= 4) continue;
        primary = dy;
        secondary = Math.abs(dx);
        break;
      case "ArrowUp":
        if (dy >= -4) continue;
        primary = -dy;
        secondary = Math.abs(dx);
        break;
    }

    // Strongly favor elements aligned along the travel axis
    const score = primary + secondary * 2.4;
    if (score < bestScore) {
      bestScore = score;
      best = el;
    }
  }

  return best;
}

/**
 * Enables Android TV D-pad (ArrowUp/Down/Left/Right) spatial focus navigation
 * across all visible interactive controls without interfering with text inputs.
 */
export function useSpatialNavigation(enabled: boolean) {
  useEffect(() => {
    if (!enabled) return;

    function onKeyDown(e: KeyboardEvent) {
      if (
        e.key !== "ArrowUp" &&
        e.key !== "ArrowDown" &&
        e.key !== "ArrowLeft" &&
        e.key !== "ArrowRight"
      ) {
        return;
      }

      const active = document.activeElement as HTMLElement | null;
      if (
        active &&
        (active.tagName === "INPUT" ||
          active.tagName === "TEXTAREA" ||
          active.tagName === "SELECT")
      ) {
        return;
      }

      if (!active || active === document.body) {
        const first = Array.from(
          document.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
        ).find(isVisible);
        if (first) {
          e.preventDefault();
          first.focus();
          first.scrollIntoView({ block: "nearest", inline: "nearest" });
        }
        return;
      }

      const next = findNextFocusable(active, e.key);
      if (next) {
        e.preventDefault();
        next.focus();
        next.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}
