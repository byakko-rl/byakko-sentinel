import { useEffect } from "react";

type Direction = "ArrowUp" | "ArrowDown" | "ArrowLeft" | "ArrowRight";
type TvZone = "header" | "nav" | "content" | "detail";

/**
 * Excludes <input> and <textarea> from automatic D-pad focus so Android TV's
 * on-screen keyboard never pops up unexpectedly while browsing with a remote.
 */
const FOCUSABLE_SELECTOR = [
  'button:not(:disabled):not([data-tv-skip="true"])',
  'a[href]:not([data-tv-skip="true"])',
  '[tabindex]:not([tabindex="-1"]):not(input):not(textarea):not([data-tv-skip="true"])',
].join(",");

function isVisible(el: HTMLElement): boolean {
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return false;
  const style = window.getComputedStyle(el);
  if (style.visibility === "hidden" || style.display === "none") return false;
  if (style.pointerEvents === "none") return false;
  return true;
}

function getZone(el: HTMLElement | null): TvZone | null {
  const container = el?.closest<HTMLElement>("[data-tv-zone]");
  const val = container?.getAttribute("data-tv-zone");
  if (val === "header" || val === "nav" || val === "content" || val === "detail") {
    return val;
  }
  return null;
}

function getFocusablesInZone(zone: TvZone): HTMLElement[] {
  const root = document.querySelector<HTMLElement>(`[data-tv-zone="${zone}"]`);
  if (!root || !isVisible(root)) return [];
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => isVisible(el) && getZone(el) === zone,
  );
}

/**
 * Edge-to-edge spatial scoring with strong perpendicular-axis overlap priority.
 * Prevents diagonal sideways flinging in lists and multi-column forms.
 */
function findBestInCandidates(
  current: HTMLElement,
  candidates: HTMLElement[],
  direction: Direction,
): HTMLElement | null {
  const cur = current.getBoundingClientRect();
  const curCx = cur.left + cur.width / 2;
  const curCy = cur.top + cur.height / 2;

  let best: HTMLElement | null = null;
  let bestScore = Number.POSITIVE_INFINITY;

  for (const el of candidates) {
    if (el === current) continue;
    const r = el.getBoundingClientRect();
    const rCx = r.left + r.width / 2;
    const rCy = r.top + r.height / 2;

    let primaryGap = 0;
    let perpGap = 0;
    let centerOffset = 0;

    switch (direction) {
      case "ArrowDown": {
        if (rCy <= curCy + 4) continue;
        primaryGap = Math.max(0, r.top - cur.bottom);
        if (r.top < cur.top + 4) continue;
        const hOverlap = Math.min(cur.right, r.right) - Math.max(cur.left, r.left);
        perpGap = hOverlap > 0 ? 0 : Math.min(Math.abs(r.left - cur.right), Math.abs(cur.left - r.right));
        centerOffset = Math.abs(rCx - curCx);
        break;
      }
      case "ArrowUp": {
        if (rCy >= curCy - 4) continue;
        primaryGap = Math.max(0, cur.top - r.bottom);
        if (r.bottom > cur.bottom - 4) continue;
        const hOverlap = Math.min(cur.right, r.right) - Math.max(cur.left, r.left);
        perpGap = hOverlap > 0 ? 0 : Math.min(Math.abs(r.left - cur.right), Math.abs(cur.left - r.right));
        centerOffset = Math.abs(rCx - curCx);
        break;
      }
      case "ArrowRight": {
        if (rCx <= curCx + 4) continue;
        primaryGap = Math.max(0, r.left - cur.right);
        if (r.left < cur.left + 4) continue;
        const vOverlap = Math.min(cur.bottom, r.bottom) - Math.max(cur.top, r.top);
        perpGap = vOverlap > 0 ? 0 : Math.min(Math.abs(r.top - cur.bottom), Math.abs(cur.top - r.bottom));
        centerOffset = Math.abs(rCy - curCy);
        break;
      }
      case "ArrowLeft": {
        if (rCx >= curCx - 4) continue;
        primaryGap = Math.max(0, cur.left - r.right);
        if (r.right > cur.right - 4) continue;
        const vOverlap = Math.min(cur.bottom, r.bottom) - Math.max(cur.top, r.top);
        perpGap = vOverlap > 0 ? 0 : Math.min(Math.abs(r.top - cur.bottom), Math.abs(cur.top - r.bottom));
        centerOffset = Math.abs(rCy - curCy);
        break;
      }
    }

    // Strongly keep focus aligned in the same column/row (perpGap === 0)
    const score = primaryGap + perpGap * 5.0 + centerOffset * 0.25;
    if (score < bestScore) {
      bestScore = score;
      best = el;
    }
  }

  return best;
}

function findPrimaryHeaderAction(): HTMLElement | null {
  const primary = document.querySelector<HTMLElement>('[data-tv-primary-action="true"]');
  if (primary && isVisible(primary) && !primary.hasAttribute("disabled")) {
    return primary;
  }
  const headerItems = getFocusablesInZone("header");
  return headerItems[headerItems.length - 1] ?? null;
}

function findNextFocusable(current: HTMLElement, direction: Direction): HTMLElement | null {
  const zone = getZone(current);

  // 1. Left navigation rail: strict vertical list, explicit Right -> content, Up at top -> header
  if (zone === "nav") {
    const navItems = getFocusablesInZone("nav");
    const idx = navItems.indexOf(current);
    if (direction === "ArrowDown" && idx >= 0 && idx + 1 < navItems.length) {
      return navItems[idx + 1] ?? null;
    }
    if (direction === "ArrowUp") {
      if (idx > 0) return navItems[idx - 1] ?? null;
      return findPrimaryHeaderAction();
    }
    if (direction === "ArrowRight") {
      const contentItems = getFocusablesInZone("content");
      return contentItems[0] ?? findPrimaryHeaderAction();
    }
    return null;
  }

  // 2. Top header: Left/Right between header buttons, Down -> content
  if (zone === "header") {
    const headerItems = getFocusablesInZone("header");
    if (direction === "ArrowLeft" || direction === "ArrowRight") {
      return findBestInCandidates(current, headerItems, direction);
    }
    if (direction === "ArrowDown") {
      const contentItems = getFocusablesInZone("content");
      if (contentItems.length > 0) return contentItems[0] ?? null;
      const navItems = getFocusablesInZone("nav");
      return navItems[0] ?? null;
    }
    return null;
  }

  // 3. Main content or Detail pane: stay inside same zone first
  if (zone === "content" || zone === "detail") {
    const sameZone = getFocusablesInZone(zone);
    const inZone = findBestInCandidates(current, sameZone, direction);
    if (inZone) return inZone;

    // Predictable zone boundary transitions
    if (direction === "ArrowUp") {
      return findPrimaryHeaderAction();
    }
    if (direction === "ArrowLeft") {
      if (zone === "detail") {
        const contentItems = getFocusablesInZone("content");
        return findBestInCandidates(current, contentItems, "ArrowLeft") ?? contentItems[0] ?? null;
      }
      const navItems = getFocusablesInZone("nav");
      return navItems[0] ?? null;
    }
    if (direction === "ArrowRight" && zone === "content") {
      const detailItems = getFocusablesInZone("detail");
      if (detailItems.length > 0) return detailItems[0] ?? null;
    }
    return null;
  }

  // Fallback for modals/overlays outside standard zones
  const all = Array.from(
    document.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
  ).filter((el) => el !== current && isVisible(el));
  return findBestInCandidates(current, all, direction);
}

/**
 * Enables zone-aware Android TV D-pad (ArrowUp/Down/Left/Right) spatial focus navigation
 * without accidentally triggering the on-screen keyboard on text/number inputs.
 */
export function useSpatialNavigation(enabled: boolean) {
  useEffect(() => {
    if (!enabled) {
      document.documentElement.removeAttribute("data-tv");
      return;
    }

    document.documentElement.setAttribute("data-tv", "true");

    function focusElement(el: HTMLElement) {
      el.focus({ preventScroll: true });
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
    }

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

      // Never trap the TV remote inside an <input> if one somehow got focus
      if (
        active &&
        (active.tagName === "INPUT" || active.tagName === "TEXTAREA")
      ) {
        if (e.key === "ArrowUp" || e.key === "ArrowDown") {
          active.blur();
        } else {
          return;
        }
      }

      if (!active || active === document.body) {
        const start =
          findPrimaryHeaderAction() ??
          getFocusablesInZone("nav")[0] ??
          getFocusablesInZone("content")[0];
        if (start) {
          e.preventDefault();
          focusElement(start);
        }
        return;
      }

      const next = findNextFocusable(active, e.key);
      if (next) {
        e.preventDefault();
        focusElement(next);
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.documentElement.removeAttribute("data-tv");
    };
  }, [enabled]);
}
