import { useEffect, useRef } from "react";

type BackHandler = () => boolean;

interface RegisteredHandler {
  id: number;
  handler: BackHandler;
}

const backStack: RegisteredHandler[] = [];
let nextHandlerId = 1;

function installGlobalBackDispatcher() {
  if (typeof window === "undefined") return;
  const w = window as unknown as { __byakkoHandleBack?: () => boolean };
  if (!w.__byakkoHandleBack) {
    w.__byakkoHandleBack = () => {
      for (let i = backStack.length - 1; i >= 0; i -= 1) {
        const entry = backStack[i];
        if (entry && entry.handler()) {
          return true;
        }
      }
      return false;
    };
  }
}

installGlobalBackDispatcher();

/**
 * Registers a LIFO Android hardware/gesture Back handler while `active` is true.
 * Returning `true` from `onBack` consumes the Back press and keeps the app open.
 */
export function useBackHandler(active: boolean, onBack: () => void) {
  const onBackRef = useRef(onBack);
  onBackRef.current = onBack;

  useEffect(() => {
    installGlobalBackDispatcher();
    if (!active) return;

    const id = nextHandlerId++;
    backStack.push({
      id,
      handler: () => {
        onBackRef.current();
        return true;
      },
    });

    return () => {
      const idx = backStack.findIndex((item) => item.id === id);
      if (idx !== -1) {
        backStack.splice(idx, 1);
      }
    };
  }, [active]);
}
