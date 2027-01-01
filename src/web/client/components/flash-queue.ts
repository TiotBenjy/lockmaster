import type { AlpineComponent } from '../alpine.types.js';

const AUTO_DISMISS_MS = 5_000;

type HoldReason = 'focus' | 'pointer';

interface WatchedFlash {
  timer: ReturnType<typeof setTimeout> | undefined;
  readonly holds: Set<HoldReason>;
}

interface FlashQueue {
  watchFlash(): void;
  holdFlash(event: Event): void;
  releaseFlash(event: Event): void;
  dismissFlash(event: Event): void;
}

function holdReason(event: Event): HoldReason {
  return event.type.startsWith('focus') ? 'focus' : 'pointer';
}

/**
 * File de notifications : un message marqué `data-autodismiss` (succès) s'efface après 5 s, délai suspendu
 * tant que le pointeur ou le focus est dessus ; les autres (erreurs) restent jusqu'à leur fermeture.
 */
export function flashQueue(): AlpineComponent<FlashQueue> {
  const watched = new Map<Element, WatchedFlash>();

  function remove(element: Element): void {
    clearTimeout(watched.get(element)?.timer);
    watched.delete(element);
    element.remove();
  }

  function restartTimer(element: Element, flash: WatchedFlash): void {
    clearTimeout(flash.timer);
    flash.timer = setTimeout(() => remove(element), AUTO_DISMISS_MS);
  }

  return {
    watchFlash() {
      const element = this.$el;
      if (element.dataset['autodismiss'] === undefined) return;
      const flash: WatchedFlash = { timer: undefined, holds: new Set() };
      watched.set(element, flash);
      restartTimer(element, flash);
    },
    holdFlash(event) {
      const flash = watched.get(event.currentTarget as Element);
      if (flash === undefined) return;
      flash.holds.add(holdReason(event));
      clearTimeout(flash.timer);
    },
    releaseFlash(event) {
      const element = event.currentTarget as Element;
      const flash = watched.get(element);
      if (flash === undefined) return;
      flash.holds.delete(holdReason(event));
      if (flash.holds.size === 0) restartTimer(element, flash);
    },
    dismissFlash(event) {
      const element = (event.currentTarget as Element).closest('[data-flash]');
      if (element === null) return;
      remove(element);
      // Le bouton qui avait le focus vient de disparaître : sans cela, le clavier repart du haut de la page.
      document.querySelector('main')?.focus();
    },
  };
}
