import type { AlpineComponent } from '../alpine.types.js';

interface NavDisclosure {
  navOpen: boolean;
  readonly navState: 'open' | 'closed';
  toggleNav(): void;
  closeNavOnEscape(event: KeyboardEvent): void;
}

/** Ouvre et ferme la navigation sous 1024 px ; au-delà, la feuille de style l'affiche toujours. */
export function navDisclosure(): AlpineComponent<NavDisclosure> {
  return {
    navOpen: false,
    get navState() {
      return this.navOpen ? 'open' : 'closed';
    },
    toggleNav() {
      this.navOpen = !this.navOpen;
    },
    closeNavOnEscape(event) {
      if (event.key !== 'Escape' || !this.navOpen) return;
      this.navOpen = false;
      this.$refs['navToggle']?.focus();
    },
  };
}
