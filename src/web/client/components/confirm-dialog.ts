import type { AlpineComponent } from '../alpine.types.js';

interface ConfirmDialog {
  /** Vrai tant que le nom exigé n'est pas saisi à l'identique. Le serveur le vérifie de toute façon. */
  confirmBlocked: boolean;
  init(): void;
  checkConfirmName(event: Event): void;
  cancelConfirm(event: Event): void;
}

function isExpectedName(input: HTMLInputElement): boolean {
  return input.value === input.dataset['confirmName'];
}

/** Affiche le dialogue modal (focus piégé et Échap par le navigateur) et rend le focus à sa fermeture. */
function openModal(dialog: HTMLDialogElement): void {
  const opener = document.activeElement;
  dialog.addEventListener('close', () => {
    dialog.remove();
    if (opener instanceof HTMLElement) opener.focus();
  });
  dialog.showModal();
}

/**
 * Confirmation d'une action destructrice. Sur un `<dialog>` (fragment chargé par htmx), s'ouvre dès son
 * arrivée dans la page ; sur une page de confirmation, ne contrôle que la saisie du nom.
 */
export function confirmDialog(): AlpineComponent<ConfirmDialog> {
  return {
    confirmBlocked: false,
    init() {
      const nameInput = this.$el.querySelector<HTMLInputElement>('input[data-confirm-name]');
      if (nameInput !== null) this.confirmBlocked = !isExpectedName(nameInput);
      if (this.$el instanceof HTMLDialogElement) openModal(this.$el);
    },
    checkConfirmName(event) {
      this.confirmBlocked = !isExpectedName(event.currentTarget as HTMLInputElement);
    },
    cancelConfirm(event) {
      const root = this.$root;
      if (!(root instanceof HTMLDialogElement)) return;
      event.preventDefault();
      root.close();
    },
  };
}
