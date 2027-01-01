import type { AlpineComponent } from '../alpine.types.js';

interface CopyButton {
  /** Résultat de la dernière copie, annoncé par une zone `role="status"`. */
  copyMessage: string;
  copySource(): Promise<void>;
}

function textOf(source: HTMLElement): string {
  if (source instanceof HTMLInputElement) return source.value;
  return source.textContent ?? '';
}

/** Sélectionne le texte pour que l'utilisateur le copie lui-même. */
function selectText(source: HTMLElement): void {
  if (source instanceof HTMLInputElement) {
    source.select();
    return;
  }
  window.getSelection()?.selectAllChildren(source);
}

/**
 * Copie l'élément `x-ref="copySource"`. Les messages viennent des attributs `data-copied` et
 * `data-copy-failed` de la racine.
 */
export function copyButton(): AlpineComponent<CopyButton> {
  return {
    copyMessage: '',
    async copySource() {
      const source = this.$refs['copySource'];
      const messages = this.$root.dataset;
      if (source === undefined) return;
      // Vidé d'abord : une deuxième copie est annoncée elle aussi.
      this.copyMessage = '';
      try {
        // Absent hors https, ou refusé par le navigateur.
        await navigator.clipboard.writeText(textOf(source));
        this.copyMessage = messages['copied'] ?? '';
      } catch {
        selectText(source);
        this.copyMessage = messages['copyFailed'] ?? '';
      }
    },
  };
}
