import { fr } from '../i18n/fr.js';
import { Button } from './Button.js';
import { Icon } from './Icon.js';

/** Attributs de l'élément qui contient à la fois `CopyAction` et la source marquée `x-ref="copySource"`. */
export const COPY_SCOPE = {
  'x-data': 'copyButton',
  'data-copied': fr.copy.done,
  'data-copy-failed': fr.copy.failed,
} as const;

/** Bouton « Copier » et son résultat annoncé ; masqué sans JavaScript, où il ne ferait rien. */
export function CopyAction() {
  return (
    <span class="copy-action" x-cloak="">
      <span class="copy-status" role="status" x-text="copyMessage" />
      <Button x-on:click="copySource">
        <Icon name="copy" size={20} />
        {fr.copy.action}
      </Button>
    </span>
  );
}
