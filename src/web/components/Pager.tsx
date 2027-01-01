import type { InternalPath } from '#domain/internal-path.types.js';
import { fr } from '../i18n/fr.js';
import { Icon } from './Icon.js';

interface PagerProps {
  readonly label: string;
  /** Ce qui est affiché (« 50 paquets »). La pagination par curseur ne connaît pas le numéro de page. */
  readonly summary: string;
  readonly previousHref?: InternalPath;
  readonly nextHref?: InternalPath;
}

export function Pager({ label, summary, previousHref, nextHref }: PagerProps) {
  return (
    <nav class="pager" aria-label={label}>
      <span>{summary}</span>
      <div class="button-row">
        {previousHref !== undefined && (
          <a class="button button-secondary" href={previousHref} rel="prev">
            <Icon name="caret-left" />
            {fr.pager.previous}
          </a>
        )}
        {nextHref !== undefined && (
          <a class="button button-secondary" href={nextHref} rel="next">
            {fr.pager.next}
            <Icon name="caret-right" />
          </a>
        )}
      </div>
    </nav>
  );
}
