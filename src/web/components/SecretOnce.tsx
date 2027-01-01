import type { InternalPath } from '#domain/internal-path.types.js';
import { fr } from '../i18n/fr.js';
import { Button } from './Button.js';
import { COPY_SCOPE, CopyAction } from './CopyAction.js';
import { Icon } from './Icon.js';

interface SecretOnceProps {
  readonly label: string;
  readonly value: string;
  /** Page suivante, une fois le secret enregistré. */
  readonly doneHref: InternalPath;
}

/**
 * Secret affiché une seule fois. La case est exigée par la validation native du formulaire, donc aussi sans
 * JavaScript. Le secret est hors du formulaire et sans `name` : il ne peut pas partir dans l'URL.
 */
export function SecretOnce({ label, value, doneHref }: SecretOnceProps) {
  return (
    <div class="card secret-once" {...COPY_SCOPE}>
      <p>
        <Icon name="warning" size={20} tone="warn" /> {fr.secret.warning}
      </p>
      <div class="field">
        <label class="field-label" for="secret-once-value">
          {label}
        </label>
        <input
          id="secret-once-value"
          class="input"
          type="text"
          readonly
          value={value}
          autocomplete="off"
          spellcheck={false}
          x-ref="copySource"
        />
        <CopyAction />
      </div>
      <form class="form" method="get" action={doneHref}>
        <label class="checkbox">
          <input type="checkbox" required />
          {fr.secret.acknowledge}
        </label>
        <div class="button-row">
          <Button type="submit" variant="primary">
            {fr.secret.done}
          </Button>
        </div>
      </form>
    </div>
  );
}
