import type { InternalPath } from '#domain/internal-path.types.js';
import { fr } from '../i18n/fr.js';
import { Button } from './Button.js';

interface ConfirmDialogProps {
  readonly title: string;
  /** Conséquence de l'action, en une phrase. */
  readonly message: string;
  /** Cible exacte : dépôt, paquet, version, empreinte de clé. */
  readonly target: ReadonlyArray<{ readonly label: string; readonly value: string }>;
  readonly action: InternalPath;
  readonly csrfToken: string;
  /** Verbe et cible (« Supprimer debian-interne »), jamais « OK ». */
  readonly confirmLabel: string;
  readonly cancelHref: InternalPath;
  /** Nom à saisir pour une action irréversible ; le serveur le vérifie aussi (champ `confirm`). */
  readonly expectedName?: string;
  /** `dialog` : fragment chargé par htmx ; `page` : page de confirmation, sans JavaScript. */
  readonly presentation: 'dialog' | 'page';
}

const TITLE_ID = 'confirm-title';
const NAME_ID = 'confirm-name';

function NameField({ expectedName }: { readonly expectedName: string }) {
  return (
    <div class="field">
      <label class="field-label" for={NAME_ID}>
        {fr.confirm.nameLabel}
      </label>
      <input
        id={NAME_ID}
        class="input mono"
        name="confirm"
        type="text"
        required
        autocomplete="off"
        spellcheck={false}
        data-confirm-name={expectedName}
        x-on:input="checkConfirmName"
      />
    </div>
  );
}

function ConfirmContent(props: Omit<ConfirmDialogProps, 'presentation'>) {
  const { title, message, target, action, csrfToken, confirmLabel, cancelHref, expectedName } = props;
  return (
    <div class="confirm">
      <h2 id={TITLE_ID}>{title}</h2>
      <p>{message}</p>
      <dl class="confirm-target">
        {target.map(({ label, value }) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <form method="post" action={action}>
        <input type="hidden" name="_csrf" value={csrfToken} />
        {expectedName !== undefined && <NameField expectedName={expectedName} />}
        <div class="button-row">
          <a class="button button-secondary" href={cancelHref} x-on:click="cancelConfirm">
            {fr.confirm.cancel}
          </a>
          <Button type="submit" variant="danger" x-bind:disabled="confirmBlocked">
            {confirmLabel}
          </Button>
        </div>
      </form>
    </div>
  );
}

export function ConfirmDialog({ presentation, ...content }: ConfirmDialogProps) {
  if (presentation === 'page') {
    return (
      <section class="card" aria-labelledby={TITLE_ID} x-data="confirmDialog">
        <ConfirmContent {...content} />
      </section>
    );
  }
  return (
    <dialog class="dialog" aria-labelledby={TITLE_ID} x-data="confirmDialog">
      <ConfirmContent {...content} />
    </dialog>
  );
}
