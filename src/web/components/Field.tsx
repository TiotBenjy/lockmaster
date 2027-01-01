import type { InputHTMLAttributes } from 'preact';
import { fr } from '../i18n/fr.js';
import type { FieldError } from './Field.types.js';

type NativeAttributes = Pick<
  InputHTMLAttributes,
  'autocomplete' | 'disabled' | 'inputmode' | 'maxlength' | 'minlength' | 'pattern' | 'readonly' | 'required'
>;

interface FieldProps extends NativeAttributes {
  /** Nom envoyé au serveur ; sert aussi d'identifiant dans la page. */
  readonly name: string;
  readonly label: string;
  readonly type?: 'text' | 'email' | 'password' | 'search' | 'url';
  readonly value?: string;
  /** Aide permanente sous le champ. */
  readonly help?: string;
  /** Erreurs du formulaire ; seule celle de ce champ est affichée. */
  readonly errors?: readonly FieldError[];
  /** Message affiché dans le navigateur quand `pattern` ou la longueur n'est pas respecté. */
  readonly formatMessage?: string;
}

export function Field(props: FieldProps) {
  const { name, label, type = 'text', value, help, errors = [], formatMessage = fr.form.invalid, ...native } = props;
  const error = errors.find((candidate) => candidate.field === name);
  const helpId = help === undefined ? undefined : `${name}-help`;
  const errorId = `${name}-error`;
  const describedBy = [helpId, error === undefined ? undefined : errorId].filter((id) => id !== undefined);
  // Preact décrit les attributs d'un champ type par type ; le nôtre n'est connu qu'au rendu.
  const attributes = { ...native, type } as InputHTMLAttributes;
  return (
    <div class="field">
      <label class="field-label" for={name}>
        {label}
        {native.required === true && <span class="field-required"> {fr.form.required}</span>}
      </label>
      <input
        {...attributes}
        id={name}
        name={name}
        class="input"
        // Un mot de passe refusé n'est jamais renvoyé dans la page.
        value={type === 'password' ? undefined : value}
        aria-invalid={error === undefined ? undefined : 'true'}
        aria-describedby={describedBy.length === 0 ? undefined : describedBy.join(' ')}
        data-error-required={fr.form.missing}
        data-error-format={formatMessage}
      />
      {help !== undefined && (
        <p id={helpId} class="field-help">
          {help}
        </p>
      )}
      <p id={errorId} class="field-error" hidden={error === undefined}>
        {error?.message}
      </p>
    </div>
  );
}
