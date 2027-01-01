import type { ComponentChildren } from 'preact';
import type { InternalPath } from '#domain/internal-path.types.js';
import { ErrorSummary } from './ErrorSummary.js';
import type { FieldError } from './Field.types.js';

interface FormProps {
  readonly action: InternalPath;
  readonly csrfToken: string;
  readonly errors?: readonly FieldError[];
  readonly children: ComponentChildren;
}

// Écouté en capture sur le parent : un envoi invalide est retenu avant d'atteindre le formulaire et htmx. Un
// attribut à modificateur ne s'écrit pas directement en JSX.
const SUBMIT_GUARD = { 'x-on:submit.capture': 'validateForm' };

/** Formulaire POST classique, utilisable sans JavaScript ; les contraintes HTML y sont alors natives. */
export function Form({ action, csrfToken, errors = [], children }: FormProps) {
  return (
    <div x-data="formValidation" x-on:focusout="validateField" {...SUBMIT_GUARD}>
      <ErrorSummary errors={errors} />
      <form class="form" method="post" action={action}>
        <input type="hidden" name="_csrf" value={csrfToken} />
        {children}
      </form>
    </div>
  );
}
