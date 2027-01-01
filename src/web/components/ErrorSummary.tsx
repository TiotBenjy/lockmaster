import { fr } from '../i18n/fr.js';
import type { FieldError } from './Field.types.js';

interface ErrorSummaryProps {
  readonly errors: readonly FieldError[];
}

/** Récapitulatif d'erreurs, toujours présent : `formValidation` le remplit et y pose le focus. */
export function ErrorSummary({ errors }: ErrorSummaryProps) {
  return (
    <div class="error-summary" role="alert" tabindex={-1} data-error-summary="" hidden={errors.length === 0}>
      <h2>{fr.form.errorTitle}</h2>
      <ul>
        {errors.map(({ field, message }) => (
          <li key={field}>
            <a href={`#${field}`}>{message}</a>
          </li>
        ))}
      </ul>
    </div>
  );
}
