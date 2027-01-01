import type { AlpineComponent } from '../alpine.types.js';

type FormField = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

interface FormValidation {
  init(): void;
  validateField(event: Event): void;
  validateForm(event: Event): void;
}

function isFormField(target: unknown): target is FormField {
  return (
    target instanceof HTMLInputElement || target instanceof HTMLSelectElement || target instanceof HTMLTextAreaElement
  );
}

/** Message du champ invalide, fourni par le serveur dans ses attributs `data-error-*` ; null s'il est valide. */
function validationMessage(field: FormField): string | null {
  if (field.validity.valid) return null;
  const required = field.dataset['errorRequired'] ?? '';
  if (field.validity.valueMissing) return required;
  return field.dataset['errorFormat'] ?? required;
}

/** Ajoute ou retire un identifiant d'`aria-describedby` sans toucher aux autres (aide du champ). */
function toggleDescription(field: FormField, id: string, isPresent: boolean): void {
  const others = (field.getAttribute('aria-describedby') ?? '').split(' ').filter((item) => item !== '' && item !== id);
  const ids = isPresent ? [...others, id] : others;
  if (ids.length === 0) field.removeAttribute('aria-describedby');
  else field.setAttribute('aria-describedby', ids.join(' '));
}

function showFieldError(field: FormField, message: string | null): void {
  const error = document.getElementById(`${field.id}-error`);
  if (error === null) return;
  const isInvalid = message !== null;
  error.textContent = message;
  error.hidden = !isInvalid;
  toggleDescription(field, error.id, isInvalid);
  if (isInvalid) field.setAttribute('aria-invalid', 'true');
  else field.removeAttribute('aria-invalid');
}

function summaryItem(field: FormField, message: string): HTMLLIElement {
  const link = document.createElement('a');
  link.href = `#${field.id}`;
  link.textContent = message;
  const item = document.createElement('li');
  item.append(link);
  return item;
}

/**
 * Validation de confort à la sortie d'un champ et à l'envoi ; le serveur reste juge. Les contraintes sont
 * celles du HTML (`required`, `pattern`...), sans JavaScript le navigateur les applique lui-même.
 */
export function formValidation(): AlpineComponent<FormValidation> {
  /** Valeurs refusées par le serveur : son erreur reste affichée tant que la valeur n'a pas changé. */
  const refusedValues = new Map<FormField, string>();

  function check(field: FormField): string | null {
    const message = validationMessage(field);
    const isStillRefused = message === null && refusedValues.get(field) === field.value;
    if (!isStillRefused) showFieldError(field, message);
    return message;
  }

  return {
    init() {
      const form = this.$el.querySelector('form');
      if (form !== null) form.noValidate = true;
      for (const field of this.$el.querySelectorAll('[aria-invalid="true"]')) {
        if (isFormField(field)) refusedValues.set(field, field.value);
      }
      this.$el.querySelector<HTMLElement>('[data-error-summary]:not([hidden])')?.focus();
    },
    validateField(event) {
      if (isFormField(event.target)) check(event.target);
    },
    validateForm(event) {
      const fields = [...(event.target as HTMLFormElement).elements].filter(isFormField);
      const items = fields.flatMap((field) => {
        const message = check(field);
        return message === null ? [] : [summaryItem(field, message)];
      });
      const summary = this.$root.querySelector<HTMLElement>('[data-error-summary]');
      summary?.querySelector('ul')?.replaceChildren(...items);
      if (summary !== null) summary.hidden = items.length === 0;
      if (items.length === 0) return;
      // En phase de capture, avant que l'événement n'atteigne le formulaire et htmx.
      event.preventDefault();
      event.stopPropagation();
      summary?.focus();
    },
  };
}
