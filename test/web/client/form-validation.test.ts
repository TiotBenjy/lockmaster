// @vitest-environment happy-dom
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { find, mount, settle, type } from '#test/helpers/alpine.js';

const PAGE = `
  <div x-data="formValidation" x-on:focusout="validateField" {SUBMIT}>
    <div data-error-summary tabindex="-1" {SUMMARY}><h2>Corrigez</h2><ul>{ITEMS}</ul></div>
    <form method="post" action="/comptes">
      <label for="login">Identifiant</label>
      <input id="login" name="login" required pattern="[a-z]+" value="{LOGIN}" {INVALID}
        data-error-required="Renseignez l'identifiant." data-error-format="Lettres minuscules seulement.">
      <p id="login-error" {ERROR}</p>
      <input id="note" name="note" aria-describedby="note-help"><p id="note-help">Facultatif</p>
      <button id="send">Envoyer</button>
    </form>
  </div>`;

interface PageOptions {
  /** Erreur renvoyée par le serveur pour le champ login. */
  readonly serverError?: string;
  readonly login?: string;
}

function page({ serverError, login = '' }: PageOptions = {}): string {
  const refused = serverError !== undefined;
  return PAGE.replace('{SUBMIT}', 'x-on:submit.capture="validateForm"')
    .replace('{SUMMARY}', refused ? '' : 'hidden')
    .replace('{ITEMS}', refused ? `<li><a href="#login">${serverError}</a></li>` : '')
    .replace('{LOGIN}', login)
    .replace('{INVALID}', refused ? 'aria-invalid="true" aria-describedby="login-error"' : '')
    .replace('{ERROR}', refused ? `>${serverError}` : 'hidden>');
}

const login = () => find<HTMLInputElement>('#login');
const error = () => find('#login-error');
const summary = () => find('[data-error-summary]');

async function leave(selector: string): Promise<void> {
  find(selector).dispatchEvent(new FocusEvent('focusout', { bubbles: true }));
  await settle();
}

/** Envoie le formulaire ; rend vrai si un écouteur du formulaire (htmx) a vu l'événement. */
async function submit(): Promise<boolean> {
  const listener = vi.fn((event: Event) => event.preventDefault());
  find('form').addEventListener('submit', listener);
  find('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await settle();
  return listener.mock.calls.length > 0;
}

describe('formValidation', () => {
  beforeEach(() => mount(page()));

  it('remplace la validation native du navigateur, pas celle sans JavaScript', () => {
    expect(find<HTMLFormElement>('form').noValidate).toBe(true);
    expect(page()).not.toContain('novalidate');
  });

  it('ne signale rien pendant la frappe, seulement à la sortie du champ', async () => {
    await type('#login', 'A');
    expect(error().hidden).toBe(true);
    await leave('#login');
    expect(error().hidden).toBe(false);
    expect(error().textContent).toBe('Lettres minuscules seulement.');
    expect(login().getAttribute('aria-invalid')).toBe('true');
    expect(login().getAttribute('aria-describedby')).toBe('login-error');
  });

  it('efface l erreur une fois le champ corrigé', async () => {
    await leave('#login');
    expect(error().textContent).toBe("Renseignez l'identifiant.");
    await type('#login', 'alice');
    await leave('#login');
    expect(error().hidden).toBe(true);
    expect(login().hasAttribute('aria-invalid')).toBe(false);
    expect(login().hasAttribute('aria-describedby')).toBe(false);
  });

  it('garde l aide reliée au champ', async () => {
    await leave('#note');
    expect(find('#note').getAttribute('aria-describedby')).toBe('note-help');
  });

  it('retient un envoi invalide, même pour htmx, et pose le focus sur le récapitulatif', async () => {
    expect(await submit()).toBe(false);
    expect(summary().hidden).toBe(false);
    expect(document.activeElement).toBe(summary());
    const links = [...summary().querySelectorAll('a')];
    expect(links.map((link) => [link.getAttribute('href'), link.textContent])).toEqual([
      ['#login', "Renseignez l'identifiant."],
    ]);
    expect(error().hidden).toBe(false);
  });

  it('laisse partir un envoi valide et vide le récapitulatif', async () => {
    await submit();
    await type('#login', 'alice');
    expect(await submit()).toBe(true);
    expect(summary().hidden).toBe(true);
    expect(summary().querySelectorAll('li')).toHaveLength(0);
  });

  it('après un refus du serveur, pose le focus sur le récapitulatif reçu', async () => {
    await mount(page({ serverError: 'Identifiant déjà pris.', login: 'alice' }));
    expect(document.activeElement).toBe(summary());
  });

  it('garde l erreur du serveur tant que la valeur refusée n a pas changé', async () => {
    await mount(page({ serverError: 'Identifiant déjà pris.', login: 'alice' }));
    await leave('#login');
    expect(error().textContent).toBe('Identifiant déjà pris.');
    expect(error().hidden).toBe(false);
    await type('#login', 'bob');
    await leave('#login');
    expect(error().hidden).toBe(true);
  });

  it('le message reçu est du texte, jamais du balisage', async () => {
    login().dataset['errorRequired'] = '<img src=x>';
    await submit();
    expect(summary().querySelector('img')).toBeNull();
    expect(summary().querySelector('a')?.textContent).toBe('<img src=x>');
  });
});
