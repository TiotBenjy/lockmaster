// @vitest-environment happy-dom
import { describe, expect, it } from 'vitest';
import { click, find, mount, settle, type } from '#test/helpers/alpine.js';

const content = (input = '') => `
  <form method="post" action="/supprimer">${input}
    <a id="cancel" href="/retour" x-on:click="cancelConfirm">Annuler</a>
    <button id="confirm" x-bind:disabled="confirmBlocked">Supprimer</button>
  </form>`;
const NAME_INPUT = '<input id="name" data-confirm-name="debian-interne" x-on:input="checkConfirmName">';

const isBlocked = () => find<HTMLButtonElement>('#confirm').disabled;

/** Comme htmx : le fragment arrive dans une page dont le déclencheur a le focus. */
async function openDialog(input = ''): Promise<void> {
  await mount('<button id="opener">Supprimer le dépôt</button><div id="host"></div>');
  find('#opener').focus();
  find('#host').innerHTML = `<dialog x-data="confirmDialog">${content(input)}</dialog>`;
  await settle();
}

describe('confirmDialog', () => {
  it('ouvre le dialogue dès son arrivée', async () => {
    await openDialog();
    expect(find<HTMLDialogElement>('dialog').open).toBe(true);
    expect(isBlocked()).toBe(false);
  });

  it('Annuler ferme, retire le dialogue et rend le focus au déclencheur', async () => {
    await openDialog();
    const event = new MouseEvent('click', { bubbles: true, cancelable: true });
    find('#cancel').dispatchEvent(event);
    await settle();
    expect(event.defaultPrevented).toBe(true);
    expect(document.querySelector('dialog')).toBeNull();
    expect(document.activeElement).toBe(find('#opener'));
  });

  it('la fermeture native (Échap) rend aussi le focus', async () => {
    await openDialog();
    find<HTMLDialogElement>('dialog').close();
    await settle();
    expect(document.querySelector('dialog')).toBeNull();
    expect(document.activeElement).toBe(find('#opener'));
  });

  it('exige la saisie exacte du nom', async () => {
    await openDialog(NAME_INPUT);
    expect(isBlocked()).toBe(true);
    await type('#name', 'debian-intern');
    expect(isBlocked()).toBe(true);
    await type('#name', 'debian-interne');
    expect(isBlocked()).toBe(false);
    await type('#name', 'Debian-interne');
    expect(isBlocked()).toBe(true);
  });

  it('sur une page de confirmation, vérifie le nom et laisse le lien Annuler naviguer', async () => {
    await mount(`<section x-data="confirmDialog">${content(NAME_INPUT)}</section>`);
    expect(isBlocked()).toBe(true);
    const event = new MouseEvent('click', { bubbles: true, cancelable: true });
    find('#cancel').addEventListener('click', (click) => {
      expect(click.defaultPrevented).toBe(false);
      click.preventDefault();
    });
    find('#cancel').dispatchEvent(event);
    await type('#name', 'debian-interne');
    await click('#name');
    expect(isBlocked()).toBe(false);
  });
});
