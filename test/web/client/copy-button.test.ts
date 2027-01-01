// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { click, find, mount, settle } from '#test/helpers/alpine.js';

const page = (source: string) => `
  <div x-data="copyButton" data-copied="Copié" data-copy-failed="Copie impossible">${source}
    <button id="copy" x-on:click="copySource">Copier</button>
    <span role="status" x-text="copyMessage"></span>
  </div>`;
const PRE = page('<pre x-ref="copySource">apt update\n</pre>');

function fakeClipboard(writeText: (text: string) => Promise<void>) {
  const spy = vi.fn(writeText);
  vi.stubGlobal('navigator', { clipboard: { writeText: spy } });
  return spy;
}

const status = () => find('[role="status"]').textContent;

describe('copyButton', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('copie le texte du bloc et l annonce', async () => {
    const writeText = fakeClipboard(async () => undefined);
    await mount(PRE);
    expect(status()).toBe('');
    await click('#copy');
    await settle();
    expect(writeText).toHaveBeenCalledExactlyOnceWith('apt update\n');
    expect(status()).toBe('Copié');
  });

  it('copie la valeur d un champ', async () => {
    const writeText = fakeClipboard(async () => undefined);
    await mount(page('<input readonly value="lkm_exemple" x-ref="copySource">'));
    await click('#copy');
    expect(writeText).toHaveBeenCalledExactlyOnceWith('lkm_exemple');
  });

  it('sans presse-papiers (page en http, refus), le dit et sélectionne le texte', async () => {
    fakeClipboard(async () => {
      throw new Error('refusé');
    });
    await mount(PRE);
    await click('#copy');
    await settle();
    expect(status()).toBe('Copie impossible');
    expect(String(window.getSelection())).toContain('apt update');

    vi.stubGlobal('navigator', {});
    await mount(page('<input readonly value="lkm_exemple" x-ref="copySource">'));
    await click('#copy');
    await settle();
    expect(status()).toBe('Copie impossible');
    const input = find<HTMLInputElement>('input');
    expect([input.selectionStart, input.selectionEnd]).toEqual([0, 'lkm_exemple'.length]);
  });
});
