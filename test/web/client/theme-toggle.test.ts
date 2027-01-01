// @vitest-environment happy-dom
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { find, mount, settle } from '#test/helpers/alpine.js';

const radio = (value: string) => `<input type="radio" name="theme" value="${value}" id="${value}">`;
const PAGE = `<fieldset x-data="themeToggle" x-on:change="chooseTheme">${['light', 'dark', 'system', 'violet'].map(radio).join('')}</fieldset>`;

async function choose(value: string): Promise<void> {
  const input = find<HTMLInputElement>(`#${value}`);
  input.checked = true;
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await settle();
}

describe('themeToggle', () => {
  beforeEach(async () => {
    document.documentElement.dataset['theme'] = 'system';
    await mount(PAGE);
  });

  it('applique le thème tout de suite et le garde dans un cookie lisible par le serveur', async () => {
    const cookie = vi.spyOn(document, 'cookie', 'set');
    await choose('dark');
    expect(document.documentElement.dataset['theme']).toBe('dark');
    expect(cookie).toHaveBeenCalledExactlyOnceWith(
      expect.stringMatching(/^lockmaster_theme=dark; Path=\/; Max-Age=31536000; SameSite=Lax(; Secure)?$/),
    );
    await choose('system');
    expect(document.documentElement.dataset['theme']).toBe('system');
  });

  it('ignore une valeur inconnue', async () => {
    const cookie = vi.spyOn(document, 'cookie', 'set');
    await choose('violet');
    expect(document.documentElement.dataset['theme']).toBe('system');
    expect(cookie).not.toHaveBeenCalled();
  });
});
