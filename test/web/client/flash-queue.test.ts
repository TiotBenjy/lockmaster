// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { click, find, mount } from '#test/helpers/alpine.js';

const flash = (id: string, attributes = '') => `
  <div id="${id}" data-flash ${attributes} x-init="watchFlash"
    x-on:mouseenter="holdFlash" x-on:mouseleave="releaseFlash" x-on:focusin="holdFlash" x-on:focusout="releaseFlash">
    <button type="button" x-on:click="dismissFlash">Fermer</button>
  </div>`;
const PAGE = `<main tabindex="-1"><div x-data="flashQueue">${flash('ok', 'data-autodismiss')}${flash('error')}</div></main>`;

const isShown = (id: string) => document.getElementById(id) !== null;
const send = (id: string, type: string) => find(`#${id}`).dispatchEvent(new Event(type));

describe('flashQueue', () => {
  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    await mount(PAGE);
  });
  afterEach(() => vi.useRealTimers());

  it('efface un succès après 5 s, garde une erreur', () => {
    vi.advanceTimersByTime(4_999);
    expect(isShown('ok')).toBe(true);
    vi.advanceTimersByTime(1);
    expect(isShown('ok')).toBe(false);
    vi.advanceTimersByTime(60_000);
    expect(isShown('error')).toBe(true);
  });

  it('suspend le délai pendant le survol, le reprend entier ensuite', () => {
    vi.advanceTimersByTime(4_000);
    send('ok', 'mouseenter');
    vi.advanceTimersByTime(60_000);
    expect(isShown('ok')).toBe(true);
    send('ok', 'mouseleave');
    vi.advanceTimersByTime(4_999);
    expect(isShown('ok')).toBe(true);
    vi.advanceTimersByTime(1);
    expect(isShown('ok')).toBe(false);
  });

  it('reste affiché tant que le focus ou le survol dure', () => {
    send('ok', 'focusin');
    send('ok', 'mouseenter');
    send('ok', 'mouseleave');
    vi.advanceTimersByTime(60_000);
    expect(isShown('ok')).toBe(true);
    send('ok', 'focusout');
    vi.advanceTimersByTime(5_000);
    expect(isShown('ok')).toBe(false);
  });

  it('le survol d une erreur ne lui donne pas de délai', () => {
    send('error', 'mouseenter');
    send('error', 'mouseleave');
    vi.advanceTimersByTime(60_000);
    expect(isShown('error')).toBe(true);
  });

  it('se ferme à la demande, sans perdre le focus au clavier', async () => {
    find('#error button').focus();
    await click('#error button');
    expect(isShown('error')).toBe(false);
    expect(document.activeElement).toBe(find('main'));
  });
});
