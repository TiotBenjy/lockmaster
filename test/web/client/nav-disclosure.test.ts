// @vitest-environment happy-dom
import { beforeEach, describe, expect, it } from 'vitest';
import { click, find, mount, press } from '#test/helpers/alpine.js';

const PAGE = `
  <div x-data="navDisclosure" x-on:keydown="closeNavOnEscape">
    <button id="toggle" x-cloak x-ref="navToggle" x-bind:aria-expanded="navOpen" x-on:click="toggleNav">Menu</button>
    <nav x-bind:data-state="navState"><a id="link" href="/">Accueil</a></nav>
  </div>`;

describe('navDisclosure', () => {
  beforeEach(() => mount(PAGE));

  it('est fermée au départ et le montre au bouton', () => {
    expect(find('#toggle').getAttribute('aria-expanded')).toBe('false');
    expect(find('nav').dataset['state']).toBe('closed');
  });

  it('rend le bouton visible une fois Alpine chargé (x-cloak retiré)', () => {
    expect(find('#toggle').hasAttribute('x-cloak')).toBe(false);
  });

  it('s ouvre puis se ferme au clic', async () => {
    await click('#toggle');
    expect(find('#toggle').getAttribute('aria-expanded')).toBe('true');
    expect(find('nav').dataset['state']).toBe('open');
    await click('#toggle');
    expect(find('nav').dataset['state']).toBe('closed');
  });

  it('Échap ferme et rend le focus au bouton', async () => {
    await click('#toggle');
    find('#link').focus();
    await press('#link', 'Escape');
    expect(find('nav').dataset['state']).toBe('closed');
    expect(document.activeElement).toBe(find('#toggle'));
  });

  it('une autre touche, ou Échap déjà fermée, ne change rien', async () => {
    find('#link').focus();
    await press('#link', 'Escape');
    expect(document.activeElement).toBe(find('#link'));
    await click('#toggle');
    await press('#link', 'a');
    expect(find('nav').dataset['state']).toBe('open');
  });
});
