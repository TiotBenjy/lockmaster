// @vitest-environment happy-dom
// @vitest-environment-options { "settings": { "handleDisabledFileLoadingAsSuccess": true } }
import { describe, expect, it } from 'vitest';
import { click, find, press } from '#test/helpers/alpine.js';
import { LAYOUT_PROPS, parse, renderPage, show } from '#test/helpers/web.js';
import { Layout } from '#web/components/Layout.js';
import { Nav } from '#web/components/Nav.js';
import { renderDocument } from '#web/render.js';

const navLinks = (page: ParentNode) => [...page.querySelectorAll('nav a')].map((link) => link.getAttribute('href'));

describe('Layout', () => {
  it('produit un document complet, en français, sans script ni style en ligne', () => {
    const html = renderDocument(<Layout {...LAYOUT_PROPS}>Contenu</Layout>);
    expect(html).toMatch(/^<!doctype html><html lang="fr" data-theme="system">/);
    const page = renderPage();
    for (const script of page.querySelectorAll('script')) expect(script.textContent).toBe('');
    expect(page.querySelectorAll('style')).toHaveLength(0);
  });

  it('ne charge que des ressources locales', () => {
    const urls = [...renderPage().querySelectorAll('link, script')].map(
      (element) => element.getAttribute('href') ?? element.getAttribute('src'),
    );
    expect(urls).toEqual([
      '/static/fonts/inter-latin-wght-normal.woff2',
      '/static/app.css',
      '/static/vendor/htmx.min.js',
      '/static/app.js',
    ]);
  });

  it("a un seul h1, un titre, les repères et le lien d'évitement en premier", () => {
    const page = renderPage();
    expect([...page.querySelectorAll('h1')].map((title) => title.textContent)).toEqual(['File de revue']);
    expect(page.title).toBe('File de revue - Lockmaster de test');
    for (const landmark of ['header', 'nav', 'main']) expect(page.querySelectorAll(landmark)).toHaveLength(1);
    const first = page.querySelector('a');
    expect(first?.textContent).toBe('Aller au contenu');
    expect(first?.getAttribute('href')).toBe(`#${page.querySelector('main')?.id}`);
  });

  it('ne bloque pas le zoom', () => {
    const viewport = renderPage().querySelector('meta[name="viewport"]')?.getAttribute('content');
    expect(viewport).toBe('width=device-width, initial-scale=1');
  });

  it('donne le jeton CSRF à htmx, échappé', () => {
    const headers = renderPage().body.getAttribute('hx-headers') ?? '';
    expect(JSON.parse(headers)).toEqual({ 'X-CSRF-Token': 'jeton"csrf' });
  });

  it('sans compte (connexion) : ni navigation ni bouton de menu', () => {
    const page = renderPage({ account: null });
    expect(page.querySelectorAll('nav, .nav-toggle, .account-link')).toHaveLength(0);
    expect(page.querySelectorAll('main h1')).toHaveLength(1);
  });

  it('affiche les messages avant le titre', () => {
    const page = renderPage({ flashes: [{ kind: 'success', text: 'Paquet approuvé.' }] });
    expect(page.querySelector('main')?.firstElementChild?.textContent).toContain('Paquet approuvé.');
  });

  it('le bouton de menu pilote la navigation', async () => {
    await show(<Layout {...LAYOUT_PROPS}>Contenu</Layout>);
    const toggle = find('.nav-toggle');
    expect(toggle.getAttribute('aria-controls')).toBe(find('nav').id);
    expect(toggle.getAttribute('aria-label')).toBe('Menu');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    await click('.nav-toggle');
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(find('nav').dataset['state']).toBe('open');
    await press('nav a', 'Escape');
    expect(find('nav').dataset['state']).toBe('closed');
  });
});

describe('Nav', () => {
  it('ne montre que ce que les permissions ouvrent', () => {
    expect(navLinks(parse(<Nav permissions={['repo:read']} currentPath="/" />))).toEqual(['/', '/vulns', '/stats']);
    expect(navLinks(parse(<Nav permissions={[]} currentPath="/" />))).toEqual(['/']);
    expect(parse(<Nav permissions={[]} currentPath="/" />).textContent).not.toContain('Administration');
  });

  it("system:read ouvre les lectures d'administration, pas l'audit", () => {
    const links = navLinks(parse(<Nav permissions={['repo:read', 'system:read']} currentPath="/" />));
    for (const href of ['/review', '/promotions', '/sources', '/admin/users', '/admin/health', '/admin/settings']) {
      expect(links).toContain(href);
    }
    expect(links).not.toContain('/audit');
  });

  it("marque l'entrée active, y compris depuis une sous-page", () => {
    const active = (currentPath: string) =>
      [
        ...parse(<Nav permissions={['import:run']} currentPath={currentPath} />).querySelectorAll(
          '[aria-current="page"]',
        ),
      ].map((link) => link.getAttribute('href'));
    expect(active('/sources/12/search')).toEqual(['/sources']);
    expect(active('/')).toEqual(['/']);
    expect(active('/sources-autres')).toEqual([]);
  });
});
