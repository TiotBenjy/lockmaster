import type { ComponentProps, VNode } from 'preact';
import { mount } from '#test/helpers/alpine.js';
import { Layout } from '#web/components/Layout.js';
import { renderDocument, renderFragment } from '#web/render.js';

// Rendu des composants TSX dans happy-dom, avec les vrais composants Alpine.

/** Rend un composant comme le serveur, puis le monte avec Alpine. */
export function show(node: VNode): Promise<HTMLElement> {
  return mount(renderFragment(node));
}

/** Rend un composant sans exécuter Alpine : suffit pour contrôler la structure, ou hors de son parent Alpine. */
export function parse(node: VNode): HTMLElement {
  return new DOMParser().parseFromString(renderFragment(node), 'text/html').body;
}

export const LAYOUT_PROPS: Omit<ComponentProps<typeof Layout>, 'children'> = {
  title: 'File de revue',
  instanceName: 'Lockmaster de test',
  theme: 'system',
  csrfToken: 'jeton"csrf',
  currentPath: '/review',
  account: { name: 'alice', permissions: ['repo:read', 'review:decide'] },
  flashes: [],
};

/** Page complète, analysée sans exécuter Alpine. */
export function renderPage(overrides: Partial<ComponentProps<typeof Layout>> = {}): Document {
  const html = renderDocument(
    <Layout {...LAYOUT_PROPS} {...overrides}>
      <p>Contenu</p>
    </Layout>,
  );
  return new DOMParser().parseFromString(html, 'text/html');
}
