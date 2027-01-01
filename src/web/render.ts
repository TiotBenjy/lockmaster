import type { VNode } from 'preact';
import { renderToString } from 'preact-render-to-string';

// Seul passage du TSX au HTML (ADR-0004) : le texte et les attributs sont échappés par Preact, la coque
// `<!doctype html>` est la seule partie qui ne vient pas du TSX.

/** Page complète : `node` rend un élément `<html>`, en pratique le composant Layout. */
export function renderDocument(node: VNode): string {
  return `<!doctype html>${renderToString(node)}`;
}

/** Fragment échangé par htmx. */
export function renderFragment(node: VNode): string {
  return renderToString(node);
}
