import type { AlpineComponentName } from './contracts/alpine.types.js';

// Attributs Alpine du TSX (ADR-0011) : un nom de composant inconnu ne compile pas. Les autres directives
// (`x-on:click`, `x-bind:disabled`...) sont admises par TypeScript comme tout attribut à tiret ; leur valeur,
// un nom simple, est contrôlée par test/security/SEC-12-web-sources.test.ts.
declare module 'preact' {
  interface HTMLAttributes {
    'x-data'?: AlpineComponentName;
    'x-ref'?: string;
    'x-cloak'?: '';
  }
}
