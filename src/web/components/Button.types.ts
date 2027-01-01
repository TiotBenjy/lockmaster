import type { InternalPath } from '#domain/internal-path.types.js';

/** Une seule action `primary` par écran ; `danger` pour une action destructrice (docs/12 §2.1 et §5). */
export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost';

/** Lien présenté après un message : état vide, erreur avec sa reprise. */
export interface LinkAction {
  readonly href: InternalPath;
  readonly label: string;
}
