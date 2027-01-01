/** Une seule action `primary` par écran ; `danger` pour une action destructrice (docs/12 §2.1 et §5). */
export type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost';

/** Lien présenté après un message : état vide, erreur avec sa reprise. */
export interface LinkAction {
  readonly href: string;
  readonly label: string;
}
