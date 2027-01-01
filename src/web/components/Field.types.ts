/** Erreur de saisie renvoyée par le serveur, rattachée au champ de même `name`. */
export interface FieldError {
  readonly field: string;
  /** Cause et correction (docs/12 §11). */
  readonly message: string;
}
