import type { LinkAction } from './Button.types.js';

export interface FlashMessage {
  /** Un succès s'efface seul ; les autres restent jusqu'à leur fermeture. */
  readonly kind: 'success' | 'info' | 'warning' | 'error';
  readonly text: string;
  /** Action de reprise, attendue sur une erreur. */
  readonly action?: LinkAction;
}
