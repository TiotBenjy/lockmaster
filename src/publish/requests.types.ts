// Types des demandes de publication (API, CLI). Le code est dans requests.ts.

/** Qui demande, et quand : l'entrée d'audit reprend ces champs. */
export interface RequestContext {
  actor: string;
  ip: string | null;
  now: number;
  newId: () => string;
}

/** Canaux visés : tous (`repo` null), ceux d'un dépôt, ou un seul ; vers toutes les cibles ou une seule. */
export interface PublishSelection {
  repo: string | null;
  channel: string | null;
  target: string | null;
}
