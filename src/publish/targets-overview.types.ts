// Types de la vue d'ensemble des cibles (GET /api/v1/targets, `lockmaster targets list`). Le code est dans
// targets-overview.ts.

/** État d'un canal sur une cible. */
export interface ChannelOnTarget {
  repo: string;
  channel: string;
  /** Génération servie par la cible (lien basculé), null si aucune. */
  activeGeneration: number | null;
  /** Dernière vérification HTTP réussie de la génération active. */
  verifiedAt: number | null;
  /** Génération plus récente que l'active qui a échoué sur cette cible, avec son code stable. */
  failedGeneration: number | null;
  error: string | null;
}

export interface TargetOverview {
  name: string;
  kind: 'local' | 'rsync';
  publicUrl: string;
  verify: boolean;
  channels: ChannelOnTarget[];
}
