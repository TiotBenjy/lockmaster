// Types des exceptions sur une vulnérabilité (docs/05 waiver). Le code est dans waivers.ts.

export interface WaiverRecord {
  id: string;
  vulnId: string;
  /** Nom exact du paquet ; null = tous. */
  packageName: string | null;
  /** Dépôt ; null = tous (waiver global). */
  repoId: string | null;
  reason: string;
  createdBy: string;
  expiresAt: number;
  revokedAt: number | null;
}

export type NewWaiver = Omit<WaiverRecord, 'revokedAt'>;
