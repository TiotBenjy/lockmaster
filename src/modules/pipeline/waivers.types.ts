import type { AuditRecorder } from '#audit/types.js';
import type { IdGenerator } from '#domain/id.js';

// Types des exceptions sur une vulnérabilité (docs/04 §4). Le code est dans waivers.ts.

export interface WaiverRequest {
  /** Identifiant tel que Grype le rend avec `--by-cve` (CVE-..., GHSA-..., ALSA-...). */
  vulnId: string;
  /** Nom exact du paquet ; null = tous. */
  packageName: string | null;
  /** Dépôt ; null = waiver global (rôle global requis). */
  repoName: string | null;
  reason: string;
  /** Premier instant où l'exception ne vaut plus : obligatoire, au plus un an plus tard. */
  expiresAt: number;
}

/** Auteur authentifié d'une action sur les exceptions. */
export interface WaiverActor {
  accountId: string;
  /** Acteur d'audit (`token:<id>`). */
  actor: string;
  ip: string | null;
}

export interface WaiverDeps {
  recorder: AuditRecorder;
  newId: IdGenerator;
}

export interface WaiverView {
  id: string;
  vulnId: string;
  packageName: string | null;
  repo: string | null;
  reason: string;
  createdBy: string;
  expiresAt: number;
  revokedAt: number | null;
  /** Ni révoquée ni expirée à l'instant de la lecture. */
  active: boolean;
}
