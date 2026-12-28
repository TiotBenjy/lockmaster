import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { Tx } from '#db/tx.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';

// Types de la vérification des cibles (ADR-0003 étape 5, docs/06 §3). Le code est dans verify.ts et
// http-probe.ts.

/** Lecture HTTP d'un fichier publié par nginx ; null si la réponse n'est pas un 200 complet et borné. */
export interface HttpProbe {
  get(url: string, signal?: AbortSignal): Promise<Uint8Array | null>;
}

export interface HttpProbeOptions {
  timeoutMs: number;
  maxBytes: number;
}

/** Ce que la configuration dit d'une cible (publish.targets). */
export interface TargetEndpoint {
  name: string;
  kind: 'local' | 'rsync';
  publicUrl: string;
  /** Vérification HTTP après bascule et périodique (publish.targets[].verify). */
  verify: boolean;
}

/**
 * Écart constaté sur une cible :
 * - `unavailable` : cible illisible ;
 * - `state` : `.lockmaster-target.json` absent ou différent de la base ;
 * - `link` : lien `dists/<suite>` absent ou qui ne pointe pas vers la génération active ;
 * - `unexpected-entry` : lien ou fichier spécial que l'application n'a pas créé ;
 * - `private` : zone privée différente de celle attendue ;
 * - `http` : `InRelease` servi par nginx absent ou différent de celui signé.
 */
export type TargetProblemKind = 'unavailable' | 'state' | 'link' | 'unexpected-entry' | 'private' | 'http';

export interface TargetProblem {
  kind: TargetProblemKind;
  /** Chemin concerné, relatif à la cible ; les caractères hors liste blanche sont remplacés par `?`. */
  path: string | null;
}

export interface TargetCheck {
  target: string;
  problems: TargetProblem[];
  /** Canaux dont l'InRelease servi par HTTP a été comparé avec succès. */
  verifiedChannels: number;
}

export interface VerifyDeps {
  db: Db;
  transaction: <T>(fn: (t: Tx) => T) => T;
  recorder: AuditRecorder;
  clock: Clock;
  logger: Logger;
  /** Dossier `data/staging` : l'InRelease attendu y est relu (lecture seule). */
  stagingDir: string;
  probe: HttpProbe;
  actor: string;
}
