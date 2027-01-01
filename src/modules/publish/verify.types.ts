import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { Tx } from '#db/tx.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { ChannelPublishers } from './publisher.types.js';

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
 * - `unavailable` : cible illisible, ou sans public/ ou private/ (volume non monté) : aucune resynchronisation ;
 * - `state` : `.lockmaster-target.json` absent, différent de la base ou remplacé par un lien ;
 * - `link` : lien de génération (`dists/<suite>` pour APT) absent ou qui ne pointe pas vers la génération active ;
 * - `unexpected-entry` : lien ou fichier spécial que l'application n'a pas créé, racine servie remplacée par
 *   un lien ou un fichier, lien de génération remplacé par un fichier ou un dossier ;
 * - `private` : zone privée différente de celle attendue, ou contenant un lien ;
 * - `http` : fichier signé (`InRelease` pour APT) servi par nginx absent ou différent de celui du staging.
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
  /** Canaux dont chaque fichier signé (InRelease pour APT) servi par HTTP a été comparé avec succès. */
  verifiedChannels: number;
}

export interface VerifyDeps {
  db: Db;
  transaction: <T>(fn: (t: Tx) => T) => T;
  recorder: AuditRecorder;
  clock: Clock;
  logger: Logger;
  /** Dossier `data/staging` : les fichiers signés attendus y sont relus (lecture seule). */
  stagingDir: string;
  probe: HttpProbe;
  actor: string;
  /** Publieurs par format, si ce ne sont pas ceux du registre (publishers.ts). */
  publishers?: ChannelPublishers;
}
