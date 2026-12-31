import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { Clock, RandomSource } from '#domain/ports.js';
import type { Logger } from '#log';

// Types de la mise à jour de la base Grype (implémentation : grype-database.ts).

export interface GrypeDatabaseOptions {
  /** Chemin absolu du binaire (scanners.grype.binary). */
  readonly binary: string;
  /** Dossier des bases (scanners.grype.db_dir) : générations `gen-*` et lien `current`. */
  readonly rootDir: string;
  /** Dossier des fichiers temporaires de l'application (`data/tmp`). */
  readonly workDir: string;
  /** Durée maximale d'une mise à jour, téléchargement compris (scanners.grype.update_timeout). */
  readonly timeoutMs: number;
  /** Au-delà, la base téléchargée est refusée (scanners.grype.max_db_age). */
  readonly maxDbAgeMs: number;
  /** Adresse https des bases (scanners.grype.db_update_url), seule adresse que Grype contacte. */
  readonly dbUpdateUrl: string;
  /** Certificat d'autorité pour joindre cette adresse (scanners.grype.db_ca_cert), magasin système sinon. */
  readonly dbCaCert?: string;
  /** État `feed_state` de la base installée et audit de la bascule (invariant 9). */
  readonly db: Db;
  readonly recorder: AuditRecorder;
  readonly clock: Clock;
  readonly random: RandomSource;
  readonly logger: Logger;
}
