import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { Tx } from '#db/tx.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { SignerClient } from '#signer-client/client.js';
import type { BlobStore } from '#storage/types.js';
import type { PublishTarget } from './targets/types.js';

// Types de la publication par générations (ADR-0003). Le code est dans les fichiers voisins.

/** Ce que la génération APT a besoin de savoir du dépôt. */
export interface AptRepositoryView {
  name: string;
  codename: string | null;
  components: readonly string[];
  archs: readonly string[];
  originLabel: string;
}

export interface AptGenerationInput {
  repo: AptRepositoryView;
  suite: string;
  packages: readonly PublishablePackage[];
  /** Paquets des générations précédentes encore conservées (by-hash), de la plus récente à la plus ancienne. */
  previous: readonly (readonly PublishablePackage[])[];
  date: Date;
  validUntil: Date;
}

/** Fichier de paquet d'une génération : chemin publié (relatif à public/) et blob. */
export interface GenerationPackageEntry {
  path: string;
  artifact: string;
  size: number;
}

export interface AptGenerationContent {
  /** Fichiers d'index, chemins relatifs au dossier de la génération (sans InRelease ni Release.gpg). */
  files: Map<string, Uint8Array>;
  entries: GenerationPackageEntry[];
  /** Texte du Release, à faire signer. */
  release: string;
  /** Empreinte de la liste triée des sha256 publiés (generation.manifest_sha256). */
  manifestSha256: string;
}

/** Génération construite, signée et vérifiée, prête à être envoyée vers les cibles. */
export interface BuiltGeneration {
  repoName: string;
  channelId: string;
  suite: string;
  number: number;
  /** Dossier de la génération, relatif à public/ : `apt/<repo>/_gen/<suite>/000042`. */
  directory: string;
  /** Lien basculé vers la génération, relatif à public/ : `apt/<repo>/dists/<suite>`. */
  link: string;
  /** Cible du lien, relative à son dossier : `../_gen/<suite>/000042`. */
  linkTarget: string;
  /** Tous les fichiers de la génération, InRelease et Release.gpg compris. */
  files: Map<string, Uint8Array>;
  entries: GenerationPackageEntry[];
}

/** Clé publique d'un dépôt, publiée sous keys/ avec chaque génération. */
export interface RepositoryKeys {
  repoName: string;
  publicKey: string;
}

/** Dépendances du service de publication (objet Deps, docs/01 §6). */
export interface PublishDeps {
  db: Db;
  transaction: <T>(fn: (t: Tx) => T) => T;
  recorder: AuditRecorder;
  signer: Pick<SignerClient, 'signAptRelease'>;
  blobs: BlobStore;
  targets: readonly PublishTarget[];
  clock: Clock;
  logger: Logger;
  /** Dossier `data/staging` de l'application : seul src/modules/publish/ y écrit. */
  stagingDir: string;
  /** Générations conservées sur chaque cible (publish.generations_kept). */
  generationsKept: number;
  /** Durée de validité du Release (publish.valid_until_days). */
  validUntilDays: number;
  actor: string;
  /** Verrous partagés par toutes les publications du processus (un par canal, un par cible et dépôt). */
  locks: PublishLocks;
}

/**
 * Exclusion mutuelle par clé, dans le processus qui publie (seul `serve` publie ; la CLI passe par la
 * file de jobs). Les appels de même clé s'exécutent l'un après l'autre, dans l'ordre d'arrivée.
 */
export interface PublishLocks {
  run<T>(key: string, task: () => Promise<T>): Promise<T>;
}

/** Résultat de l'envoi d'une génération sur une cible : une cible en échec n'arrête pas les autres. */
export type TargetOutcome =
  | { target: string; status: 'active'; number: number }
  | { target: string; status: 'failed'; number: number; code: string };

export interface PublishResult {
  repoName: string;
  suite: string;
  number: number;
  targets: TargetOutcome[];
}
