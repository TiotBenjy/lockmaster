import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { Tx } from '#db/tx.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { BlobStore } from '#storage/types.js';
import type {
  ChannelPublisher,
  ChannelPublishers,
  GenerationContent,
  GenerationLink,
  GenerationPackageEntry,
  PublishedKey,
  PublishedRepository,
  PublishSigner,
} from './publisher.types.js';
import type { PublishTarget } from './targets/types.js';

// Types de la publication par générations (ADR-0003). Le code est dans les fichiers voisins.

/** Ce que l'index APT lit du dépôt : ni ses motifs de noms, ni sa clé. */
export type AptRepository = Omit<PublishedRepository, 'allowedNames' | 'signingKey'>;

export interface AptGenerationInput {
  repo: AptRepository;
  suite: string;
  packages: readonly PublishablePackage[];
  /** Paquets des générations précédentes encore conservées (by-hash), de la plus récente à la plus ancienne. */
  previous: readonly (readonly PublishablePackage[])[];
  date: Date;
  validUntil: Date;
}

export interface AptGenerationContent extends GenerationContent {
  /** Texte du Release, à faire signer (aussi dans `files`, sans InRelease ni Release.gpg). */
  release: string;
}

/** Génération construite, signée et vérifiée, prête à être envoyée vers les cibles. */
export interface BuiltGeneration {
  repoName: string;
  channelId: string;
  suite: string;
  number: number;
  /** Publieur du format du dépôt. */
  publisher: ChannelPublisher;
  /** Clé active du dépôt, qui a signé la génération. */
  key: PublishedKey;
  /** Dossier de la génération, relatif à public/. */
  directory: string;
  links: GenerationLink[];
  /** Tous les fichiers de la génération, signatures comprises. */
  files: Map<string, Uint8Array>;
  entries: GenerationPackageEntry[];
}

/** Dépendances du service de publication (objet Deps, docs/01 §6). */
export interface PublishDeps {
  db: Db;
  transaction: <T>(fn: (t: Tx) => T) => T;
  recorder: AuditRecorder;
  signer: PublishSigner;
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
  /** Publieurs par format, si ce ne sont pas ceux du registre (publishers.ts). */
  publishers?: ChannelPublishers;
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
