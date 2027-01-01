import type { TargetGenerationTable } from '../schema.js';

// Types de l'accès aux tables de publication (docs/05 generation, generation_entry, target_generation,
// target_file). Le code est dans publication.ts.

/** Paquet `approved` d'un canal, avec ce qu'il faut pour l'écrire dans un index. */
export interface PublishablePackage {
  id: string;
  name: string;
  version: string;
  arch: string;
  sourceName: string | null;
  /** Champs de contrôle gardés au parsing, en JSON. */
  metadata: string;
  sha256: string;
  sha512: string;
  sha1: string;
  md5: string;
  size: number;
}

/** Paquet d'un canal sans ses métadonnées : ce qu'il faut pour le ranger dans un index et calculer son chemin. */
export type PublishableIdentity = Pick<PublishablePackage, 'id' | 'name' | 'version' | 'arch' | 'sha256' | 'size'>;

export type GenerationState = 'built' | 'active' | 'retained' | 'purged';

export interface GenerationRecord {
  channelId: string;
  number: number;
  createdAt: number;
  keyFingerprint: string;
  packageCount: number;
  manifestSha256: string;
  state: GenerationState;
  /** Empreinte des fichiers signés ; null pour une génération antérieure à 0006. */
  filesSha256: string | null;
}

/** Génération active d'un canal sur une cible. */
export interface ActiveTargetGeneration {
  repo: string;
  suite: string;
  channelId: string;
  number: number;
}

/** Fichier de paquet d'une génération enregistrée. */
export interface GenerationEntryRecord {
  path: string;
  artifact: string;
  size: number;
}

export interface NewGeneration {
  channelId: string;
  number: number;
  createdAt: number;
  keyFingerprint: string;
  packageCount: number;
  manifestSha256: string;
  filesSha256: string;
  /** Fichiers de paquets de la génération : chemin publié -> blob. */
  entries: readonly { path: string; artifact: string }[];
}

export type TargetGenerationState = TargetGenerationTable['state'];

export interface TargetGenerationRecord {
  target: string;
  channelId: string;
  number: number;
  state: TargetGenerationState;
  pushedAt: number | null;
  activatedAt: number | null;
  verifiedAt: number | null;
  error: string | null;
}
