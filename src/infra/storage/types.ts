import type { PackageDigests } from '#domain/package.js';
import type { ByteSource } from '#formats/common/source.js';

// Interfaces du stockage des paquets (docs/01 §6, principe I) : lire un blob et en écrire un sont deux
// interfaces distinctes. Un blob est nommé par le sha256 de son contenu (CONVENTIONS.md, invariant 4) :
// aucun nom venant d'un utilisateur ou d'un paquet ne sert à construire un chemin.

/** Empreintes et taille calculées pendant l'écriture (colonnes de la table `artifact`). */
export interface BlobDigests extends PackageDigests {
  readonly size: number;
}

/** Résultat d'une écriture : `created` vaut faux si un blob de même contenu existait déjà. */
export interface StoredBlob extends BlobDigests {
  created: boolean;
}

export interface BlobWriteOptions {
  /** Taille maximale acceptée ; au-delà, l'écriture s'arrête et rien n'est conservé. */
  maxBytes: number;
  /** sha256 annoncé par l'appelant (en-tête d'upload, index amont signé) : vérifié avant stockage. */
  expectedSha256?: string;
  signal?: AbortSignal;
}

/**
 * Suppression d'un blob qu'aucune ligne de la base ne référence (upload refusé, ramassage). L'appelant
 * garantit, sous verrou, qu'aucune écriture ni lecture concurrente du même contenu n'est en cours. Un blob
 * absent est ignoré.
 */
export interface BlobRemover {
  remove(sha256: string): Promise<void>;
}

/** Espace libre du système de fichiers des blobs (limits.min_free_disk_bytes). */
export interface DiskSpace {
  freeBytes(): Promise<number>;
}

/**
 * Fichier d'un blob, lu par les workers d'analyse (docs/01 §4), qui ne reçoivent aucun objet de
 * stockage : seulement ce chemin, calculé depuis le sha256, jamais depuis le paquet.
 */
export interface BlobFiles {
  filePath(sha256: string): string;
}

/** Écriture d'un blob : tout ou rien, jamais de remplacement d'un blob existant. */
export interface BlobWriter {
  write(source: AsyncIterable<Uint8Array>, options: BlobWriteOptions): Promise<StoredBlob>;
}

/**
 * Lecture des blobs par leur sha256 (64 caractères hexadécimaux en minuscules). Une implémentation
 * persistante revérifie le contenu pendant `read` et lève BLOB_CORRUPT en fin de flux s'il a changé :
 * un consommateur ne retient son résultat (verdict de scan, envoi vers une cible) qu'après un flux
 * terminé sans erreur.
 */
export interface BlobStore {
  has(sha256: string): Promise<boolean>;
  read(sha256: string, signal?: AbortSignal): AsyncIterable<Uint8Array>;
  /**
   * Lecture par plages (analyse d'un paquet sans le charger en mémoire). `size` est la taille rendue à
   * l'écriture ; un contenu plus court lève FORMAT_TRUNCATED. Pas de revérification du sha256 : réservé
   * à l'analyse qui suit immédiatement l'écriture.
   */
  source(sha256: string, size: number): ByteSource;
}
