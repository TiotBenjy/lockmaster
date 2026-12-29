// Inventaire du contenu installé par un paquet (docs/03 §2.1, docs/04 §2.2) : faits de la règle intégrée
// `sensitive-content` (SEC-02). Types seulement ; le relevé est fait par src/formats/common/inventory.ts
// pendant la lecture des flux pour l'antivirus (deb, apk) ou depuis l'en-tête (rpm).

export type InstalledEntryType =
  'file' | 'directory' | 'symlink' | 'hardlink' | 'character-device' | 'block-device' | 'fifo';

/** Entrée installée telle que la déclare le paquet ; `path` absolu et normalisé (`/usr/bin/x`). */
export interface InstalledEntry {
  readonly path: string;
  readonly type: InstalledEntryType;
  /** Bits de permission et bits spéciaux (`0o7777`). */
  readonly mode: number;
  /** Cible d'un lien, telle qu'écrite dans le paquet. */
  readonly linkTarget?: string;
  /** Capacités de fichier déclarées (`security.capability`, FILECAPS RPM). */
  readonly capabilities: boolean;
}

/**
 * Faits relevés. Chaque liste est bornée : au-delà, `truncated` est vrai et la liste garde ses premières
 * entrées (une seule suffit à déclencher la revue).
 */
export interface ContentInventory {
  readonly entries: number;
  readonly setuid: readonly string[];
  readonly setgid: readonly string[];
  readonly devices: readonly string[];
  readonly worldWritable: readonly string[];
  readonly capabilities: readonly string[];
  /** Entrées sous un chemin exécuté en root sans script, ou atteintes par un lien vers un tel chemin. */
  readonly sensitivePaths: readonly string[];
  readonly truncated: boolean;
}
