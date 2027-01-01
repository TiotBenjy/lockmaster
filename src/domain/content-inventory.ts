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
  /** Cible d'un lien, telle qu'écrite dans le paquet (chemin d'archive pour un lien dur). */
  readonly linkTarget?: string;
  /** Noms des attributs étendus posés à l'installation (`security.capability`, FILECAPS RPM...). */
  readonly xattrs: readonly string[];
  /** Propriétaire et groupe root, d'après toutes les sources du paquet (nom et identifiant). */
  readonly userIsRoot: boolean;
  readonly groupIsRoot: boolean;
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
  /** Entrées portant un attribut étendu autre que `user.*` et les capacités (ACL, label SELinux...). */
  readonly extendedAttributes: readonly string[];
  /**
   * Entrées sous un chemin exécuté en root sans script, ou atteintes par un lien vers un tel chemin, et
   * dossiers système partagés fermés aux autres comptes (`/`, `/usr`, `/etc`...).
   */
  readonly sensitivePaths: readonly string[];
  /** Chemins sensibles, ou dossiers qui les contiennent, modifiables par le groupe ou par tous. */
  readonly sensitiveWritable: readonly string[];
  /** Entrées hors des dossiers de données (`/home`, `/srv`, `/tmp`, `/var`) qui n'appartiennent pas à root. */
  readonly nonRootOwned: readonly string[];
  readonly truncated: boolean;
  /**
   * apk seulement : il écrira une ligne `F:` pour ce paquet dans la base du client (docs/03 §4.3). Relevé sur les
   * chemins bruts de l'archive, que les listes ci-dessus ne gardent pas.
   */
  readonly writesDirectoryLine?: boolean;
}
