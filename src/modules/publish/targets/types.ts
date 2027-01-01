// Cible de publication (ADR-0003, ADR-0008, docs/01 §6) : un serveur de dépôt nginx alimenté par
// l'application, qui seule y écrit. Les opérations suivent le protocole d'ADR-0003 : envoyer les fichiers
// de paquets (immuables, jamais écrasés), envoyer une génération complète, basculer un lien de façon
// atomique, publier la zone privée (htpasswd, marqueurs publics), garder l'état de la cible, ramasser.
// Tous les chemins sont relatifs à `public/` (ou à `private/` pour la zone privée), calculés par
// l'application et validés (src/infra/storage/paths.ts) : jamais un nom venant d'un paquet ou d'un utilisateur.
// Chaque implémentation (local, rsync en M9, faux en mémoire) passe test/contracts/publish-target.contract.ts.

/** Source d'un fichier de paquet : ouverte autant de fois que nécessaire (relecture, reprise). */
export type OpenStream = () => AsyncIterable<Uint8Array>;

export interface PackageFile {
  /** Chemin relatif à public/ (apt/<dépôt>/pool/...). */
  path: string;
  sha256: string;
  size: number;
  open: OpenStream;
}

export type PutPackageOutcome = 'written' | 'present';

export interface PrepareOptions {
  /**
   * La cible a déjà servi une génération : une zone absente lève TARGET_ZONE_MISSING sans rien créer, car le
   * volume n'est sans doute pas monté.
   */
  zonesMustExist?: boolean;
}

export interface InventoryEntry {
  /** Chemin relatif à public/. */
  path: string;
  kind: 'file' | 'directory' | 'link' | 'other';
  /** Cible d'un lien symbolique, telle qu'écrite. */
  linkTarget?: string;
}

/**
 * Après `prepare`, une lecture distingue une zone (public/ ou private/) absente, TARGET_ZONE_MISSING (cible
 * indisponible, rien à réparer), d'une zone remplacée par un lien ou un fichier, TARGET_DRIFT.
 */
export interface PublishTarget {
  readonly name: string;

  /** Crée public/ et private/ si besoin (sauf `zonesMustExist`) et vérifie que la cible est utilisable. */
  prepare(options?: PrepareOptions, signal?: AbortSignal): Promise<void>;

  /**
   * Envoie un fichier de paquet. Déjà présent avec le même sha256 : `present`, rien n'est écrit. Présent
   * avec un autre contenu : TARGET_FILE_CONFLICT (dérive ou falsification de la cible), rien n'est écrit.
   * Le flux est haché pendant l'envoi (SEC-25) : un sha256 ou une taille qui diffèrent de ceux annoncés
   * lèvent TARGET_CONTENT_MISMATCH et ne laissent rien de visible.
   */
  putPackage(file: PackageFile, signal?: AbortSignal): Promise<PutPackageOutcome>;

  /**
   * Envoie une génération : chaque fichier de `files` (chemins relatifs à `directory`) est écrit sous
   * public/<directory>, qui ne doit pas exister (TARGET_GENERATION_EXISTS). Rien n'est visible des clients
   * tant que le lien n'a pas été basculé.
   */
  putGeneration(directory: string, files: ReadonlyMap<string, Uint8Array>, signal?: AbortSignal): Promise<void>;

  /**
   * Fait pointer le lien symbolique public/<link> vers `target` (chemin relatif au dossier du lien, qui
   * doit rester sous public/) par création d'un lien temporaire puis renommage : un client voit l'ancienne
   * ou la nouvelle cible, jamais un état intermédiaire. La cible doit déjà exister, en vrai dossier ou vrai
   * fichier atteint sans traverser de lien (sinon TARGET_LINK_TARGET_MISSING ou TARGET_DRIFT) : la
   * génération est toujours envoyée avant la bascule.
   */
  switchLink(link: string, target: string, signal?: AbortSignal): Promise<void>;

  /** Cible actuelle du lien public/<link>, ou null s'il n'existe pas ; TARGET_DRIFT si ce n'est pas un lien. */
  readLink(link: string): Promise<string | null>;

  /**
   * Écrit ou remplace de façon atomique un fichier de public/keys/ (clés publiques des dépôts). Tout
   * autre chemin est refusé (TARGET_PATH_REFUSED) : paquets et générations ne sont jamais remplacés.
   */
  writePublic(path: string, data: Uint8Array, signal?: AbortSignal): Promise<void>;

  /** Contenu d'un fichier de public/ (liens suivis sous public/), ou null s'il n'existe pas. */
  readPublic(path: string): Promise<Uint8Array | null>;

  /**
   * Remplace toute la zone privée par `files` (chemins relatifs à private/) : chaque fichier est écrit de
   * façon atomique, ceux qui n'y figurent plus sont supprimés. Un lien ou un fichier spécial trouvé sous
   * private/ est supprimé avant toute écriture, sans être suivi ; private/ lui-même remplacé lève TARGET_DRIFT.
   */
  writePrivate(files: ReadonlyMap<string, Uint8Array>, signal?: AbortSignal): Promise<void>;

  /** Fichiers de la zone privée et leur contenu (A16) ; TARGET_DRIFT si un lien ou un fichier spécial y est posé. */
  readPrivate(): Promise<Map<string, Uint8Array>>;

  /** Écrit `.lockmaster-target.json` (identité de la cible et générations actives) de façon atomique. */
  writeState(state: Uint8Array): Promise<void>;
  /** État écrit par `writeState`, ou null s'il n'existe pas ; TARGET_DRIFT si ce n'est pas un vrai fichier. */
  readState(): Promise<Uint8Array | null>;

  /** Supprime des fichiers ou dossiers de public/ (ramassage, retrait) ; un chemin absent est ignoré. */
  remove(paths: readonly string[], signal?: AbortSignal): Promise<void>;

  /** Entrées de public/<prefix>, récursivement, sans suivre les liens (dérive, ramassage). */
  inventory(prefix: string): Promise<InventoryEntry[]>;
}
