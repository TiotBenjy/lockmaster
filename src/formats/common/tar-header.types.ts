// Types des en-têtes tar (tar-header.ts), partagés par le lecteur en mémoire et le lecteur en flux.

export type TarEntryType = 'file' | 'directory' | 'symlink' | 'hardlink' | 'character-device' | 'block-device' | 'fifo';

/**
 * Clés pax admises : `control` pour les archives de contrôle (liste stricte), `installed` pour les
 * fichiers installés (s'y ajoutent les attributs étendus et l'empreinte d'abuild-tar).
 */
export type PaxPolicy = 'control' | 'installed';

export interface RawTarHeader {
  readonly path: string;
  readonly linkTarget: string;
  /** Champ ustar rempli sur toute sa longueur : il peut tronquer un chemin long (pax ou GNU). */
  readonly pathFieldFull: boolean;
  readonly linkFieldFull: boolean;
  readonly typeflag: string;
  readonly mode: number;
  readonly size: number;
  readonly owner: TarOwner;
}

/** Propriétaire déclaré (ustar ou pax) : nom et identifiant, chacun absent s'il n'est pas écrit. */
export interface TarOwner {
  readonly uid?: number;
  readonly gid?: number;
  readonly uname?: string;
  readonly gname?: string;
}

/**
 * Surcharges en attente pour l'entrée suivante (pax `x`, GNU `L` / `K`). Pour qu'un lecteur qui les
 * ignore et un lecteur qui les applique voient la même archive, elles doivent concorder avec
 * l'en-tête ustar de l'entrée ; la taille vient toujours de l'en-tête ustar.
 */
export interface TarPending {
  readonly kinds: ReadonlySet<string>;
  readonly path?: string;
  readonly linkTarget?: string;
  readonly size?: number;
  /** Noms des attributs étendus déclarés (`security.capability`...). */
  readonly xattrs: readonly string[];
  /** Propriétaire déclaré en pax : il s'ajoute à celui de l'en-tête ustar, sans le remplacer. */
  readonly owner: TarOwner;
}

export interface ResolvedTarHeader {
  readonly path: string;
  readonly type: TarEntryType;
  readonly mode: number;
  readonly size: number;
  readonly linkTarget?: string;
  readonly xattrs: readonly string[];
  /** Root selon toutes les sources (ustar et pax, nom et identifiant) : un seul écart suffit à le nier. */
  readonly userIsRoot: boolean;
  readonly groupIsRoot: boolean;
}

/** Bornes et politique appliquées aux en-têtes étendus (pax, GNU). */
export interface ExtendedOptions {
  readonly maxExtendedHeaderBytes: number;
  readonly pax: PaxPolicy;
}
