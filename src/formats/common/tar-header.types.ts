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
}

export interface ResolvedTarHeader {
  readonly path: string;
  readonly type: TarEntryType;
  readonly mode: number;
  readonly size: number;
  readonly linkTarget?: string;
  readonly xattrs: readonly string[];
}

/** Bornes et politique appliquées aux en-têtes étendus (pax, GNU). */
export interface ExtendedOptions {
  readonly maxExtendedHeaderBytes: number;
  readonly pax: PaxPolicy;
}
