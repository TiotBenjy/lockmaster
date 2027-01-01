import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';

export interface TmpPurgeOptions {
  /** Dossier des fichiers temporaires (`<data_dir>/tmp`) : seul son contenu est supprimé, jamais lui-même. */
  readonly dir: string;
  readonly clock: Clock;
  readonly logger: Logger;
}

/** Nombre d'entrées de premier niveau supprimées, gardées car récentes, ou impossibles à supprimer. */
export interface TmpPurgeResult {
  readonly removed: number;
  readonly kept: number;
  readonly failed: number;
}
