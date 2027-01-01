import type { PublishableIdentity } from '#db/repos/publication.types.js';
import type { RepodataWriter } from './repodata-files.js';

// Types de l'écriture des paquets dans les index RPM. Le code est dans write-packages.ts.

/** Index ouvert et identifiants des paquets qu'il liste. */
export interface OpenIndex {
  readonly packages: ReadonlySet<string>;
  readonly writer: RepodataWriter;
  /** Index courant d'une architecture au moins : il n'est jamais abandonné. */
  readonly isCurrent: boolean;
}

/** Index de générations précédentes abandonnés, et l'identifiant du paquet illisible de chacun. */
export type AbandonedIndexes = ReadonlyMap<OpenIndex, string>;

export interface PackagesToWrite {
  /** Chaque paquet une seule fois, dans n'importe quel ordre. */
  readonly packages: readonly PublishableIdentity[];
  /** Paquets de la génération à publier : les seuls dont la signature est exigée. */
  readonly current: ReadonlySet<string>;
  readonly indexes: readonly OpenIndex[];
  /** Chemin du paquet relatif au dossier qui contient repodata/, le même dans tous les index. */
  readonly hrefOf: (pkg: PublishableIdentity) => string;
}
