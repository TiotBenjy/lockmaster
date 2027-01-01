import type { PublishableIdentity } from '#db/repos/publication.types.js';
import { manifestOf } from '../manifest.js';
import { RepodataWriter } from './repodata-files.js';
import type { RepodataFiles } from './types.js';
import type { OpenIndex } from './write-packages.types.js';

/**
 * Index à écrire, un par ensemble de paquets distinct : deux architectures ou deux générations de même contenu ont
 * les mêmes octets, et une republication sans changement ne coûte rien de plus.
 */
export class IndexPlan {
  readonly #indexes = new Map<string, OpenIndex>();
  /** Architecture -> ensembles de paquets dont elle sert les fichiers ; le premier est le courant. */
  readonly #byArch = new Map<string, string[]>();

  /** Le premier appel pour une architecture donne son index courant. */
  add(arch: string, listed: readonly PublishableIdentity[]): void {
    const manifest = manifestOf(listed);
    if (!this.#indexes.has(manifest)) {
      const packages = new Set(listed.map(({ id }) => id));
      this.#indexes.set(manifest, { packages, writer: new RepodataWriter(packages.size) });
    }
    this.#byArch.set(arch, [...(this.#byArch.get(arch) ?? []), manifest]);
  }

  /** Écrit le début de chaque index, et les rend. */
  async open(): Promise<OpenIndex[]> {
    const indexes = [...this.#indexes.values()];
    for (const { writer } of indexes) await writer.open();
    return indexes;
  }

  /** Termine tous les index ; rend ceux de chaque architecture, le courant d'abord. */
  async close(timestamp: number): Promise<Map<string, RepodataFiles[]>> {
    const byArch = new Map<string, RepodataFiles[]>();
    for (const arch of this.#byArch.keys()) byArch.set(arch, []);
    for (const [manifest, { writer }] of this.#indexes) {
      const closed = await writer.close(timestamp);
      for (const [arch, manifests] of this.#byArch) {
        if (manifests[0] === manifest) byArch.get(arch)?.unshift(closed);
        else if (manifests.includes(manifest)) byArch.get(arch)?.push(closed);
      }
    }
    return byArch;
  }

  /** Libère zlib, après une erreur comme après `close`. */
  destroy(): void {
    for (const { writer } of this.#indexes.values()) writer.destroy();
  }
}
