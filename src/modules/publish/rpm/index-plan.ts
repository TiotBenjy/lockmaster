import type { PublishableIdentity } from '#db/repos/publication.types.js';
import { manifestOf } from '../manifest.js';
import type { AbandonedIndex } from '../publisher.types.js';
import { RepodataWriter } from './repodata-files.js';
import type { RepodataFiles } from './types.js';
import type { AbandonedIndexes, OpenIndex } from './write-packages.types.js';

/**
 * Index à écrire, un par ensemble de paquets distinct : deux architectures ou deux générations de même contenu ont
 * les mêmes octets, et une republication sans changement ne coûte rien de plus.
 */
export class IndexPlan {
  readonly #indexes = new Map<string, OpenIndex>();
  /** Architecture -> ensembles de paquets dont elle sert les fichiers ; le premier est le courant. */
  readonly #byArch = new Map<string, string[]>();

  /** Index courant de chaque architecture : à appeler pour toutes avant le premier `addPrevious`. */
  addCurrent(arch: string, listed: readonly PublishableIdentity[]): void {
    this.#byArch.set(arch, [this.#register(listed, true)]);
  }

  /** Index d'une génération précédente ; un ensemble déjà courant le reste. */
  addPrevious(arch: string, listed: readonly PublishableIdentity[]): void {
    this.#byArch.get(arch)?.push(this.#register(listed, false));
  }

  #register(listed: readonly PublishableIdentity[], isCurrent: boolean): string {
    const manifest = manifestOf(listed);
    if (!this.#indexes.has(manifest)) {
      const packages = new Set(listed.map(({ id }) => id));
      this.#indexes.set(manifest, { packages, writer: new RepodataWriter(packages.size), isCurrent });
    }
    return manifest;
  }

  /** Écrit le début de chaque index, et les rend. */
  async open(): Promise<OpenIndex[]> {
    const indexes = [...this.#indexes.values()];
    for (const { writer } of indexes) await writer.open();
    return indexes;
  }

  /** Termine les index, sauf ceux abandonnés ; rend ceux de chaque architecture, le courant d'abord. */
  async close(timestamp: number, abandoned: AbandonedIndexes): Promise<Map<string, RepodataFiles[]>> {
    const byArch = new Map<string, RepodataFiles[]>();
    for (const arch of this.#byArch.keys()) byArch.set(arch, []);
    for (const [manifest, index] of this.#indexes) {
      if (abandoned.has(index)) continue;
      const closed = await index.writer.close(timestamp);
      for (const [arch, manifests] of this.#byArch) {
        if (manifests[0] === manifest) byArch.get(arch)?.unshift(closed);
        else if (manifests.includes(manifest)) byArch.get(arch)?.push(closed);
      }
    }
    return byArch;
  }

  /** Une ligne par architecture qui aurait servi chaque index abandonné. */
  describeAbandoned(abandoned: AbandonedIndexes): AbandonedIndex[] {
    const described: AbandonedIndex[] = [];
    for (const [manifest, index] of this.#indexes) {
      const packageId = abandoned.get(index);
      if (packageId === undefined) continue;
      for (const [arch, manifests] of this.#byArch) {
        if (manifests.includes(manifest)) described.push({ arch, packageId });
      }
    }
    return described;
  }

  /** Libère zlib, après une erreur comme après `close`. */
  destroy(): void {
    for (const { writer } of this.#indexes.values()) writer.destroy();
  }
}
