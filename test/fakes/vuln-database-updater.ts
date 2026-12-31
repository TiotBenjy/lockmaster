import { LockmasterError } from '#domain/errors.js';
import type { VulnDatabaseUpdater } from '#scan/feeds/types.js';

// Mise à jour de base de vulnérabilités en mémoire (suite vuln-database-updater.contract.ts) : compte les
// mises à jour réussies, et rend `failure` à chaque appel quand elle est posée.

export class FakeVulnDatabaseUpdater implements VulnDatabaseUpdater {
  /** Nombre de mises à jour réussies. */
  updates = 0;
  /** Erreur rendue par chaque appel, pour simuler une panne. */
  failure: LockmasterError | undefined;

  async update(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new LockmasterError('GRYPE_ABORTED', 'mise à jour annulée');
    if (this.failure !== undefined) throw this.failure;
    this.updates++;
  }
}
