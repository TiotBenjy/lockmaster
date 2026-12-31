import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import type { VulnDatabaseUpdater } from '#scan/feeds/types.js';

// Suite de conformité de `VulnDatabaseUpdater` : le faux et la mise à jour de la base Grype face à un faux
// binaire la passent. Une mise à jour aboutit ou lève une erreur typée (code stable, journalisé par le job
// feeds.refresh) ; elle n'échoue jamais en silence.

/** Mise à jour dont la source réussit ou échoue (un faux binaire scripté a besoin de le savoir). */
export type VulnDatabaseUpdaterFactory = (outcome: 'succeeds' | 'fails') => VulnDatabaseUpdater;

async function failureOf(action: () => Promise<unknown>): Promise<unknown> {
  try {
    await action();
  } catch (error) {
    return error;
  }
  return 'aucune erreur';
}

export function describeVulnDatabaseUpdaterContract(name: string, updaterFor: VulnDatabaseUpdaterFactory): void {
  describe(`contrat VulnDatabaseUpdater (${name})`, () => {
    it('aboutit quand la source répond, et peut être relancée', async () => {
      const updater = updaterFor('succeeds');
      await expect(updater.update()).resolves.toBeUndefined();
      await expect(updater.update()).resolves.toBeUndefined();
    });

    it('lève une erreur typée quand la source échoue', async () => {
      const error = await failureOf(() => updaterFor('fails').update());
      expect(error).toBeInstanceOf(LockmasterError);
      expect((error as LockmasterError).code).toMatch(/^[A-Z][A-Z0-9_]+$/);
    });

    it('lève une erreur typée si elle est annulée avant de commencer', async () => {
      const controller = new AbortController();
      controller.abort();
      const error = await failureOf(() => updaterFor('succeeds').update(controller.signal));
      expect(error).toBeInstanceOf(LockmasterError);
    });
  });
}
