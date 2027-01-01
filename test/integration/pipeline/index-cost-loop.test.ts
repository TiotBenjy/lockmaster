import { setImmediate as nextTurn } from 'node:timers/promises';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { packagesWithoutCosts } from '#db/repos/index-costs.js';
import { completeIndexCosts } from '#pipeline/index-cost-job.js';
import type { IndexCostDeps } from '#pipeline/index-cost-job.types.js';
import { testDeps } from '#test/helpers/deps.js';
import { addParsedPackage, insertFormatRepository, rpmPackage } from '#test/helpers/format-repository.js';

// Recalcul d'un catalogue rpm entier : il ne lit que la base, sans rien attendre qui rende la main de lui-même.

let db: Db;
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => db.close());

it("ne tient jamais longtemps la boucle d'événements", async () => {
  const repo = insertFormatRepository(db, 'rpm');
  const parsed = await rpmPackage();
  for (let index = 0; index < 1000; index++) {
    const sha256 = index.toString(16).padStart(64, '0');
    const control = { ...parsed.control, Version: `1.${index}` };
    const digests = { ...parsed.digests, sha256 };
    addParsedPackage(db, repo, { ...parsed, version: `1.${index}-1`, control, digests }, 'approved');
  }
  let isRunning = true;
  let longest = 0;
  const watch = async () => {
    let last = performance.now();
    while (isRunning) {
      await nextTurn();
      const now = performance.now();
      longest = Math.max(longest, now - last);
      last = now;
    }
  };
  const deps = { db, logger: testDeps().logger } as IndexCostDeps;
  const watching = watch();
  const start = performance.now();
  expect(await completeIndexCosts(deps, repo)).toBe(0);
  const total = performance.now() - start;
  isRunning = false;
  await watching;
  expect(packagesWithoutCosts(db, repo.id, ['rpm-index-bytes'])).toEqual([]);
  // Rapporté à la durée totale, pour ne pas dépendre de la machine : d'un bloc, le recalcul la prendrait entière.
  expect(longest).toBeLessThan(total / 4);
}, 30_000);
