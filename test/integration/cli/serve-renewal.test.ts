import { existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { createDebRepository, waitFor } from '#test/helpers/upload-install.js';

// `serve` contrôle l'échéance des index dès son démarrage : un canal déjà publié, resté sans renouvellement
// pendant l'arrêt, est republié sans attendre ni nouveau paquet ni premier intervalle.

const REPO = 'interne';
let install: ReturnType<typeof installation>;
let ready: InitReady;

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  await createDebRepository(install.config, REPO);
}, 120_000);

afterAll(async () => {
  await ready.stop();
  install.cleanup();
});

/** Canal publié autrefois, dont le staging a disparu : son échéance est inconnue, donc à renouveler. */
function recordOldGeneration(): void {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    db.prepare(
      `INSERT INTO generation (channel_id, number, created_at, key_fingerprint, package_count, manifest_sha256, state)
       SELECT id, 1, 0, 'x', 0, 'x', 'active' FROM channel`,
    ).run();
    db.prepare('UPDATE channel SET current_generation = 1').run();
  } finally {
    db.close();
  }
}

it('republie au démarrage un canal à renouveler', async () => {
  recordOldGeneration();
  const running = await startServer(loadConfig({ path: install.config, env: {} }));
  try {
    const generation = join(install.root, 'repo/public/apt', REPO, '_gen/stable/000002/InRelease');
    await waitFor(() => existsSync(generation));
  } finally {
    await running.stop();
  }
});
