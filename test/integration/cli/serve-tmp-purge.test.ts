import { mkdirSync, readdirSync, readFileSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { readyForInit } from '#test/helpers/init.js';

// `serve` purge data/tmp avant d'écouter et de démarrer la file de jobs (docs/08 §4 bis) : restes d'un arrêt
// brutal supprimés, entrées récentes gardées (un autre processus peut les écrire), tmp en lien refusé.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const DAY_MS = 24 * 3_600_000;

async function initializedInstall() {
  const install = installation(await freePort());
  cleanups.push(install.cleanup);
  const ready = await readyForInit(install);
  cleanups.push(ready.stop);
  expect((await cli(ready.initArgs)).code).toBe(0);
  return install;
}

function staleFile(path: string): void {
  writeFileSync(path, 'reste');
  const stale = new Date(Date.now() - 2 * DAY_MS);
  utimesSync(path, stale, stale);
}

describe('purge de data/tmp au démarrage de serve', () => {
  it('supprime les restes anciens et garde une écriture récente', async () => {
    const install = await initializedInstall();
    const tmp = join(install.dataDir, 'tmp');
    mkdirSync(tmp, { recursive: true });
    staleFile(join(tmp, '0123456789abcdef0123456789abcdef.part'));
    writeFileSync(join(tmp, 'fedcba9876543210fedcba9876543210.part'), 'en cours');

    const running = await startServer(loadConfig({ path: install.config, env: {} }));
    cleanups.push(() => running.stop());

    expect(readdirSync(tmp)).toEqual(['fedcba9876543210fedcba9876543210.part']);
  });

  it("purge avant d'écouter : un second serve sur un port occupé a déjà purgé les restes anciens", async () => {
    const install = await initializedInstall();
    const config = loadConfig({ path: install.config, env: {} });
    const first = await startServer(config);
    cleanups.push(() => first.stop());
    const tmp = join(install.dataDir, 'tmp');
    mkdirSync(tmp, { recursive: true });
    staleFile(join(tmp, 'abandoned.part'));
    writeFileSync(join(tmp, 'writing.part'), 'en cours');

    await expect(startServer(config)).rejects.toMatchObject({ code: 'EADDRINUSE' });

    expect(readdirSync(tmp)).toEqual(['writing.part']);
  });

  it('ne purge rien quand data_dir ne contient pas d installation (base absente, code 78)', async () => {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const tmp = join(install.dataDir, 'tmp');
    mkdirSync(tmp, { recursive: true });
    staleFile(join(tmp, 'not-ours.txt'));

    const result = await cli(['serve', '--config', install.config]);

    expect(result.code).toBe(78);
    expect(readdirSync(tmp)).toEqual(['not-ours.txt']);
  });

  it('refuse de démarrer (code 78) si data/tmp est un lien symbolique, sans toucher à sa cible', async () => {
    const install = await initializedInstall();
    const outside = join(install.root, 'outside');
    mkdirSync(outside);
    staleFile(join(outside, 'secret.txt'));
    symlinkSync(outside, join(install.dataDir, 'tmp'));

    const result = await cli(['serve', '--config', install.config]);

    expect(result.code).toBe(78);
    expect(result.stderr).toContain('lien symbolique');
    expect(readFileSync(join(outside, 'secret.txt'), 'utf8')).toBe('reste');
    const port = loadConfig({ path: install.config, env: {} }).http.listen.port;
    await expect(fetch(`http://127.0.0.1:${port}/healthz`)).rejects.toThrow();
  });
});
