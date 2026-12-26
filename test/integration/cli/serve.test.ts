import os from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { startServer } from '../../../src/cli/commands/serve.js';
import { loadConfig } from '../../../src/config/load.js';
import { cli, freePort, installation } from '../../helpers/cli.js';
import { readyForInit } from '../../helpers/init.js';

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

describe('serveur démarré après init', () => {
  it('répond sur /healthz et /readyz, healthcheck renvoie 0, puis 1 une fois arrêté', async () => {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const ready = await readyForInit(install);
    cleanups.push(ready.stop);
    expect((await cli(ready.initArgs)).code).toBe(0);

    const config = loadConfig({ path: install.config, env: {} });
    const running = await startServer(config);
    let stopped = false;
    cleanups.push(async () => {
      if (!stopped) await running.stop();
    });

    const base = `http://127.0.0.1:${config.http.listen.port}`;
    expect(await (await fetch(`${base}/healthz`)).text()).toBe('ok');
    const readyz = await fetch(`${base}/readyz`);
    expect(readyz.status).toBe(200);
    expect((await cli(['healthcheck', '--config', install.config])).code).toBe(0);

    await running.stop();
    stopped = true;
    expect((await cli(['healthcheck', '--config', install.config])).code).toBe(1);
  });

  // lockmaster.service limite les familles d'adresses (RestrictAddressFamilies=AF_UNIX AF_INET
  // AF_INET6) : lister les interfaces réseau (netlink) y échoue avec EAFNOSUPPORT.
  it('écoute sur toutes les interfaces sans énumérer les interfaces réseau', async () => {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const ready = await readyForInit(install);
    cleanups.push(ready.stop);
    expect((await cli(ready.initArgs)).code).toBe(0);
    const port = await freePort();
    const config = loadConfig({ path: install.config, env: { LOCKMASTER__HTTP__LISTEN: `0.0.0.0:${port}` } });
    const interfaces = vi.spyOn(os, 'networkInterfaces').mockImplementation(() => {
      throw Object.assign(new Error('uv_interface_addresses'), { code: 'EAFNOSUPPORT' });
    });
    cleanups.push(() => interfaces.mockRestore());

    const running = await startServer(config);
    cleanups.push(() => running.stop());
    expect(await (await fetch(`http://127.0.0.1:${port}/healthz`)).text()).toBe('ok');
    expect(interfaces).not.toHaveBeenCalled();
  });
});

describe("serve et l'audit (SEC-21)", () => {
  async function initialized() {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const ready = await readyForInit(install);
    cleanups.push(ready.stop);
    expect((await cli(ready.initArgs)).code).toBe(0);
    return { install, dbPath: join(install.dataDir, 'lockmaster.db') };
  }

  it("refuse de démarrer sans clé d'audit active (code 78, « exécuter lockmaster init »)", async () => {
    const { install, dbPath } = await initialized();
    const db = new Database(dbPath);
    try {
      db.prepare("UPDATE signing_key SET state = 'retired' WHERE purpose = 'audit'").run();
    } finally {
      db.close();
    }
    const result = await cli(['serve', '--config', install.config]);
    expect(result.code).toBe(78);
    expect(result.stderr).toContain("clé d'audit");
    expect(result.stderr).toContain('exécuter lockmaster init');
  });

  it('signe un premier point de contrôle au démarrage, vérifiable par audit verify', async () => {
    const { install, dbPath } = await initialized();
    const running = await startServer(loadConfig({ path: install.config, env: {} }));
    let stopped = false;
    cleanups.push(async () => {
      if (!stopped) await running.stop();
    });
    const checkpoints = () => {
      const db = new Database(dbPath, { readonly: true });
      try {
        return db.prepare('SELECT seq FROM audit_checkpoint').all() as Array<{ seq: number }>;
      } finally {
        db.close();
      }
    };
    await vi.waitFor(() => expect(checkpoints()).toHaveLength(1), { timeout: 10_000, interval: 100 });
    await running.stop();
    stopped = true;
    const verify = await cli(['audit', 'verify', '--config', install.config]);
    expect(verify.code).toBe(0);
    expect(verify.stdout).toContain('1 points de contrôle');
  });
});
