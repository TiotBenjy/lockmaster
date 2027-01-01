import { createServer, type Socket } from 'node:net';
import os from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import type { ServeServiceOptions } from '#cli/commands/serve-services.types.js';
import { loadConfig } from '#config/load.js';
import type { MalwareScanner } from '#scan/types.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { readyForInit } from '#test/helpers/init.js';

const cleanups: Array<() => Promise<void> | void> = [];

/** clamd dont la sonde des limites réussit (il signale tout) et faux Grype : /readyz peut passer. */
function verifiedScanners(): NonNullable<ServeServiceOptions['scanners']> {
  const malware: MalwareScanner = {
    scan: async (data) => {
      for await (const _chunk of data) {
        // flux lu en entier, comme clamd
      }
      return { status: 'found', signature: 'Lockmaster.Test.Probe' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
  return { malware, vulns: new FakeVulnScanner() };
}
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
    const running = await startServer(config, { scanners: verifiedScanners() });
    let stopped = false;
    cleanups.push(async () => {
      if (!stopped) await running.stop();
    });

    const base = `http://127.0.0.1:${config.http.listen.port}`;
    expect(await (await fetch(`${base}/healthz`)).text()).toBe('ok');
    await vi.waitFor(async () => expect((await fetch(`${base}/readyz`)).status).toBe(200), { timeout: 10_000 });
    expect((await cli(['healthcheck', '--config', install.config])).code).toBe(0);

    await running.stop();
    stopped = true;
    expect((await cli(['healthcheck', '--config', install.config])).code).toBe(1);
  });

  it('reste non prêt (/readyz 503) tant que les limites de clamd ne sont pas vérifiées', async () => {
    const install = installation(await freePort());
    cleanups.push(install.cleanup);
    const ready = await readyForInit(install);
    cleanups.push(ready.stop);
    expect((await cli(ready.initArgs)).code).toBe(0);
    const clamd = `unix://${join(install.root, 'absent-clamd.sock')}`;
    const config = loadConfig({ path: install.config, env: { LOCKMASTER__SCANNERS__CLAMAV__ADDRESS: clamd } });
    const running = await startServer(config);
    cleanups.push(() => running.stop());
    const base = `http://127.0.0.1:${config.http.listen.port}`;
    expect(await (await fetch(`${base}/healthz`)).text()).toBe('ok');
    expect((await fetch(`${base}/readyz`)).status).toBe(503);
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

  it("arrêt pendant une signature bloquée : la demande est annulée, l'arrêt tient dans son délai", async () => {
    const { install, dbPath } = await initialized();
    // Faux signataire qui accepte la connexion et ne répond jamais (signer.timeout = 10 s).
    const socketPath = join(install.root, 'stuck.sock');
    const clients: Socket[] = [];
    const stuck = createServer((socket) => clients.push(socket));
    await new Promise<void>((resolve) => stuck.listen(socketPath, resolve));
    cleanups.push(
      () =>
        new Promise<void>((resolve) => {
          for (const client of clients) client.destroy();
          stuck.close(() => resolve());
        }),
    );
    const config = loadConfig({ path: install.config, env: { LOCKMASTER__SIGNER__SOCKET: socketPath } });
    const running = await startServer(config);
    await vi.waitFor(() => expect(clients).toHaveLength(1), { timeout: 5_000, interval: 50 });
    const started = Date.now();
    await running.stop();
    expect(Date.now() - started).toBeLessThan(2_000);
    const db = new Database(dbPath, { readonly: true });
    try {
      expect(db.prepare('SELECT seq FROM audit_checkpoint').all()).toEqual([]);
    } finally {
      db.close();
    }
  });
});
