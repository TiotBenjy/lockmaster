import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { eicar } from '#test/helpers/malware-samples.js';
import { createDebRepository, createUploadToken, grantUploader } from '#test/helpers/upload-install.js';

// Canari ClamAV dans `serve` (SEC-14) : un clamd qui passe la sonde des limites mais ne voit plus le fichier de
// test dans le payload cpio d'un RPM met l'antivirus en échec. /readyz répond 503, la réception accepte
// toujours les paquets, mais pipeline.run n'en prend aucun : le paquet reste `received`, son job attend en
// file sans tentative consommée, rien n'est conclu.

const EICAR = Buffer.from(eicar());
const CPIO_MAGIC = Buffer.from('070701', 'latin1');
const REPO = 'interne';
let install: ReturnType<typeof installation>;
let ready: InitReady;
let token: string;

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  mkdirSync(join(install.root, 'repo'));
  expect((await cli(ready.initArgs)).code).toBe(0);
  await createDebRepository(install.config, REPO);
  grantUploader(install.dataDir);
  token = await createUploadToken(install.config, REPO);
}, 120_000);

afterAll(async () => {
  await ready.stop();
  install.cleanup();
});

/** clamd qui trouve le fichier de test partout (sonde comprise) sauf dans une archive cpio ; compte ses cpio. */
function clamdBlindToCpio(): MalwareScanner & { cpioScans: () => number } {
  let cpio = 0;
  return {
    async scan(data): Promise<MalwareVerdict> {
      const parts: Buffer[] = [];
      for await (const chunk of data) parts.push(Buffer.from(chunk));
      const content = Buffer.concat(parts);
      if (content.subarray(0, 6).equals(CPIO_MAGIC)) {
        cpio++;
        return { status: 'clean' };
      }
      if (content.includes(EICAR)) return { status: 'found', signature: 'Eicar-Test-Signature' };
      return { status: 'clean' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
    cpioScans: () => cpio,
  };
}

function packageAndJob(): { state: unknown; job: unknown } {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    const record = db.prepare('SELECT state FROM package_version').get() as { state: string } | undefined;
    const job = db.prepare('SELECT state, attempts FROM job WHERE kind = ?').get(PIPELINE_JOB_KIND);
    return { state: record?.state, job };
  } finally {
    db.close();
  }
}

describe('serve avec un canari ClamAV en échec', () => {
  it('répond 503 sur /readyz et laisse les paquets reçus en attente, sans rien conclure', async () => {
    const env = { LOCKMASTER__SCANNERS__CLAMAV__MAX_STREAM_BYTES: '2097152' };
    const config = loadConfig({ path: install.config, env });
    const clamd = clamdBlindToCpio();
    const running = await startServer(config, { scanners: { malware: clamd, vulns: new FakeVulnScanner() } });
    try {
      const base = `http://127.0.0.1:${config.http.listen.port}`;
      await vi.waitFor(() => expect(clamd.cpioScans()).toBeGreaterThan(0), { timeout: 20_000, interval: 50 });
      // Le canari a fini son passage (les autres formats suivent le RPM en quelques millisecondes).
      await new Promise((resolve) => setTimeout(resolve, 300));
      expect((await fetch(`${base}/readyz`)).status).toBe(503);

      const body = buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Source: 'acme-app' } });
      const response = await fetch(`${base}/api/v1/repos/${REPO}/packages`, {
        method: 'PUT',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
        body: Buffer.from(body),
      });
      expect(response.status).toBe(202);
      // Plusieurs scrutations de l'exécuteur de pipeline.run (une par seconde).
      await new Promise((resolve) => setTimeout(resolve, 2_500));
      expect(packageAndJob()).toEqual({ state: 'received', job: { state: 'queued', attempts: 0 } });
      expect((await fetch(`${base}/readyz`)).status).toBe(503);
    } finally {
      await running.stop();
    }
  }, 60_000);
});
