import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';
import { createDebRepository, createUploadToken, grantUploader, waitFor } from '#test/helpers/upload-install.js';

// Parcours de M3 dans `serve` : jeton créé par la CLI, upload par l'API, et, sous le drapeau de test
// (paramètre de startServer, absent de la CLI et de la configuration), publication du premier canal par
// la file de jobs sur la cible locale. Sans le drapeau, le paquet reste `received` et rien n'est publié.

let install: ReturnType<typeof installation>;
let ready: InitReady;
let token: string;
const REPO = 'interne';

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  // Racine de la cible locale : créée par le paquet lockmaster-repo (ou le volume du conteneur repo).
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

async function upload(base: string, version: string): Promise<Response> {
  const body = buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: version } });
  return fetch(`${base}/api/v1/repos/${REPO}/packages`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
    body: Buffer.from(body),
  });
}

describe('serve : upload et publication', () => {
  const config = () => loadConfig({ path: install.config, env: {} });
  const inRelease = () => join(install.root, 'repo', 'public', 'apt', REPO, 'dists', 'stable', 'InRelease');

  it('sans le drapeau de test, laisse le paquet en received et ne publie rien', async () => {
    const running = await startServer(config());
    try {
      const response = await upload(`http://127.0.0.1:${config().http.listen.port}`, '0.9');
      expect(response.status).toBe(202);
      expect(await response.json()).toMatchObject({ state: 'received' });
      await new Promise((resolve) => setTimeout(resolve, 1500));
      expect(existsSync(inRelease())).toBe(false);
    } finally {
      await running.stop();
    }
  });

  it('sous le drapeau de test, publie le paquet sur la cible locale par la file de jobs', async () => {
    const running = await startServer(config(), { approveWithoutScanForTests: true });
    try {
      const response = await upload(`http://127.0.0.1:${config().http.listen.port}`, '1.0');
      expect(response.status).toBe(202);
      expect(await response.json()).toMatchObject({ state: 'approved' });
      await waitFor(() => existsSync(inRelease()));
      expect(readFileSync(inRelease(), 'utf8')).toContain('Suite: stable');
      const pool = join(install.root, 'repo', 'public', 'apt', REPO, 'pool', 'main', 'a', 'acme-app');
      expect(existsSync(join(pool, 'acme-app_1.0_amd64.deb'))).toBe(true);
      expect(existsSync(join(pool, 'acme-app_0.9_amd64.deb'))).toBe(false);
    } finally {
      await running.stop();
    }
  });
});

/**
 * Vide la file laissée par les `serve` précédents : selon la vitesse de la machine, la vérification de la
 * cible (public_url injoignable) a pu y mettre une resynchronisation, que `publish` ne double pas.
 */
function emptyJobQueue(): void {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    db.prepare("DELETE FROM job WHERE state IN ('queued', 'running')").run();
  } finally {
    db.close();
  }
}

describe('CLI des cibles et de la publication', () => {
  const args = (...words: string[]) => [...words, '--config', install.config];

  it('targets list montre la génération servie par canal', async () => {
    const result = await cli(args('targets', 'list'));
    expect(result.code).toBe(0);
    expect(result.stdout).toMatch(/^local\tlocal\thttp:\/\/127\.0\.0\.1:1/m);
    expect(result.stdout).toMatch(new RegExp(`^  ${REPO}/stable\tgénération 1\t`, 'm'));
  });

  it('targets check signale le fichier InRelease que nginx ne sert pas, et sort en 1', async () => {
    const result = await cli(args('targets', 'check', 'local'));
    expect(result.code).toBe(1);
    expect(result.stdout).toMatch(/^local\t\d+ écart\(s\)/m);
    expect(result.stdout).toMatch(/^ {2}http/m);
  });

  it('targets check refuse une cible inconnue et un second argument', async () => {
    expect((await cli(args('targets', 'check', 'inconnue'))).code).toBe(64);
    expect((await cli(args('targets', 'check', 'local', 'autre'))).code).toBe(64);
    expect((await cli(args('targets', 'list', 'local'))).code).toBe(64);
  });

  it('publish met en file des jobs sans publier, et vérifie ses options', async () => {
    emptyJobQueue();
    const queued = await cli(args('publish', '--repo', REPO, '--channel', 'stable'));
    expect(queued.code).toBe(0);
    expect(queued.stdout).toMatch(/^1 job\(s\) mis en file/);
    const again = await cli(args('publish', '--all'));
    expect(again.stdout).toMatch(/^0 job\(s\) mis en file/);
    const resync = await cli(args('publish', '--repo', REPO, '--target', 'local'));
    expect(resync.stdout).toMatch(/^1 job\(s\) mis en file/);
    expect((await cli(args('publish'))).code).toBe(64);
    expect((await cli(args('publish', '--all', '--repo', REPO))).code).toBe(64);
    expect((await cli(args('publish', '--repo', 'absent'))).code).toBe(1);
    expect((await cli(args('publish', '--repo', REPO, '--target', 'absente'))).code).toBe(1);
  });
});
