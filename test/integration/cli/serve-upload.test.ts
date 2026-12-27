import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer } from '#cli/commands/serve.js';
import { loadConfig } from '#config/load.js';
import type { PasswordHash } from '#crypto/password.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';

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
  const repo = await cli([
    'repo',
    'create',
    '--config',
    install.config,
    '--name',
    REPO,
    '--format',
    'deb',
    '--distro',
    'debian-12',
    '--codename',
    'bookworm',
    '--arch',
    'amd64',
    '--channels',
    'stable',
    '--allowed-names',
    'acme-*',
  ]);
  expect(repo.code).toBe(0);
  grantUploader();
  const created = await cli([
    'token',
    'create',
    '--config',
    install.config,
    '--user',
    'ci',
    '--name',
    'CI',
    '--scopes',
    `pkg:upload:${REPO}`,
    '--expires',
    '1d',
  ]);
  expect(created.code).toBe(0);
  token = /^lkm_[A-Za-z0-9_-]{43}$/m.exec(created.stdout)?.[0] ?? '';
}, 120_000);

afterAll(async () => {
  await ready.stop();
  install.cleanup();
});

/** Compte `ci` membre d'un groupe local au rôle uploader global. */
function grantUploader(): void {
  const db = openDatabase(databasePath(install.dataDir), { create: false });
  try {
    const now = Date.now();
    const accountId = '01JCI0000000000000000000CI';
    createLocalAccount(db, { id: accountId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now });
    const groupId = ensureLocalGroup(db, { id: '01JCI0000000000000000000GR', name: 'ci', breakGlass: false, now });
    const grant = { id: '01JCI0000000000000000000RL', localGroupId: groupId, role: 'uploader' as const };
    ensureGroupRole(db, { ...grant, repoId: null, createdBy: 'system', now });
    addGroupMember(db, { groupId, accountId, addedBy: 'system', now });
  } finally {
    db.close();
  }
}

async function upload(base: string, version: string): Promise<Response> {
  const body = buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: version } });
  return fetch(`${base}/api/v1/repos/${REPO}/packages`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
    body: Buffer.from(body),
  });
}

async function waitFor(condition: () => boolean, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error('condition non atteinte');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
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
