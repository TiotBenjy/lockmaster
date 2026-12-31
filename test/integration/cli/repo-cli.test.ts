import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PasswordHash } from '#crypto/password.js';
import { databasePath, openDatabase } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { cli, freePort, installation } from '#test/helpers/cli.js';
import { type InitReady, readyForInit } from '#test/helpers/init.js';

// `lockmaster repo create|list` (docs/06 §4, M3) : clé du dépôt générée par le signataire, certificat de
// révocation affiché une seule fois sur la sortie standard, jamais dans les journaux (stderr).

const REVOCATION = 'This is a revocation certificate';
let install: ReturnType<typeof installation>;
let ready: InitReady;

beforeAll(async () => {
  install = installation(await freePort());
  ready = await readyForInit(install);
  const init = await cli(ready.initArgs);
  expect(init.code).toBe(0);
});
afterAll(async () => {
  await ready.stop();
  install.cleanup();
});

const create = (...extra: string[]) =>
  cli([
    'repo',
    'create',
    '--config',
    install.config,
    '--format',
    'deb',
    '--distro',
    'debian-12',
    '--codename',
    'bookworm',
    '--arch',
    'amd64,arm64',
    ...extra,
  ]);

describe('lockmaster repo', () => {
  it('crée un dépôt, affiche la clé publique et le certificat une fois, puis le liste', async () => {
    const result = await create(
      '--name',
      'debian-bookworm',
      '--channels',
      'testing,stable',
      '--allowed-names',
      'acme-*',
    );
    expect(result.stderr).not.toContain(REVOCATION);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('BEGIN PGP PUBLIC KEY BLOCK');
    expect(result.stdout).toContain(REVOCATION);
    const list = await cli(['repo', 'list', '--config', install.config]);
    expect(list.code).toBe(0);
    expect(list.stdout).toMatch(/^debian-bookworm\tdeb\tpublic\ttesting,stable\t[0-9a-f]{40}/m);
  });

  it('refuse un second dépôt du même nom (code 1) et avertit sans motif de nom', async () => {
    const again = await create('--name', 'debian-bookworm');
    expect(again.code).toBe(1);
    expect(again.stderr).toContain('existe déjà');
    const bare = await create('--name', 'sans-motif', '--private');
    expect(bare.code).toBe(0);
    expect(bare.stdout).toContain('refusera tout upload');
    expect(bare.stdout).toContain('privé');
  });

  it("rend le code d'usage 64 pour une option manquante ou invalide", async () => {
    expect((await cli(['repo', 'create', '--config', install.config, '--format', 'deb'])).code).toBe(64);
    expect((await create('--name', 'x', '--key-algorithm', 'dsa')).code).toBe(64);
    expect((await create('--name', 'a..b')).code).toBe(1);
  });

  it("refuse une distribution que l'analyse CVE ne couvre pas (code 1)", async () => {
    const args = ['repo', 'create', '--config', install.config, '--name', 'alpine-edge', '--format', 'apk'];
    const result = await cli([...args, '--distro', 'alpine-edge', '--arch', 'x86_64']);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('non prise en charge');
    const list = await cli(['repo', 'list', '--config', install.config]);
    expect(list.stdout).not.toMatch(/^alpine-edge\t/m);
  });
});

// `lockmaster token create|list|revoke` (docs/06 §4, M3) : valeur du jeton affichée une seule fois sur
// la sortie standard, jamais dans les journaux ; expiration et portées obligatoires ; aucun jeton pour un
// compte de secours ; révocation immédiate et auditée.
describe('lockmaster token', () => {
  const token = (...extra: string[]) => cli(['token', ...extra, '--config', install.config]);
  const create = (user: string, ...extra: string[]) =>
    token(
      'create',
      '--user',
      user,
      '--name',
      'CI',
      '--scopes',
      'pkg:upload:debian-bookworm',
      '--expires',
      '30d',
      ...extra,
    );

  beforeAll(() => {
    const db = openDatabase(databasePath(install.dataDir), { create: false });
    try {
      createLocalAccount(db, {
        id: '01JCI0000000000000000000CI',
        username: 'ci',
        passwordHash: 'scrypt$x' as PasswordHash,
        now: Date.now(),
      });
    } finally {
      db.close();
    }
  });

  it('crée un jeton pour un compte ordinaire et ne l affiche que sur la sortie standard', async () => {
    const result = await create('ci');
    expect(result.code).toBe(0);
    expect(/^lkm_[A-Za-z0-9_-]{43}$/m.exec(result.stdout)).not.toBeNull();
    expect(result.stderr).not.toContain('lkm_');
  });

  it('refuse un compte de secours, une expiration absente, une portée non conforme ou un compte inconnu', async () => {
    const breakGlass = await create('admin');
    expect(breakGlass.code).toBe(1);
    expect(breakGlass.stderr).toContain('compte de secours');
    const missing = await token('create', '--user', 'ci', '--name', 'CI', '--scopes', 'pkg:upload');
    expect(missing.code).toBe(64);
    const scope = await token('create', '--user', 'ci', '--name', 'CI', '--scopes', 'pkg:tout', '--expires', '30d');
    expect(scope.code).toBe(1);
    expect(scope.stderr).toContain('portée non conforme');
    const user = await token(
      'create',
      '--user',
      'personne',
      '--name',
      'CI',
      '--scopes',
      'pkg:upload',
      '--expires',
      '30d',
    );
    expect(user.code).toBe(1);
    expect(`${breakGlass.stdout}${scope.stdout}${user.stdout}`).not.toContain('lkm_');
  });

  it('liste les jetons sans leur valeur, puis en révoque un', async () => {
    const created = await create('ci', '--name', 'revocable');
    const id = /^jeton créé : (\S+)/m.exec(created.stdout)?.[1] ?? '';
    const value = /^lkm_\S+$/m.exec(created.stdout)?.[0] ?? '';
    const list = await token('list', '--user', 'ci');
    expect(list.code).toBe(0);
    expect(list.stdout).toContain(id);
    expect(list.stdout).not.toContain(value);
    const revoke = await token('revoke', '--id', id);
    expect(revoke.code).toBe(0);
    const after = await token('list', '--user', 'ci');
    expect(after.stdout).toMatch(new RegExp(`^${id}\t.*\trévoqué\t`, 'm'));
    const again = await token('revoke', '--id', id);
    expect(again.code).toBe(1);
  });
});
