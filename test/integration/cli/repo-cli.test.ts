import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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
});
