// Ce qui déclenche l'installation automatique d'un paquet apk (`install_if`), constaté sur les vrais apk d'Alpine
// 3.20 et 3.22. La règle `shadowing` (docs/04 §3) en dépend : une condition qui ne peut être satisfaite que par un
// paquet du dépôt dispense les autres de la revue.

import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildClientSetup } from '#domain/client-setup.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { type ApkPublishFixture, createApkPublishFixture } from '#test/helpers/publish-apk.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startApkClient } from '../support/apk-client.js';
import type { ApkClient, ApkClientDistribution } from '../support/apk-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const DISTRIBUTIONS: readonly ApkClientDistribution[] = ['ALPINE_3_20', 'ALPINE_3_22'];
const ARCH = process.arch === 'arm64' ? 'aarch64' : 'x86_64';

/** Conditions de chaque paquet candidat ; `busybox` est présent partout. */
const CANDIDATES: Readonly<Record<string, readonly (readonly [string, string])[]>> = {
  'acme-seul': [['install_if', 'busybox']],
  'acme-avec': [['install_if', 'busybox acme-base']],
  'acme-avec-version': [['install_if', 'busybox acme-base=1.0-r0']],
  'acme-lignes': [
    ['install_if', 'acme-base'],
    ['install_if', 'busybox'],
  ],
  'acme-manque': [['install_if', 'busybox acme-base acme-absent']],
  'acme-nie': [['install_if', '!acme-absent']],
  'acme-nie-plus': [['install_if', 'busybox !acme-absent']],
  'acme-nie-version': [['install_if', '!busybox=999']],
  'acme-soi': [['install_if', 'busybox acme-soi']],
  'acme-fourni-soi': [
    ['install_if', 'busybox acme-fourni'],
    ['provides', 'acme-fourni=1.0'],
  ],
  'acme-virtuel-sans': [['install_if', 'busybox acme-virtuel']],
  'acme-virtuel-avec': [['install_if', 'busybox acme-virtuel=1.0']],
};

let root: string;
let signer: TestSigner;
let fx: ApkPublishFixture;
let server: RepoServer;
const clients = new Map<ApkClientDistribution, ApkClient>();

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-apk-if-'));
  chmodSync(root, 0o755);
  signer = await startTestSigner({ now: () => new Date() });
  fx = await createApkPublishFixture(signer);
  for (const name of ['acme-autre', 'acme-base']) await fx.addPackage(name, '1.0-r0', { arch: ARCH });
  await fx.addPackage('acme-fournit', '1.0-r0', { arch: ARCH, pkginfo: [['provides', 'acme-virtuel']] });
  for (const [name, pkginfo] of Object.entries(CANDIDATES)) {
    await fx.addPackage(name, '1.0-r0', { arch: ARCH, pkginfo });
  }
  const target = new LocalTarget({ name: 'local', root });
  const deps = fx.base.deps([], { targets: [target], publishers: new Map([['apk', fx.publisher]]) });
  const result = await publishChannel(deps, fx.repoName, 'stable');
  expect(result.targets).toMatchObject([{ status: 'active' }]);
  server = await startRepoServer({ root });
  const key = fx.repo().signingKey;
  if (key === null) throw new Error('clé absente');
  const setup = buildClientSetup({
    repository: { ...fx.repo(), channels: ['stable', 'testing'] },
    channel: 'stable',
    key,
    publicUrl: server.url,
  });
  // Dépôt sans étiquette : le cas le plus exposé, apk y choisit librement les paquets.
  const files = setup.files.map((file) => {
    if (file.purpose !== 'repository') return file;
    return { ...file, path: '/etc/apk/repositories', content: file.content.replace(/^@\S+ /, '') };
  });
  for (const distribution of DISTRIBUTIONS) {
    const client = await startApkClient({
      distribution,
      network: server.network,
      caPath: server.caPath,
      files,
    });
    clients.set(distribution, client);
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  for (const client of clients.values()) await client.stop();
  await server?.stop();
  fx?.close();
  await signer?.stop();
  if (root !== undefined) rmSync(root, { recursive: true, force: true });
});

describe.each(DISTRIBUTIONS)('install_if (%s)', (distribution) => {
  async function candidatesAfter(...args: readonly string[]): Promise<string[]> {
    const client = clients.get(distribution);
    if (client === undefined) throw new Error('client absent');
    const result = await client.apk(...args);
    expect(result.exitCode, result.output).toBe(0);
    const installed = (await client.apk('info')).output.split('\n');
    return Object.keys(CANDIDATES).filter((name) => installed.includes(name));
  }

  it('installe seul un paquet dont toutes les conditions sont remplies, même une négation versionnée', async () => {
    expect(await candidatesAfter('add', 'acme-autre')).toEqual(['acme-seul', 'acme-nie-version']);
    const withBase = ['acme-seul', 'acme-avec', 'acme-avec-version', 'acme-lignes', 'acme-nie-version'];
    expect(await candidatesAfter('add', 'acme-base')).toEqual(withBase);
  });

  it('tient une condition sans version pour remplie par un paquet qui fournit ce nom', async () => {
    expect(await candidatesAfter('add', 'acme-fournit')).toContain('acme-virtuel-sans');
  });
});
