// Dépôt RPM publié par Lockmaster (paquets re-signés, génération signée par le signataire de test, cible locale),
// servi par le nginx du dépôt avec sa configuration livrée, et lu par les vrais dnf de Rocky 9 et 10, configurés
// par les instructions de la page : gpgcheck=1 et repo_gpgcheck=1 (docs/09 M5, docs/03 §3).

import { chmodSync, lstatSync, mkdtempSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readKey } from 'openpgp';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { detachSign, generateOpenPgpKey } from '#crypto/openpgp.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { readRepomd, repodataFileName } from '#formats/rpm/repomd.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { productionGenerators } from '#signer/operations.js';
import { createRpmPublishFixture, type RpmPublishFixture } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startConfiguredClient } from '../support/configured-client.js';
import type { ConfiguredClient, DnfClientDistribution } from '../support/configured-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';
import { buildInstallableRpms } from '../support/rpm-build.js';

const SETUP_TIMEOUT = 540_000;
const DISTRIBUTIONS: readonly DnfClientDistribution[] = ['ROCKY_9', 'ROCKY_10'];
/** Architecture des conteneurs, celle de l'hôte. */
const ARCH = process.arch === 'arm64' ? 'aarch64' : 'x86_64';
const HOUR_MS = 3_600_000;

let root: string;
/** Cible d'un autre dépôt, qui a sa propre base. */
let otherRoot: string;
let signer: TestSigner;
let fx: RpmPublishFixture;
let other: RpmPublishFixture;
let server: RepoServer;
/** acme-outil 1.1, publié pendant les tests. */
let update: Uint8Array;
/** acme-epoch 1:1.0-1, même nom de fichier que 1.0-1. */
let epochUpdate: Uint8Array;
const clients = new Map<DnfClientDistribution, ConfiguredClient>();

const channelPath = () => `rpm/${fx.repoName}/stable/${ARCH}`;
const published = (path: string) => join(root, 'public', path);
/** Fichier publié d'un paquet : son dossier est le début de son empreinte. */
const packagePath = (name: string, version: string, arch = ARCH) => {
  const digest = fx.findPublished(name, version).sha256.slice(0, 16);
  return `${channelPath()}/Packages/${digest}/${name}-${version}.${arch}.rpm`;
};
const repomdPath = () => published(`${channelPath()}/repodata/repomd.xml`);
const otherRepomdPath = () => join(otherRoot, 'public/rpm', other.repoName, 'stable', ARCH, 'repodata/repomd.xml');

async function publish(fixture: RpmPublishFixture, targetRoot: string): Promise<void> {
  const target = new LocalTarget({ name: 'local', root: targetRoot });
  const deps = fixture.base.deps([target], { publishers: new Map([['rpm', fixture.publisher]]) });
  const result = await publishChannel(deps, fixture.repoName, 'stable');
  expect(result.targets).toMatchObject([{ status: 'active' }]);
}

function clientOf(distribution: DnfClientDistribution): ConfiguredClient {
  const client = clients.get(distribution);
  if (client === undefined) throw new Error(`client ${distribution} absent`);
  return client;
}

/** Remplace des fichiers servis par nginx le temps de `action`, comme le ferait un serveur de dépôt compromis. */
async function withServed(changes: ReadonlyMap<string, Uint8Array>, action: () => Promise<void>): Promise<void> {
  const originals = [...changes.keys()].map((path) => [path, readFileSync(path)] as const);
  for (const [path, data] of changes) writeFileSync(path, data);
  try {
    await action();
  } finally {
    for (const [path, data] of originals) writeFileSync(path, data);
  }
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-rpm-'));
  chmodSync(root, 0o755);
  otherRoot = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-rpm-autre-'));
  // Clés RSA 4096 de production : rpm les vérifie.
  signer = await startTestSigner({ now: () => new Date() }, productionGenerators);
  fx = await createRpmPublishFixture(signer);
  other = await createRpmPublishFixture(signer);
  const [outil, next, doc, caret, altered, removed, foreign, signed, withoutEpoch, withEpoch] =
    await buildInstallableRpms([
      { name: 'acme-outil', version: '1.0', release: '1' },
      { name: 'acme-outil', version: '1.1', release: '1' },
      { name: 'acme-doc', version: '2.0', release: '1', noarch: true },
      { name: 'acme-pre', version: '1.0~rc1^git2', release: '1+b', noarch: true },
      { name: 'acme-altere', version: '1.0', release: '1' },
      { name: 'acme-retire', version: '1.0', release: '1' },
      { name: 'acme-autre', version: '1.0', release: '1' },
      { name: 'acme-resigne', version: '1.0', release: '1' },
      { name: 'acme-epoch', version: '1.0', release: '1' },
      { name: 'acme-epoch', version: '1.0', release: '1', epoch: 1 },
    ]);
  update = next ?? new Uint8Array();
  epochUpdate = withEpoch ?? new Uint8Array();
  for (const bytes of [outil, doc, caret, altered, removed, signed, withoutEpoch])
    await fx.addPackage(bytes ?? new Uint8Array());
  await other.addPackage(foreign ?? new Uint8Array());
  await publish(fx, root);
  await publish(other, otherRoot);
  server = await startRepoServer({ root });
  const setup = buildClientSetup({
    repository: { ...fx.repo(), channels: ['stable', 'testing'] },
    channel: 'stable',
    key: fx.key(),
    publicUrl: server.url,
  });
  const repoFile = setup.files.find(({ purpose }) => purpose === 'repository')?.content;
  expect(repoFile).toMatch(/^gpgcheck=1\nrepo_gpgcheck=1$/m);
  for (const distribution of DISTRIBUTIONS) {
    const { network, caPath } = server;
    clients.set(distribution, await startConfiguredClient({ distribution, network, setup, caPath }));
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  await Promise.all([...clients.values()].map((client) => client.stop()));
  await server?.stop();
  fx?.close();
  other?.close();
  await signer?.stop();
  for (const directory of [root, otherRoot]) {
    if (directory !== undefined) rmSync(directory, { recursive: true, force: true });
  }
}, SETUP_TIMEOUT);

describe('dépôt RPM servi par nginx', () => {
  it('suit le lien du dossier repodata, que les clients relisent à chaque fois, contrairement à son contenu', async () => {
    expect(lstatSync(published(`${channelPath()}/repodata`)).isSymbolicLink()).toBe(true);
    const repomd = await server.https(`/${channelPath()}/repodata/repomd.xml`);
    expect(repomd.status).toBe(200);
    expect(repomd.headers['cache-control']).toBe('public, no-cache');
    const { primary } = readRepomd(readFileSync(repomdPath(), 'utf8')).data;
    const index = await server.https(`/${channelPath()}/repodata/${repodataFileName('primary', primary.sha256)}`);
    expect(index.status).toBe(200);
    expect(index.headers['cache-control']).toContain('immutable');
    expect((await server.https(`/keys/RPM-GPG-KEY-lockmaster-${fx.repoName}`)).status).toBe(200);
  });
});

describe.each(DISTRIBUTIONS)('%s', (distribution) => {
  it("lit l'index et installe un paquet re-signé avec la clé du dépôt", async () => {
    const client = clientOf(distribution);
    const refresh = await client.command('refresh');
    expect(refresh.exitCode, refresh.output).toBe(0);
    const install = await client.command('install', 'acme-outil');
    expect(install.exitCode, install.output).toBe(0);
    expect(await client.installedVersion('acme-outil')).toBe('1.0-1');
    expect((await client.run('cat /usr/share/acme-outil/version')).output).toBe('1.0-1\n');
    // La signature vient du dépôt : le paquet de départ n'en avait aucune.
    const repositoryKey = await readKey({ armoredKey: fx.key().publicKey });
    const keyIds = repositoryKey.getKeyIDs().map((id) => id.toHex());
    const signedBy = /Key ID ([0-9a-f]{16})$/m.exec((await client.run('rpm -qi acme-outil')).output)?.[1];
    expect(keyIds).toContain(signedBy);
  });

  it('installe un paquet noarch, et une version que son chemin écrit avec ~, ^ et +', async () => {
    const client = clientOf(distribution);
    const install = await client.command('install', 'acme-doc', 'acme-pre');
    expect(install.exitCode, install.output).toBe(0);
    expect(await client.installedVersion('acme-doc')).toBe('2.0-1');
    expect(await client.installedVersion('acme-pre')).toBe('1.0~rc1^git2-1+b');
  });

  it('refuse un repomd.xml altéré, sans signature, signé par une autre clé ou venu d un autre dépôt', async () => {
    const client = clientOf(distribution);
    const signaturePath = `${repomdPath()}.asc`;
    const repomd = readFileSync(repomdPath());
    const alteredText = repomd.toString('utf8').replace(/<revision>\d+/, `<revision>${Math.floor(Date.now() / 1000)}`);
    const stranger = await generateOpenPgpKey({
      name: 'Lockmaster e2e',
      type: 'rsa4096',
      date: new Date(Date.now() - HOUR_MS),
      validityDays: 7,
    });
    const forged = await detachSign(stranger.privateKey, repomd, new Date());
    const foreign = [readFileSync(otherRepomdPath()), readFileSync(`${otherRepomdPath()}.asc`)] as const;
    const cases: [string, Map<string, Uint8Array>][] = [
      ['repomd.xml altéré', new Map([[repomdPath(), Buffer.from(alteredText)]])],
      ['signature vide', new Map([[signaturePath, new Uint8Array()]])],
      ['signature d une autre clé', new Map([[signaturePath, Buffer.from(forged)]])],
      [
        'index d un autre dépôt',
        new Map([
          [repomdPath(), foreign[0]],
          [signaturePath, foreign[1]],
        ]),
      ],
    ];
    for (const [label, changes] of cases) {
      await withServed(changes, async () => {
        await client.run('dnf clean all');
        const install = await client.command('install', 'acme-altere');
        expect(install.exitCode, `${label}\n${install.output}`).not.toBe(0);
        expect(install.output, label).toMatch(/repomd\.xml GPG signature verification error/);
        expect(await client.installedVersion('acme-altere'), label).toBeUndefined();
      });
    }
    // Témoin : les fichiers d'origine remis en place, le dépôt est de nouveau lu.
    const refresh = await client.command('refresh');
    expect(refresh.exitCode, refresh.output).toBe(0);
  });

  it('refuse un paquet altéré, même de la même taille', async () => {
    const client = clientOf(distribution);
    const path = published(packagePath('acme-altere', '1.0-1'));
    const altered = readFileSync(path);
    const last = altered.length - 1;
    altered[last] = (altered[last] ?? 0) ^ 0x01;
    await withServed(new Map([[path, altered]]), async () => {
      const install = await client.command('install', 'acme-altere');
      expect(install.exitCode, install.output).not.toBe(0);
      expect(install.output).toMatch(/checksum/i);
      expect(await client.installedVersion('acme-altere')).toBeUndefined();
    });
    const install = await client.command('install', 'acme-altere');
    expect(install.exitCode, install.output).toBe(0);
  });
});

describe("bascule d'une génération à l'autre", () => {
  it('met à jour les clients, et ne leur propose plus un paquet retiré', async () => {
    const generation = () => /\/(\d{6})\//.exec(readlinkSync(published(`${channelPath()}/repodata`)))?.[1];
    expect(generation()).toBe('000001');
    await fx.addPackage(update);
    fx.removePackage('acme-retire', '1.0-1');
    await publish(fx, root);
    expect(generation()).toBe('000002');
    for (const [distribution, client] of clients) {
      // Index de la première génération encore en cache : ses paquets sont toujours servis.
      const fromOldIndex = await client.command('install', 'acme-retire');
      expect(fromOldIndex.exitCode, `${distribution}\n${fromOldIndex.output}`).toBe(0);
      await client.run('dnf -y remove acme-retire');

      const refresh = await client.command('refresh');
      expect(refresh.exitCode, `${distribution}\n${refresh.output}`).toBe(0);
      const upgrade = await client.run('dnf -y upgrade');
      expect(upgrade.exitCode, `${distribution}\n${upgrade.output}`).toBe(0);
      expect(await client.installedVersion('acme-outil'), distribution).toBe('1.1-1');
      const removed = await client.command('install', 'acme-retire');
      expect(removed.exitCode, `${distribution}\n${removed.output}`).not.toBe(0);
      expect(await client.installedVersion('acme-retire'), distribution).toBeUndefined();
    }
  });
});

describe('même nom de fichier, autre contenu', () => {
  it('installe le nouveau fichier quand un paquet est re-signé, même avec l ancien en cache', async () => {
    const old = packagePath('acme-resigne', '1.0-1');
    for (const [distribution, client] of clients) {
      const download = await client.run('dnf -y install --downloadonly acme-resigne');
      expect(download.exitCode, `${distribution}\n${download.output}`).toBe(0);
      expect(await cachedFiles(client, 'acme-resigne'), distribution).toHaveLength(1);
    }
    await fx.replaceFile('acme-resigne', '1.0-1');
    await publish(fx, root);
    const current = packagePath('acme-resigne', '1.0-1');
    expect(current).not.toBe(old);
    for (const path of [old, current]) expect((await server.https(`/${path}`)).status).toBe(200);
    for (const [distribution, client] of clients) {
      const [before] = await cachedFiles(client, 'acme-resigne');
      const refresh = await client.command('refresh');
      expect(refresh.exitCode, `${distribution}\n${refresh.output}`).toBe(0);
      const install = await client.run('dnf -y --setopt=keepcache=1 install acme-resigne');
      expect(install.exitCode, `${distribution}\n${install.output}`).toBe(0);
      expect(await client.installedVersion('acme-resigne'), distribution).toBe('1.0-1');
      const digest = fx.findPublished('acme-resigne', '1.0-1').sha256;
      expect(before, distribution).not.toBe(digest);
      expect(await cachedFiles(client, 'acme-resigne'), distribution).toEqual([digest]);
    }
  });

  it("met à jour vers une version qui ne diffère que par l'epoch, même avec l'ancien fichier en cache", async () => {
    for (const [distribution, client] of clients) {
      const install = await client.run('dnf -y --setopt=keepcache=1 install acme-epoch');
      expect(install.exitCode, `${distribution}\n${install.output}`).toBe(0);
    }
    await fx.addPackage(epochUpdate);
    await publish(fx, root);
    for (const [distribution, client] of clients) {
      await client.command('refresh');
      const upgrade = await client.run('dnf -y --setopt=keepcache=1 upgrade acme-epoch');
      expect(upgrade.exitCode, `${distribution}\n${upgrade.output}`).toBe(0);
      const epoch = await client.run("rpm -q --qf '%{EPOCH}' acme-epoch");
      expect(epoch.output, distribution).toBe('1');
    }
  });
});

/** sha256 des fichiers d'un paquet gardés dans le cache de dnf. */
async function cachedFiles(client: ConfiguredClient, name: string): Promise<string[]> {
  const { output } = await client.run(`find /var/cache/dnf -name '${name}-*.rpm' -exec sha256sum {} +`);
  return [...output.matchAll(/^([0-9a-f]{64}) /gm)].map(([, digest = '']) => digest);
}
