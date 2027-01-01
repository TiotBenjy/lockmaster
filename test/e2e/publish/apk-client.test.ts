// Dépôt APK publié par Lockmaster (génération signée par le signataire de test, cible locale), servi par le
// nginx du dépôt avec sa configuration livrée, et lu par les vrais apk d'Alpine 3.20 et 3.22 (docs/09 M5,
// ADR-0017 décision 7). Les essais de lecture décalée de l'ADR-0017 ne sont pas ici.

import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmodSync, lstatSync, mkdtempSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { signApk } from '#crypto/apk-rsa.js';
import { removeChannelEntry } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { tx } from '#db/tx.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { readSignedApkIndex, signedApkIndex } from '#formats/apk/index-signature.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { publishChannel } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import {
  type ApkPublishFixture,
  createApkPublishFixture,
  directoryEntry,
  ORIGIN_KEY_FILE,
  testApk,
} from '#test/helpers/publish-apk.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startApkClient } from '../support/apk-client.js';
import type { ApkClient, ApkClientDistribution } from '../support/apk-client.types.js';
import { startRepoServer } from '../support/repo-server.js';
import type { RepoServer } from '../support/repo-server.types.js';

const SETUP_TIMEOUT = 540_000;
const DISTRIBUTIONS: readonly ApkClientDistribution[] = ['ALPINE_3_20', 'ALPINE_3_22'];
/** Architecture des conteneurs, celle de l'hôte. */
const ARCH = process.arch === 'arm64' ? 'aarch64' : 'x86_64';

let root: string;
let signer: TestSigner;
let fx: ApkPublishFixture;
let server: RepoServer;
let keyFile: string;
/** Commande de rafraîchissement rendue par la configuration client, sans le mot `apk`. */
let refresh: readonly string[];
/** URL du canal, telle que la configuration client la rend. */
let repositoryUrl: string;
const clients = new Map<ApkClientDistribution, ApkClient>();

/** Clé RSA jetable, générée en mémoire pour le test. */
const throwawayKey = () =>
  generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const originKey = throwawayKey();

const channelPath = () => `apk/${fx.repoName}/stable`;
const published = (path: string) => join(root, 'public', path);
const indexPath = () => published(`${channelPath()}/${ARCH}/APKINDEX.tar.gz`);

async function publish(): Promise<void> {
  const target = new LocalTarget({ name: 'local', root });
  const deps = fx.base.deps([], { targets: [target], publishers: new Map([['apk', fx.publisher]]) });
  const result = await publishChannel(deps, fx.repoName, 'stable');
  expect(result.targets).toMatchObject([{ status: 'active' }]);
}

function removeFromChannel(name: string): void {
  const { db } = fx.base;
  const channelId = fx.channel().id;
  const pkg = publishablePackages(db, channelId).find((candidate) => candidate.name === name);
  if (pkg === undefined) throw new Error(`paquet absent : ${name}`);
  tx(db, (t) => removeChannelEntry(t, channelId, pkg.id));
}

function clientOf(distribution: ApkClientDistribution): ApkClient {
  const client = clients.get(distribution);
  if (client === undefined) throw new Error(`client ${distribution} absent`);
  return client;
}

/** Paquets que la base d'apk connaît encore. */
const knownPackages = async (client: ApkClient) =>
  (await client.apk('info')).output.split('\n').filter((line) => /^[a-z0-9]/.test(line));

const installedVersion = async (client: ApkClient, name: string) =>
  (await client.readFile(`/usr/share/${name}/version`))?.trim();

/** Remplace un fichier servi par nginx le temps de `action`, comme le ferait un serveur de dépôt compromis. */
async function withServed(path: string, data: Uint8Array, action: () => Promise<void>): Promise<void> {
  const original = readFileSync(path);
  writeFileSync(path, data);
  try {
    await action();
  } finally {
    writeFileSync(path, original);
  }
}

/** 768 octets, la borne de docs/03 §4.3 : quatre relations et trois espaces. */
const REPLACES_AT_LIMIT = ['a'.repeat(192), 'b'.repeat(191), 'c'.repeat(191), 'd'.repeat(191)].join(' ');

/** Paquets sans dossier, chacun avec le plus long `replaces` admis : leurs lignes s'additionnent chez le client. */
const WITHOUT_DIRECTORY = Array.from({ length: 40 }, (_, index) => `acme-meta${index}`);

/** Les huit dossiers imbriqués d'un chemin de 1024 octets, la borne de docs/03 §4.3 ; le dernier est le plus long. */
const NESTED_DIRECTORIES = Array.from({ length: 8 }, (_, depth) =>
  [`opt${'a'.repeat(125)}`, ...Array.from({ length: depth }, () => 'b'.repeat(127))].join('/'),
);
const LONGEST_DIRECTORY = NESTED_DIRECTORIES.slice(-1);

/** Étiquette de la longueur du plus long nom de dépôt : apk l'écrit dans le même tampon (`s:`). */
const LONGEST_TAG = 'l'.repeat(64);

/** Texte de longueur fixe et peu compressible : les variantes ont des tailles compressées voisines. */
const description = (seed: string) => createHash('sha256').update(seed).digest('hex').slice(0, 24);

/** Autre contrôle de même nom, même version et même taille de fichier : seul `C:` les distingue. */
function sameSizePackage(name: string, version: string, original: Uint8Array): Uint8Array {
  for (let attempt = 0; attempt < 10_000; attempt++) {
    const pkgdesc = description(`contrefait ${attempt}`);
    const candidate = testApk(name, version, { arch: ARCH, pkginfo: [['pkgdesc', pkgdesc]] });
    if (candidate.length === original.length) return candidate;
  }
  throw new Error('aucune variante de même taille');
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'lockmaster-e2e-apk-'));
  chmodSync(root, 0o755);
  signer = await startTestSigner({ now: () => new Date() });
  fx = await createApkPublishFixture(signer);
  await fx.addPackage('acme-outil', '1.0-r0', { arch: ARCH, originKey });
  await fx.addPackage('acme-doc', '2.0_rc1-r1', { arch: 'noarch' });
  await fx.addPackage('acme-altere', '1.0-r0', { arch: ARCH, pkginfo: [['pkgdesc', description('original')]] });
  await fx.addPackage('acme-long', '1.0-r0', { arch: ARCH, pkginfo: [['pkgdesc', 'a'.repeat(5000)]] });
  // À la borne du produit depend x provides : son seul poids dans l'index ne doit pas gêner les clients.
  await fx.addPackage('acme-lourd', '1.0-r0', {
    arch: ARCH,
    pkginfo: [
      ...Array.from({ length: 512 }, (_, index) => ['depend', `so:absent${index}.so`] as const),
      ...Array.from({ length: 512 }, (_, index) => ['provides', `so:fourni${index}.so=1`] as const),
    ],
  });
  await fx.addPackage('acme-remplace', '1.0-r0', { arch: ARCH, pkginfo: [['replaces', REPLACES_AT_LIMIT]] });
  for (const name of WITHOUT_DIRECTORY) {
    const pkginfo = [
      ['replaces', 'r'.repeat(64)],
      ['replaces_priority', '65535'],
    ] as const;
    await fx.addPackage(name, '1.0-r0', { arch: ARCH, withoutDirectory: true, pkginfo });
  }
  // Ses dossiers parents viennent d'un autre paquet : le plus long est alors le premier qu'apk écrit pour lui. Son
  // nom le place juste après les paquets sans dossier.
  await fx.addPackage('acme-arbre', '1.0-r0', { arch: ARCH, dataFiles: NESTED_DIRECTORIES.flatMap(directoryEntry) });
  await fx.addPackage('acme-metaz', '1.0-r0', {
    arch: ARCH,
    dataFiles: LONGEST_DIRECTORY.flatMap(directoryEntry),
    pkginfo: [
      ['replaces', REPLACES_AT_LIMIT],
      ['replaces_priority', '65535'],
    ],
  });
  await publish();
  server = await startRepoServer({ root });
  const repositoryKey = fx.repo().signingKey;
  if (repositoryKey === null) throw new Error('clé absente');
  const setup = buildClientSetup({
    repository: { ...fx.repo(), channels: ['stable', 'testing'] },
    channel: 'stable',
    key: repositoryKey,
    publicUrl: server.url,
  });
  keyFile = basename(setup.key.path);
  const command = setup.commands.find(({ purpose }) => purpose === 'refresh')?.command ?? '';
  refresh = command.replace(/^apk /, '').split(' ');
  const repositoryLine = setup.files.find(({ purpose }) => purpose === 'repository')?.content ?? '';
  repositoryUrl = repositoryLine.replace(/^@\S+ /, '').trim();
  for (const distribution of DISTRIBUTIONS) {
    const client = await startApkClient({
      distribution,
      network: server.network,
      files: setup.files,
      caPath: server.caPath,
    });
    clients.set(distribution, client);
  }
}, SETUP_TIMEOUT);

afterAll(async () => {
  await Promise.all([...clients.values()].map((client) => client.stop()));
  await server?.stop();
  fx?.close();
  await signer?.stop();
  rmSync(root, { recursive: true, force: true });
}, SETUP_TIMEOUT);

describe('dépôt APK servi par nginx', () => {
  it('suit le lien vers le fichier APKINDEX.tar.gz malgré disable_symlinks', async () => {
    expect(lstatSync(indexPath()).isSymbolicLink()).toBe(true);
    const response = await server.https(`/${channelPath()}/${ARCH}/APKINDEX.tar.gz`);
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toBe('public, no-cache');
    expect((await server.https(`/keys/${keyFile}`)).status).toBe(200);
  });
});

describe.each(DISTRIBUTIONS)('%s', (distribution) => {
  it("lit l'index et n'installe un paquet que demandé avec l'étiquette du dépôt", async () => {
    const client = clientOf(distribution);
    const update = await client.apk(...refresh);
    expect(update.exitCode, update.output).toBe(0);
    expect(update.output).toContain(`Lockmaster ${fx.repoName}`);
    expect((await client.apk('add', 'acme-outil')).exitCode).not.toBe(0);
    expect(await installedVersion(client, 'acme-outil')).toBeUndefined();
  });

  it("installe un paquet signé à l'origine par une clé inconnue du client (ADR-0017)", async () => {
    const client = clientOf(distribution);
    const path = `${channelPath()}/${ARCH}/acme-outil-1.0-r0.apk`;
    expect(await client.readFile(`/etc/apk/keys/${ORIGIN_KEY_FILE}`)).toBeUndefined();
    // Témoin : le même fichier, installé hors du dépôt, est refusé pour cette clé inconnue.
    await client.writeFile('/tmp/acme-outil.apk', readFileSync(published(path)));
    const fromFile = await client.apk('add', '/tmp/acme-outil.apk');
    expect(fromFile.exitCode).not.toBe(0);
    expect(fromFile.output).toContain('UNTRUSTED signature');

    const install = await client.apk('add', `acme-outil@${fx.repoName}`);
    expect(install.exitCode, install.output).toBe(0);
    expect(await installedVersion(client, 'acme-outil')).toBe('1.0-r0');
  });

  it('installe un paquet noarch, et un paquet dont la description est omise car trop longue', async () => {
    const client = clientOf(distribution);
    const install = await client.apk('add', `acme-doc@${fx.repoName}`, `acme-long@${fx.repoName}`);
    expect(install.exitCode, install.output).toBe(0);
    expect(await installedVersion(client, 'acme-doc')).toBe('2.0_rc1-r1');
    expect(await installedVersion(client, 'acme-long')).toBe('1.0-r0');
  });

  it('installe un paquet en un temps borné à côté du plus lourd admis, et survit à une dépendance absente', async () => {
    const client = clientOf(distribution);
    expect(gunzipSync(readFileSync(indexPath())).toString('latin1')).toContain('P:acme-lourd\n');
    await client.apk('del', 'acme-doc');
    const start = performance.now();
    const install = await client.apk('add', `acme-doc@${fx.repoName}`);
    expect(install.exitCode, install.output).toBe(0);
    // Environ 0,1 s mesuré ; un paquet hors bornes (13 000 x 9 000) dépassait 60 s.
    expect(performance.now() - start).toBeLessThan(10_000);
    const missing = await client.apk('add', `acme-lourd@${fx.repoName}`);
    expect(missing.output).toContain('no such package');
    expect(missing.output).not.toContain('Segmentation fault');
  });

  it('garde la base des paquets installés avec un replaces à la borne', async () => {
    const client = clientOf(distribution);
    await client.apk('del', 'acme-doc');
    const known = () => knownPackages(client);
    const before = await known();
    expect(before).toContain('busybox');
    const install = await client.apk('add', `acme-remplace@${fx.repoName}`);
    expect(install.exitCode, install.output).toBe(0);
    // Base relue par une nouvelle commande : tronquée, elle ne connaîtrait plus les paquets suivants.
    expect((await known()).sort()).toEqual([...before, 'acme-remplace'].sort());
    expect(await client.readFile('/lib/apk/db/installed')).toContain(`r:${REPLACES_AT_LIMIT}\n`);
    const next = await client.apk('add', `acme-doc@${fx.repoName}`);
    expect(next.exitCode, next.output).toBe(0);
    expect((await known()).sort()).toEqual([...before, 'acme-doc', 'acme-remplace'].sort());
  });

  it('garde la base intacte avec 40 paquets sans dossier installés ensemble', async () => {
    const client = clientOf(distribution);
    const before = await knownPackages(client);
    const install = await client.apk('add', ...WITHOUT_DIRECTORY.map((name) => `${name}@${fx.repoName}`));
    expect(install.exitCode, install.output).toBe(0);
    expect((await knownPackages(client)).sort()).toEqual([...before, ...WITHOUT_DIRECTORY].sort());
    const removal = await client.apk('del', ...WITHOUT_DIRECTORY);
    expect(removal.exitCode, removal.output).toBe(0);
    expect((await knownPackages(client)).sort()).toEqual([...before].sort());
  });

  it('garde la base intacte quand un paquet aux deux bornes suit 20 paquets sans dossier', async () => {
    const client = clientOf(distribution);
    const list = '/etc/apk/repositories.d/etiquette-longue.list';
    await client.writeFile(list, Buffer.from(`@${LONGEST_TAG} ${repositoryUrl}\n`));
    const before = await knownPackages(client);
    const names = ['acme-arbre', ...WITHOUT_DIRECTORY.slice(0, 20), 'acme-metaz'];
    const install = await client.apk('add', ...names.map((name) => `${name}@${LONGEST_TAG}`));
    expect(install.exitCode, install.output).toBe(0);
    expect((await knownPackages(client)).sort()).toEqual([...before, ...names].sort());
    // Toutes les lignes qui partagent le tampon sont là, à leur plus grande taille.
    const lastLines = [`r:${REPLACES_AT_LIMIT}`, 'q:65535', `s:${LONGEST_TAG}`, `F:${LONGEST_DIRECTORY[0]}`];
    expect(await client.readFile('/lib/apk/db/installed')).toContain(`${lastLines.join('\n')}\n`);
    const removal = await client.apk('del', ...names);
    expect(removal.exitCode, removal.output).toBe(0);
    await client.writeFile(list, new Uint8Array(0));
    expect((await knownPackages(client)).sort()).toEqual([...before].sort());
  });

  it('refuse un paquet dont le membre contrôle ne correspond pas à C:', async () => {
    const client = clientOf(distribution);
    const path = published(`${channelPath()}/${ARCH}/acme-altere-1.0-r0.apk`);
    await withServed(path, sameSizePackage('acme-altere', '1.0-r0', readFileSync(path)), async () => {
      const install = await client.apk('add', `acme-altere@${fx.repoName}`);
      expect(install.exitCode, install.output).not.toBe(0);
      expect(install.output).toMatch(/acme-altere-1\.0-r0: BAD signature/);
      expect(await installedVersion(client, 'acme-altere')).toBeUndefined();
    });
    // Témoin : l'original, une fois remis en place, s'installe.
    await client.apk('del', 'acme-altere');
    const install = await client.apk('add', `acme-altere@${fx.repoName}`);
    expect(install.exitCode, install.output).toBe(0);
    await client.apk('del', 'acme-altere');
    expect(await installedVersion(client, 'acme-altere')).toBeUndefined();
  });

  it('refuse un index altéré, ou signé par une autre clé', async () => {
    const client = clientOf(distribution);
    const signed = await readSignedApkIndex(readFileSync(indexPath()), { limits: DEFAULT_LIMITS });
    const forged = signApk(throwawayKey(), signed.index);
    const altered = Buffer.from(signed.signature);
    altered[100] = (altered[100] ?? 0) ^ 0x01;
    const cases: [string, Uint8Array, RegExp][] = [
      ['signature altérée', signedApkIndex({ ...signed, signature: altered }), /BAD signature/],
      ['autre clé sous le même nom', signedApkIndex({ ...signed, signature: forged }), /BAD signature/],
      [
        'clé inconnue',
        signedApkIndex({ ...signed, signature: forged, keyFile: 'autre.rsa.pub' }),
        /UNTRUSTED signature/,
      ],
      ['index sans signature', signed.index, /UNTRUSTED signature/],
    ];
    for (const [label, data, reason] of cases) {
      await withServed(indexPath(), data, async () => {
        const install = await client.apk('--no-cache', 'add', `acme-altere@${fx.repoName}`);
        expect(install.exitCode, `${label}\n${install.output}`).not.toBe(0);
        expect(install.output, label).toMatch(reason);
        expect(await installedVersion(client, 'acme-altere'), label).toBeUndefined();
      });
    }
    expect((await client.apk(...refresh)).exitCode).toBe(0);
  });
});

describe("bascule d'une génération à l'autre", () => {
  it('met à jour les clients, sans retirer ce que lisent ceux qui ont encore le premier index', async () => {
    const generation = () => /\/(\d{6})\//.exec(readlinkSync(indexPath()))?.[1];
    expect(generation()).toBe('000001');
    await fx.addPackage('acme-outil', '1.1-r0', { arch: ARCH, originKey });
    removeFromChannel('acme-long');
    await publish();
    expect(generation()).toBe('000002');
    expect(gunzipSync(readFileSync(indexPath())).toString('latin1')).toContain('V:1.1-r0');
    for (const [distribution, client] of clients) {
      // Index de la première génération encore en cache : ses paquets sont toujours servis.
      const fromOldIndex = await client.apk('add', `acme-altere@${fx.repoName}`);
      expect(fromOldIndex.exitCode, `${distribution}\n${fromOldIndex.output}`).toBe(0);
      // Témoin : sans rafraîchissement, apk garde son index jusqu'à 4 heures et ne voit pas le correctif.
      expect((await client.apk('upgrade')).exitCode, distribution).toBe(0);
      expect(await installedVersion(client, 'acme-outil'), distribution).toBe('1.0-r0');
      expect((await client.apk(...refresh)).exitCode, distribution).toBe(0);
      const upgrade = await client.apk('upgrade');
      expect(upgrade.exitCode, `${distribution}\n${upgrade.output}`).toBe(0);
      expect(await installedVersion(client, 'acme-outil'), distribution).toBe('1.1-r0');
      // Paquet retiré du canal : il ne s'installe plus.
      await client.apk('del', 'acme-long');
      expect((await client.apk('add', `acme-long@${fx.repoName}`)).exitCode, distribution).not.toBe(0);
      expect(await installedVersion(client, 'acme-long'), distribution).toBeUndefined();
    }
  });
});
