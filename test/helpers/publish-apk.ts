import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { signApk } from '#crypto/apk-rsa.js';
import type { Db } from '#db/connection.js';
import { addChannelEntry, insertPackage } from '#db/repos/packages.js';
import { type ChannelRecord, findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import type { ParsedPackage } from '#domain/package.js';
import { apkInnerStreams, parseApk } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { ApkPublisher } from '#publish/apk/apk-publisher.js';
import type { ApkPublisherOptions } from '#publish/apk/types.js';
import { createRepository } from '#repos/create.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildTar, paxRecords, type TarSpec } from '#test/fixtures/builders/tar.js';
import { testDeps } from '#test/helpers/deps.js';
import { advancePackage, createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import type { TestSigner } from '#test/helpers/test-signer.js';

// Dépôt apk public (canaux stable et testing) dans la base d'un PublishFixture, et paquets insérés en base
// sans passer par l'upload. Le publieur reçoit l'identifiant C: lu au parsing.

export interface ApkPackageOptions {
  arch?: string;
  channel?: string;
  /** Lignes de .PKGINFO en plus de l'identité. */
  pkginfo?: readonly (readonly [string, string])[];
  /** Clé privée RSA (PEM) du producteur du paquet : vraie signature d'abuild-sign, sous le nom ORIGIN_KEY_FILE. */
  originKey?: string;
  /** Aucun dossier installé, comme un métapaquet d'Alpine (`.dummy` seul, qu'apk ignore). */
  withoutDirectory?: boolean;
  /** Contenu installé, à la place de `/usr/share/<nom>/version`. */
  dataFiles?: readonly TarSpec[];
}

export interface ApkPublishFixture {
  base: PublishFixture;
  publisher: ApkPublisher;
  publisherOptions: ApkPublisherOptions;
  repoName: string;
  repo(): RepositoryRecord;
  channel(name?: string): ChannelRecord;
  /** Rend les octets publiés du paquet. */
  addPackage(name: string, version: string, options?: ApkPackageOptions): Promise<Uint8Array>;
  close(): void;
}

/** Nom de la clé du producteur dans ses paquets, absente des clients. */
export const ORIGIN_KEY_FILE = 'producteur-4a6a0840.rsa.pub';

/** Membre de signature d'un paquet : RSA PKCS#1 v1.5 SHA-256 du membre contrôle compressé (docs/03 §4.1). */
function originSignature(control: Uint8Array, privateKey: string): Uint8Array {
  const entry = { path: `.SIGN.RSA256.${ORIGIN_KEY_FILE}`, data: signApk(privateKey, control), mode: 0o644 };
  return gzipSync(buildTar([entry], { endMarker: false }));
}

function versionFile(name: string, version: string): TarSpec[] {
  const directory = `usr/share/${name}/`;
  const content = `${version}\n`;
  const sha1 = createHash('sha1').update(content).digest('hex');
  return [
    { path: 'usr/', type: '5', mode: 0o755 },
    { path: 'usr/share/', type: '5', mode: 0o755 },
    { path: directory, type: '5', mode: 0o755 },
    { path: `${directory}PaxHeaders/version`, type: 'x', data: paxRecords({ 'APK-TOOLS.checksum.SHA1': sha1 }) },
    { path: `${directory}version`, data: content, mode: 0o644 },
  ];
}

/** Dossier au chemin de toute longueur : écrit en pax, l'en-tête ustar n'en porte que le début. */
export function directoryEntry(path: string): TarSpec[] {
  const directory = { path: path.slice(0, 100), type: '5', mode: 0o755 };
  if (path.length <= 100) return [directory];
  return [{ path: 'PaxHeaders/dossier', type: 'x', data: paxRecords({ path }) }, directory];
}

/**
 * .apk dont le contenu installé est `/usr/share/<nom>/version`. Comme ceux d'abuild, il porte en en-tête pax le
 * sha1 du fichier : sans lui, apk compte une erreur à l'installation (relevé sur un paquet d'Alpine 3.22).
 */
export function testApk(name: string, version: string, options: ApkPackageOptions = {}): Uint8Array {
  const defaultFiles = options.withoutDirectory ? [{ path: '.dummy', data: '' }] : versionFile(name, version);
  return buildApk({
    pkginfo: [
      ['pkgname', name],
      ['pkgver', version],
      ['arch', options.arch ?? 'x86_64'],
      ['size', '4096'],
      ...(options.pkginfo ?? [['pkgdesc', `paquet de test ${name}`]]),
    ],
    dataFiles: options.dataFiles ?? defaultFiles,
    members: ({ control, data }) => {
      if (options.originKey === undefined) return [control, data];
      return [originSignature(control, options.originKey), control, data];
    },
  });
}

/** L'inspection refuse aussi des paquets : un paquet de test publié doit l'avoir passée. */
async function readInnerStreams(source: BufferSource): Promise<void> {
  for await (const stream of apkInnerStreams(source, { limits: DEFAULT_LIMITS })) {
    for await (const _chunk of stream.data) {
      // Lecture complète, comme l'antivirus.
    }
  }
}

/**
 * Seul endroit où les tests APK créent un paquet approuvé : `addPackage` de publish.ts ne construit que des
 * .deb, dans son propre dépôt.
 */
function insertApprovedPackage(
  db: Db,
  { id, repoId, channelId, parsed }: { id: string; repoId: string; channelId: string; parsed: ParsedPackage },
): void {
  const now = Date.now();
  tx(db, (t) => {
    insertPackage(t, { id, repoId, parsed, state: 'received', uploadedBy: null, now });
    advancePackage(t, id, 'approved', now);
    addChannelEntry(t, channelId, id, null, now);
  });
}

export async function createApkPublishFixture(signer: TestSigner, customName?: string): Promise<ApkPublishFixture> {
  const base = await createPublishFixture(signer);
  const { db } = base;
  const repoName = customName ?? `${base.repoName}-apk`;
  const now = () => new Date();
  await createRepository(
    {
      signer: signer.client,
      recorder: new SqliteAuditLog(db),
      transaction: (fn) => tx(db, fn),
      clock: { now },
      newId: createIdGenerator({ now }, new FakeRandom(`repo-${repoName}`)),
      actor: 'cli:test',
      logger: testDeps().logger,
    },
    {
      name: repoName,
      format: 'apk',
      distro: 'alpine-3.20',
      codename: null,
      components: ['main'],
      archs: ['x86_64', 'aarch64'],
      channels: ['stable', 'testing'],
      originLabel: `lockmaster-${repoName}`,
      allowedNames: ['acme-*'],
      public: true,
    },
  );

  const checksums = new Map<string, string>();
  const publisherOptions: ApkPublisherOptions = {
    indexChecksum: (pkg) => checksums.get(pkg.sha256),
  };

  function repo(): RepositoryRecord {
    const found = findRepository(db, repoName);
    if (found === undefined) throw new Error('dépôt absent');
    return found;
  }

  function channel(name = 'stable'): ChannelRecord {
    const found = listChannels(db, repo().id).find((candidate) => candidate.name === name);
    if (found === undefined) throw new Error(`canal absent : ${name}`);
    return found;
  }

  let counter = 0;
  async function addPackage(name: string, version: string, packageOptions: ApkPackageOptions = {}) {
    const bytes = testApk(name, version, packageOptions);
    const source = new BufferSource(bytes);
    const parsed = await parseApk(source, { limits: DEFAULT_LIMITS });
    await readInnerStreams(source);
    if (parsed.indexChecksum !== undefined) checksums.set(parsed.digests.sha256, parsed.indexChecksum);
    await base.blobs.write(
      (async function* () {
        yield bytes;
      })(),
      { maxBytes: 1 << 20 },
    );
    counter++;
    const id = `apk-${counter}`;
    insertApprovedPackage(db, { id, repoId: repo().id, channelId: channel(packageOptions.channel).id, parsed });
    return bytes;
  }

  const publisher = new ApkPublisher(publisherOptions);
  return { base, publisher, publisherOptions, repoName, repo, channel, addPackage, close: base.close };
}
