import * as openpgp from 'openpgp';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { verifyDetached } from '#crypto/openpgp.js';
import { qb, run } from '#db/query.js';
import { addChannelEntry, insertPackage, removeChannelEntry } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import { type ChannelRecord, findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { inspectRpm, replaceRpmSignature, verifyResignedRpm } from '#formats/rpm/resign.js';
import { RpmPublisher } from '#publish/rpm/rpm-publisher.js';
import { rpmPublisherSources } from '#publish/rpm/sources.js';
import { createRepository } from '#repos/create.js';
import type { KeyGenerators } from '#signer/operations.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildRpm, type RpmSpec } from '#test/fixtures/builders/rpm.js';
import { testDeps } from '#test/helpers/deps.js';
import { advancePackage, createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { fastGenerators, type TestSigner } from '#test/helpers/test-signer.js';

// Dépôt rpm public (canaux stable et testing) dans la base d'un PublishFixture, et paquets insérés en base
// sans passer par l'upload, re-signés par le signataire de test comme le fera le pipeline (docs/03 §3.4).

const parseOptions = { limits: DEFAULT_LIMITS };
/** Obsoletes du constructeur (`hello-legacy`), hors des motifs du dépôt : le signataire les refuserait. */
const OBSOLETES = [1090, 1114, 1115];
const MAX_BLOB_BYTES = 1 << 26;

const RPM_SUFFIX = '-rpm';
const YEAR_SECONDS = 365 * 86_400;

/**
 * Clé RSA 2048 pour les dépôts rpm de ces tests, dont la signature va dans `RSAHEADER` : rapide à générer, et lue
 * par OpenPGP.js seulement. Un test qui lance un vrai client prend `productionGenerators`.
 */
export const rpmGenerators: KeyGenerators = {
  ...fastGenerators,
  async openpgp(request) {
    if (!request.name.endsWith(RPM_SUFFIX)) return fastGenerators.openpgp(request);
    const generated = await openpgp.generateKey({
      type: 'rsa',
      rsaBits: 2048,
      userIDs: [{ name: request.name }],
      date: request.date,
      keyExpirationTime: YEAR_SECONDS,
      format: 'object',
    });
    return {
      publicKey: generated.publicKey.armor(),
      privateKey: generated.privateKey.armor(),
      fingerprint: generated.publicKey.getFingerprint(),
      expiresAt: request.date.getTime() + YEAR_SECONDS * 1000,
      revocationCertificate: generated.revocationCertificate,
    };
  },
};

export interface RpmPublishOptions {
  name?: string;
  archs?: readonly string[];
  /** Distribution du dépôt ; sans effet sur la publication. */
  distro?: string;
}

export interface RpmPackageOptions {
  channel?: string;
  /** Publie les octets donnés, sans re-signature : cas à refuser en mode `resign`. */
  withoutResign?: boolean;
  /** Re-signe avec la clé d'un autre dépôt : cas à refuser. */
  resignedBy?: Pick<RpmPublishFixture, 'resign'>;
}

export interface RpmPublishFixture {
  base: PublishFixture;
  publisher: RpmPublisher;
  repoName: string;
  repo(): RepositoryRecord;
  key(): NonNullable<RepositoryRecord['signingKey']>;
  channel(name?: string): ChannelRecord;
  /** Re-signe un .rpm avec la clé du dépôt ; rend le nouveau fichier. */
  resign(original: Uint8Array): Promise<Uint8Array>;
  /** Rend les octets publiés du paquet. */
  addPackage(original: Uint8Array | RpmSpec, options?: RpmPackageOptions): Promise<Uint8Array>;
  /** Retire du canal la version donnée d'un paquet. */
  removePackage(name: string, version: string, channel?: string): void;
  setSignMode(mode: 'preserve' | 'resign'): void;
  close(): void;
}

export async function createRpmPublishFixture(
  signer: TestSigner,
  { name, archs = ['aarch64', 'x86_64'], distro = 'rocky-9' }: RpmPublishOptions = {},
): Promise<RpmPublishFixture> {
  const base = await createPublishFixture(signer);
  const { db } = base;
  const repoName = name ?? `${base.repoName}${RPM_SUFFIX}`;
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
      format: 'rpm',
      distro,
      codename: null,
      components: ['main'],
      archs,
      channels: ['stable', 'testing'],
      originLabel: `lockmaster-${repoName}`,
      allowedNames: ['acme-*'],
      public: true,
    },
  );

  function repo(): RepositoryRecord {
    const found = findRepository(db, repoName);
    if (found === undefined) throw new Error('dépôt absent');
    return found;
  }

  function key() {
    const { signingKey } = repo();
    if (signingKey === null) throw new Error('clé absente');
    return signingKey;
  }

  function channel(channelName = 'stable'): ChannelRecord {
    const found = listChannels(db, repo().id).find((candidate) => candidate.name === channelName);
    if (found === undefined) throw new Error(`canal absent : ${channelName}`);
    return found;
  }

  async function resign(original: Uint8Array): Promise<Uint8Array> {
    const source = new BufferSource(original);
    const inspected = await inspectRpm(source, parseOptions);
    const signature = await signer.client.signRpmHeader(key().id, inspected.header, { repo: repoName });
    const { head, copyFrom } = replaceRpmSignature(inspected, signature);
    const resigned = Buffer.concat([head, original.subarray(copyFrom)]);
    const verifySignature = async (header: Uint8Array, binarySignature: Uint8Array) => {
      const armored = (await openpgp.readSignature({ binarySignature })).armor();
      await verifyDetached(key().publicKey, header, armored, new Date());
      return true;
    };
    const files = { original: source, resigned: new BufferSource(resigned) };
    await verifyResignedRpm(files, { inspected, signature, verifySignature }, parseOptions);
    return resigned;
  }

  async function store(bytes: Uint8Array): Promise<void> {
    await base.blobs.write(
      (async function* () {
        yield bytes;
      })(),
      { maxBytes: MAX_BLOB_BYTES },
    );
  }

  let counter = 0;
  /** L'original reste un artefact, auquel `derived_from` du paquet re-signé renvoie. */
  async function addPackage(input: Uint8Array | RpmSpec, options: RpmPackageOptions = {}) {
    const { channel: target, withoutResign, resignedBy = { resign } } = options;
    const original = input instanceof Uint8Array ? input : buildRpm({ omit: OBSOLETES, ...input });
    const originalParsed = await parseRpm(new BufferSource(original), parseOptions);
    const bytes = withoutResign === true ? original : await resignedBy.resign(original);
    const parsed = await parseRpm(new BufferSource(bytes), parseOptions);
    await store(bytes);
    counter++;
    const id = `rpm-${counter}`;
    const at = Date.now();
    tx(db, (t) => {
      insertPackage(t, { id, repoId: repo().id, parsed, state: 'received', uploadedBy: null, now: at });
      if (withoutResign !== true) {
        const { sha256, sha512, sha1, md5 } = originalParsed.digests;
        const row = { sha256, sha512, sha1, md5, size: original.length, format: 'rpm' as const, created_at: at };
        run(t, qb.insertInto('artifact').values({ ...row, derived_from: null }));
        run(t, qb.updateTable('artifact').set({ derived_from: sha256 }).where('sha256', '=', parsed.digests.sha256));
      }
      advancePackage(t, id, 'approved', at);
      addChannelEntry(t, channel(target).id, id, null, at);
    });
    return bytes;
  }

  function removePackage(packageName: string, version: string, channelName?: string): void {
    const channelId = channel(channelName).id;
    const pkg = publishablePackages(db, channelId).find(
      (candidate) => candidate.name === packageName && candidate.version === version,
    );
    if (pkg === undefined) throw new Error(`paquet absent : ${packageName} ${version}`);
    tx(db, (t) => removeChannelEntry(t, channelId, pkg.id));
  }

  function setSignMode(mode: 'preserve' | 'resign'): void {
    tx(db, (t) => run(t, qb.updateTable('repository').set({ sign_mode: mode }).where('name', '=', repoName)));
  }

  const publisher = new RpmPublisher(rpmPublisherSources({ db, blobs: base.blobs }));
  const access = { repo, key, channel };
  return { base, publisher, repoName, ...access, resign, addPackage, removePackage, setSignMode, close: base.close };
}
