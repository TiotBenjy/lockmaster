import * as openpgp from 'openpgp';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { verifyDetached } from '#crypto/openpgp.js';
import { qb, run } from '#db/query.js';
import { addChannelEntry, insertPackage, removeChannelEntry } from '#db/repos/packages.js';
import { publishablePackages } from '#db/repos/publication.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import { type ChannelRecord, findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { completeResignature, requestResignature } from '#db/repos/resignature.js';
import { type Tx, tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import type { ParsedPackage } from '#domain/package.js';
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

/**
 * Écrit un état que la base refuse (0009_package_resignature), comme une base altérée hors de l'application : le
 * publieur doit le refuser lui aussi. Le trigger est rétabli aussitôt.
 */
function withoutTrigger(t: Tx, trigger: string, write: () => void): void {
  const definition = t
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?")
    .pluck()
    .get(trigger);
  if (typeof definition !== 'string') throw new Error(`trigger absent : ${trigger}`);
  t.exec(`DROP TRIGGER ${trigger}`);
  write();
  t.exec(definition);
}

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
  resignedBy?: Pick<RpmPublishFixture, 'resign' | 'key'>;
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
  /**
   * Re-signe l'original d'un paquet déjà dans un canal et remplace son fichier, comme après une rotation de clé.
   * Rend les nouveaux octets.
   */
  replaceFile(name: string, version: string): Promise<Uint8Array>;
  /** Paquet publiable du canal, tel que lu en base. */
  findPublished(name: string, version: string, channel?: string): PublishablePackage;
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

  /**
   * Seul endroit des tests qui remplace le fichier d'un paquet par sa version re-signée, par les mêmes écritures que
   * le job `package.resign`. Une clé d'un autre dépôt est refusée par la base : elle est écrite hors des triggers.
   */
  function recordResigned(t: Tx, packageId: string, original: string, parsed: ParsedPackage, signedBy: string): void {
    if (parsed.index?.format !== 'rpm') throw new Error('index rpm attendu');
    const { headerRange, archiveSize } = parsed.index;
    const now = Date.now();
    requestResignature(t, { packageId, requestedBy: null, now });
    const resigned = { packageId, original, artifact: parsed, index: { headerRange, archiveSize }, now };
    const complete = () => completeResignature(t, { ...resigned, keyFingerprint: signedBy });
    if (signedBy === key().fingerprint) complete();
    else withoutTrigger(t, 'package_resignature_result_u', complete);
  }

  let counter = 0;
  const originals = new Map<string, Uint8Array>();
  /** Le paquet reçu est l'original ; son fichier est remplacé avant l'approbation, comme le fera le pipeline. */
  async function addPackage(input: Uint8Array | RpmSpec, options: RpmPackageOptions = {}) {
    const { channel: target, withoutResign = false, resignedBy = { resign, key } } = options;
    const original = input instanceof Uint8Array ? input : buildRpm({ omit: OBSOLETES, ...input });
    const received = await parseRpm(new BufferSource(original), parseOptions);
    const bytes = withoutResign ? original : await resignedBy.resign(original);
    const parsed = await parseRpm(new BufferSource(bytes), parseOptions);
    await store(bytes);
    counter++;
    const id = `rpm-${counter}`;
    originals.set(id, original);
    const at = Date.now();
    tx(db, (t) => {
      insertPackage(t, { id, repoId: repo().id, parsed: received, state: 'received', uploadedBy: null, now: at });
      if (!withoutResign) recordResigned(t, id, received.digests.sha256, parsed, resignedBy.key().fingerprint);
      advancePackage(t, id, 'approved', at);
      const enter = () => addChannelEntry(t, channel(target).id, id, null, at);
      if (withoutResign) withoutTrigger(t, 'channel_entry_resigned', enter);
      else enter();
    });
    return bytes;
  }

  function findPublished(packageName: string, version: string, channelName?: string): PublishablePackage {
    const pkg = publishablePackages(db, channel(channelName).id).find(
      (candidate) => candidate.name === packageName && candidate.version === version,
    );
    if (pkg === undefined) throw new Error(`paquet absent : ${packageName} ${version}`);
    return pkg;
  }

  async function replaceFile(packageName: string, version: string): Promise<Uint8Array> {
    const { id, sha256: replaced } = findPublished(packageName, version);
    const original = originals.get(id) ?? new Uint8Array();
    const { digests } = await parseRpm(new BufferSource(original), parseOptions);
    for (;;) {
      const bytes = await resign(original);
      const parsed = await parseRpm(new BufferSource(bytes), parseOptions);
      if (parsed.digests.sha256 !== replaced) {
        await store(bytes);
        tx(db, (t) => recordResigned(t, id, digests.sha256, parsed, key().fingerprint));
        return bytes;
      }
      // Une signature est datée à la seconde : dans la même seconde, les octets sont les mêmes.
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  function removePackage(packageName: string, version: string, channelName?: string): void {
    const { id } = findPublished(packageName, version, channelName);
    tx(db, (t) => removeChannelEntry(t, channel(channelName).id, id));
  }

  function setSignMode(mode: 'preserve' | 'resign'): void {
    const change = qb.updateTable('repository').set({ sign_mode: mode }).where('name', '=', repoName);
    tx(db, (t) => withoutTrigger(t, 'repository_sign_mode_rpm', () => run(t, change)));
  }

  const publisher = new RpmPublisher(rpmPublisherSources({ db, blobs: base.blobs }));
  const access = { repo, key, channel };
  const packages = { resign, addPackage, replaceFile, findPublished, removePackage };
  return { base, publisher, repoName, ...access, ...packages, setSignMode, close: base.close };
}
